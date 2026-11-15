package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/detect"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/tail"
)

func (a *Agent) scanWebSites(ctx context.Context) {
	var sites []config.WebSite
	for _, site := range a.cfg.WebSites {
		if site.ScanRoot != "" {
			sites = append(sites, site)
		}
	}
	if len(sites) == 0 {
		return
	}
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			for _, site := range sites {
				if ctx.Err() != nil {
					return
				}
				status, findings := collect.ScanWebRoot(ctx, site.ScanRoot)
				if ctx.Err() == nil {
					for _, finding := range findings {
						a.push(model.Event{Ts: time.Now().UTC(), Module: "web", Type: "web.malware_scan", Severity: "info",
							Attrs: map[string]string{"site": site.Site, "scanner": "clamav", "status": "detected",
								"path": finding.Path, "sha256": finding.Hash}})
					}
					if len(findings) > 0 {
						continue
					}
					a.push(model.Event{Ts: time.Now().UTC(), Module: "web", Type: "web.malware_scan", Severity: "info",
						Attrs: map[string]string{"site": site.Site, "scanner": "clamav", "status": status}})
				}
			}
			timer.Reset(24 * time.Hour)
		}
	}
}

const maxWebUnique = 4096

type webMinute struct {
	requests        int
	errors          int
	invalid         int
	ips             map[netip.Addr]struct{}
	networks        map[netip.Prefix]struct{}
	paths           map[string]int
	countries       map[string]int
	browserObserved int
	nonBrowser      int
	overflow        bool
}

func newWebMinute() webMinute {
	return webMinute{ips: make(map[netip.Addr]struct{}), networks: make(map[netip.Prefix]struct{}),
		paths: make(map[string]int), countries: make(map[string]int)}
}

func (m *webMinute) add(request parsers.WebRequest) {
	m.requests++
	if request.Status >= 500 {
		m.errors++
	}
	m.paths[request.Path]++
	if len(request.Country) == 2 && request.Country != "XX" && request.Country != "ZZ" {
		m.countries[request.Country]++
	}
	if request.Browser == "0" || request.Browser == "1" {
		m.browserObserved++
		if request.Browser == "0" {
			m.nonBrowser++
		}
	}
	if len(m.ips) < maxWebUnique {
		m.ips[request.IP] = struct{}{}
	} else if _, exists := m.ips[request.IP]; !exists {
		m.overflow = true
	}
	bits := 24
	if request.IP.Is6() {
		bits = 56
	}
	prefix := netip.PrefixFrom(request.IP, bits).Masked()
	if len(m.networks) < maxWebUnique {
		m.networks[prefix] = struct{}{}
	} else if _, exists := m.networks[prefix]; !exists {
		m.overflow = true
	}
}

func (m webMinute) event(site string, at time.Time) model.Event {
	type pathCount struct {
		Path  string `json:"path"`
		Count int    `json:"count"`
	}
	paths := make([]pathCount, 0, len(m.paths))
	for _, path := range []string{"/login", "/wp-login.php", "/xmlrpc.php", "/cart", "/checkout", "other"} {
		if count := m.paths[path]; count > 0 {
			paths = append(paths, pathCount{Path: path, Count: count})
		}
	}
	data, _ := json.Marshal(paths)
	event := model.Event{
		Ts: at.UTC(), Module: "web", Type: "web.request_summary", Severity: "info",
		Attrs: map[string]string{
			"site": site, "rpm": strconv.Itoa(m.requests), "status5xx": strconv.Itoa(m.errors),
			"uniqueIps": strconv.Itoa(len(m.ips)), "uniqueNetworks": strconv.Itoa(len(m.networks)),
			"topPaths": string(data), "invalidLines": strconv.Itoa(m.invalid), "cardinalityCapped": strconv.FormatBool(m.overflow),
			"loginRequests":    strconv.Itoa(m.paths["/login"] + m.paths["/wp-login.php"] + m.paths["/xmlrpc.php"]),
			"checkoutRequests": strconv.Itoa(m.paths["/cart"] + m.paths["/checkout"]),
		},
	}
	if len(m.countries) > 0 {
		countries, _ := json.Marshal(m.countries)
		if len(countries) <= 4096 {
			event.Attrs["countries"] = string(countries)
		}
	}
	if m.browserObserved > 0 {
		event.Attrs["browserObserved"] = strconv.Itoa(m.browserObserved)
		event.Attrs["nonBrowserRequests"] = strconv.Itoa(m.nonBrowser)
	}
	return event
}

func (a *Agent) followWebLog(ctx context.Context, site config.WebSite) {
	if initial := webSourceStatus(site); initial == "unsupported" {
		a.push(model.Event{Ts: time.Now().UTC(), Module: "web", Type: "web.source_status", Severity: "info",
			Attrs: map[string]string{"site": site.Site, "service": site.Server, "status": initial, "cpuConfigured": "false"}})
	}
	lines := make(chan string, 64)
	go tail.Follow(ctx, site.AccessLog, lines)
	minute := time.Now().UTC().Truncate(time.Minute)
	timer := time.NewTimer(time.Until(minute.Add(time.Minute + 2*time.Second)))
	defer timer.Stop()
	summary := newWebMinute()
	next := newWebMinute()
	first := true
	var lastStatus string
	var lastReport time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-lines:
			request, ok := parsers.ParseWebAccess(line)
			if !ok {
				summary.invalid++
			} else {
				if !site.TrustedSignals {
					request.Country, request.Browser = "", ""
				}
				switch bucket := request.At.UTC().Truncate(time.Minute); {
				case bucket.Equal(minute):
					summary.add(request)
				case bucket.Equal(minute.Add(time.Minute)):
					next.add(request)
				}
			}
		case <-timer.C:
			status := webSourceStatus(site)
			if status == "enabled" && summary.requests == 0 && summary.invalid > 0 {
				status = "degraded"
			}
			if status != lastStatus || time.Since(lastReport) >= 5*time.Minute {
				if a.push(model.Event{Ts: time.Now().UTC(), Module: "web", Type: "web.source_status", Severity: "info",
					Attrs: map[string]string{"site": site.Site, "service": site.Server, "status": status,
						"cpuConfigured": strconv.FormatBool(site.CPUUnit != "")}}) {
					lastStatus, lastReport = status, time.Now()
				}
			}
			if !first && status == "enabled" {
				a.push(summary.event(site.Site, minute))
			}
			first = false
			previous := minute
			minute = time.Now().UTC().Truncate(time.Minute)
			timer.Reset(time.Until(minute.Add(time.Minute + 2*time.Second)))
			summary = newWebMinute()
			if minute.Equal(previous.Add(time.Minute)) {
				summary = next
			}
			next = newWebMinute()
		}
	}
}

func webSourceStatus(site config.WebSite) string {
	return detect.WebSiteConfigStatus("/proc", site.Server, site.Site, site.AccessLog)
}
