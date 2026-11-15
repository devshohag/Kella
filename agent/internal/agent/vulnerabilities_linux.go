package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strconv"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

func (a *Agent) collectVulnerabilities(ctx context.Context) {
	source := collect.OpenDocker(a.cfg.Docker.Socket)
	defer source.Close()
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for ctx.Err() == nil {
		a.scanObservedImages(ctx, source)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) scanObservedImages(ctx context.Context, source *collect.DockerSource) {
	scanner := a.cfg.Docker.Scanner
	status := collect.TrivyDBStatus(scanner.CacheDir, time.Now())
	if status != "available" {
		a.infrastructureEvent("container.scanner", map[string]string{"status": status, "engine": "trivy"})
		return
	}
	read, cancel := context.WithTimeout(ctx, 24*time.Second)
	containers, err := source.Inventory(read)
	cancel()
	if err != nil {
		a.infrastructureEvent("container.scanner", map[string]string{"status": "inventory-limited", "engine": "trivy"})
	}
	for _, digest := range scanner.Images {
		if ctx.Err() != nil {
			return
		}
		var targets []collect.DockerContainer
		for _, container := range containers {
			if container.Digest == digest {
				targets = append(targets, container)
			}
		}
		attrs := map[string]string{"engine": "trivy", "digest": digest, "status": "unobserved"}
		if len(targets) > 0 {
			findings, err := collect.ScanTrivy(ctx, scanner, digest)
			attrs["status"], attrs["findings"] = "available", strconv.Itoa(len(findings))
			if err != nil {
				attrs["status"] = "failed"
				if findings != nil {
					attrs["status"] = "limited"
				}
			}
			for _, item := range findings {
				for _, target := range targets {
					a.queueVulnerability(target, item)
				}
			}
		}
		a.infrastructureEvent("container.scanner", attrs)
	}
}

func (a *Agent) queueVulnerability(target collect.DockerContainer, item collect.Vulnerability) {
	attrs := map[string]string{"container": target.Name, "uid": target.ID, "digest": target.Digest,
		"advisory": item.VulnerabilityID, "package": item.PkgName, "installed": item.InstalledVersion, "risk": item.Severity}
	if item.FixedVersion != "" {
		attrs["fixed"] = item.FixedVersion
	}
	now := time.Now().UTC()
	id := sha256.Sum256([]byte(fmt.Sprintf("trivy:%s:%s:%s:%s:%s:%s:%s", now.Format(time.DateOnly), target.ID, target.Digest,
		item.VulnerabilityID, item.PkgName, item.InstalledVersion, item.FixedVersion)))
	a.push(model.Event{ID: fmt.Sprintf("%x", id), Ts: now, Module: "container", Type: "container.vulnerability", Severity: "info", Attrs: attrs})
}
