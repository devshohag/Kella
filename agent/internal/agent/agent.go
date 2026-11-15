// Package agent wires collectors, parsers, the cloud client and actuators together.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/devshohag/kella/agent/internal/actuators"
	"github.com/devshohag/kella/agent/internal/client"
	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/detect"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/queue"
	"github.com/devshohag/kella/agent/internal/tail"
)

const Version = "0.1.0"

type Agent struct {
	cfg      *config.Config
	api      *client.Client
	runner   *actuators.Runner
	serverID string
	authLog  string
	mailLog  string

	queue *queue.Queue
}

func New(cfg *config.Config) (*Agent, error) {
	u, err := url.Parse(cfg.CloudURL)
	if err != nil {
		return nil, fmt.Errorf("cloudUrl: %w", err)
	}
	runner, err := actuators.NewRunner(cfg.Actions.DryRun, cfg.Actions.RequireSigned,
		cfg.Actions.CommandPublicKey, cfg.Actions.Allowlist, u.Hostname())
	if err != nil {
		return nil, err
	}
	runner.AllowlistPath = "/etc/kella/allowlist"
	runner.MaxBlockedIPs = cfg.Actions.MaxBlockedIPs
	runner.SiteCPUUnits = make(map[string]string)
	runner.VoiceTrunks = make(map[string]bool)
	for _, trunk := range cfg.Voice.RestrictTrunks {
		runner.VoiceTrunks[trunk] = true
	}
	runner.SiteScanRoots = make(map[string]string)
	runner.StateDir = cfg.StatePath
	for _, site := range cfg.WebSites {
		if site.CPUUnit != "" {
			runner.SiteCPUUnits[site.Site] = site.CPUUnit
		}
		if site.ScanRoot != "" {
			runner.SiteScanRoots[site.Site] = site.ScanRoot
		}
	}
	authLog := detect.AuthLogPath(cfg.Logs.Auth, "/var/log/auth.log", "/var/log/secure")
	q, err := queue.Open(filepath.Join(cfg.StatePath, "queue"))
	if err != nil {
		return nil, err
	}
	return &Agent{cfg: cfg, api: client.New(cfg.CloudURL, ""), runner: runner, queue: q, authLog: authLog,
		mailLog: detect.MailLogPath(cfg.Logs.Mail)}, nil
}

func (a *Agent) Run(ctx context.Context) error {
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	a.runner.ServerID = a.serverID
	if a.cfg.Logs.Auth == "auto" && detect.AuthSourceStatus(ctx, a.authLog) != "enabled" &&
		detect.AuthSourceStatus(ctx, "journald") == "enabled" {
		a.authLog = "journald"
	}
	a.runner.CheckSource = func(name string) (string, error) {
		return detect.CheckSource(name, "/proc", a.authLog, a.mailLog)
	}
	a.runner.CheckSenderAccess = detect.CheckPostfixSenderAccess
	if path := a.cfg.Actions.DovecotPasswdFile; path != "" {
		a.runner.ResetMailbox = actuators.DovecotPasswdFileReset(path)
	}
	a.runner.FirewallStatePath = filepath.Join(a.cfg.StatePath, "firewall-"+a.serverID+".json")
	a.runner.FirewallPolicy = a.api.FirewallPolicy
	if err := a.runner.EnsureFirewall(ctx); err != nil {
		slog.Warn("initialize firewall", "err", err)
	}
	a.reportFacts(ctx)

	var wg sync.WaitGroup
	start := func(f func(context.Context)) { wg.Add(1); go func() { defer wg.Done(); f(ctx) }() }
	start(a.heartbeatLoop)
	start(a.flushLoop)
	start(a.commandLoop)
	start(a.factsLoop)
	if len(a.cfg.FileIntegrity.Paths) > 0 {
		start(a.fileIntegrityLoop)
	}
	if len(a.cfg.MonitoredServices) > 0 {
		start(a.serviceLoop)
	}
	if collect.HasPackageUpdateSource() {
		start(a.packageUpdatesLoop)
	}
	if a.authLog == "journald" {
		start(a.followAuthJournal)
	} else {
		start(func(ctx context.Context) { a.followLog(ctx, a.authLog, parsers.ParseAuthLine) })
	}
	mailParser := parsers.NewMailParser()
	start(func(ctx context.Context) { a.followLog(ctx, a.mailLog, mailParser.Parse) })
	start(a.mailQueueLoop)
	for _, site := range a.cfg.WebSites {
		start(func(ctx context.Context) { a.followWebLog(ctx, site) })
	}
	start(a.scanWebSites)
	location := time.Local
	if a.cfg.Voice.Timezone != "" {
		if zone, err := time.LoadLocation(a.cfg.Voice.Timezone); err == nil {
			location = zone
		}
	}
	trunks := make(map[string]bool, len(a.cfg.Voice.Trunks))
	for _, trunk := range a.cfg.Voice.Trunks {
		trunks[trunk] = true
	}
	if a.cfg.Voice.Provider == "freeswitch" {
		start(func(ctx context.Context) { a.followFreeSwitch(ctx, trunks) })
	} else {
		start(func(ctx context.Context) {
			a.followLog(ctx, a.cfg.Voice.SecurityLog, func(line string, _ time.Time) *model.Event {
				return parsers.ParseAsteriskSecurity(line, location, a.cfg.Voice.Accounts)
			})
		})
		start(func(ctx context.Context) {
			a.followLog(ctx, a.cfg.Voice.CallLog, func(line string, _ time.Time) *model.Event {
				return parsers.ParseAsteriskCEL(line, location, trunks)
			})
		})
	}

	<-ctx.Done()
	wg.Wait()
	return nil
}

func (a *Agent) ensureEnrolled(ctx context.Context) error {
	if saved, err := readCredentials(a.cfg.TokenPath); err == nil {
		if saved.CommandPublicKey != "" {
			if err := a.runner.SetPublicKey(saved.CommandPublicKey); err != nil {
				return fmt.Errorf("load command signing key: %w", err)
			}
		}
		a.serverID = saved.ServerID
		a.api.SetToken(saved.AgentToken)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load credentials: %w", err)
	}
	if a.cfg.EnrollmentKey == "" {
		return errors.New("not enrolled and no enrollmentKey in config")
	}
	host, _ := os.Hostname()
	res, err := a.api.Enroll(ctx, model.EnrollRequest{
		EnrollmentKey: a.cfg.EnrollmentKey,
		Hostname:      host,
		OS:            osName(),
		CPUCount:      runtime.NumCPU(),
		RAMMb:         ramMb(),
		AgentVersion:  Version,
	})
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if res.CommandPublicKey != "" {
		if err := a.runner.SetPublicKey(res.CommandPublicKey); err != nil {
			return fmt.Errorf("load enrolled command signing key: %w", err)
		}
	}
	if err := saveCredentials(a.cfg.TokenPath, *res); err != nil {
		return err
	}
	a.serverID = res.ServerID
	a.api.SetToken(res.AgentToken)
	slog.Info("enrolled", "serverId", res.ServerID)
	return nil
}

func (a *Agent) reportFacts(ctx context.Context) {
	d, g := detect.Run("/proc")
	capabilities := detect.Capabilities(ctx, d, "/proc", a.authLog, a.mailLog, a.runner.SenderAccessPath, a.cfg.Actions.DryRun, len(a.runner.PublicKey) != 0)
	detect.AddVoiceCapabilities(capabilities, d, a.cfg.Voice.Provider, a.cfg.Voice.SecurityLog, a.cfg.Voice.CallLog,
		a.cfg.Voice.EventSocketPort != 0, len(a.runner.VoiceTrunks) > 0 && !a.runner.DryRun && len(a.runner.PublicKey) != 0)
	if err := a.api.PutFacts(ctx, model.Facts{Detected: d, Guards: g, Capabilities: capabilities}); err != nil {
		slog.Warn("report facts", "err", err)
		return
	}
	slog.Info("facts reported", "detected", d, "guards", g)
}

func (a *Agent) factsLoop(ctx context.Context) {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.reportFacts(ctx)
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	const sampleInterval = 15 * time.Second
	var cpu collect.CPUSampler
	cpu.CPUPct() // prime
	deadline := time.Now().Add(a.cfg.HeartbeatInterval)
	delay := min(sampleInterval, a.cfg.HeartbeatInterval)
	t := time.NewTimer(delay)
	defer t.Stop()
	var window collect.Window
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			snap := collect.Take(&cpu)
			window.Add(snap)
			if !now.Before(deadline) {
				a.push(model.Event{Ts: now.UTC(), Module: "server", Type: model.TypeHeartbeat, Severity: "info", Attrs: window.Average().Attrs()})
				window = collect.Window{}
				deadline = now.Add(a.cfg.HeartbeatInterval)
			}
			t.Reset(min(sampleInterval, time.Until(deadline)))
		}
	}
}

func (a *Agent) followLog(ctx context.Context, path string, parse func(string, time.Time) *model.Event) {
	if path == "" {
		return
	}
	lines := make(chan string, 1024)
	go tail.Follow(ctx, path, lines)
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-lines:
			if ev := parse(line, time.Now().UTC()); ev != nil {
				a.push(*ev)
			}
		}
	}
}

func (a *Agent) push(ev model.Event) bool {
	if ev.ID == "" {
		ev.ID = newID()
	}
	if err := a.queue.Push(ev); err != nil {
		slog.Error("persist event", "err", err)
		return false
	}
	return true
}
func (a *Agent) flushLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.flush(ctx)
		}
	}
}

func (a *Agent) flush(ctx context.Context) {
	batch, err := a.queue.Peek()
	if err != nil {
		slog.Error("read event queue", "err", err)
		return
	}
	if len(batch.Events) == 0 {
		return
	}
	if err := a.api.SendEvents(ctx, model.EventBatch{AgentVersion: Version, ServerID: a.serverID, SentAt: time.Now().UTC(), Events: batch.Events}); err != nil {
		slog.Warn("send events", "err", err, "buffered", len(batch.Events))
		return
	}
	if err := a.queue.Ack(batch); err != nil {
		slog.Error("acknowledge event queue", "err", err)
	}
}
func (a *Agent) commandLoop(ctx context.Context) {
	journal := commandJournal{dir: filepath.Join(a.cfg.StatePath, "commands", a.serverID)}
	if err := os.MkdirAll(journal.dir, 0o700); err != nil {
		slog.Error("initialize command journal", "err", err)
		return
	}
	for _, dir := range []string{journal.dir, filepath.Dir(journal.dir), a.cfg.StatePath} {
		if err := syncJournal(dir); err != nil {
			slog.Error("sync command journal", "err", err)
			return
		}
	}
	for ctx.Err() == nil {
		if err := journal.flush(ctx, a.api.Ack); err != nil {
			slog.Warn("retry command acknowledgement", "err", err)
		}
		cmds, err := a.api.PollCommands(ctx, 30)
		if err != nil {
			slog.Warn("poll commands", "err", err)
			sleep(ctx, 10*time.Second)
			continue
		}
		for _, c := range cmds {
			if err := a.runner.VerifyEnvelope(c); err != nil {
				slog.Warn("reject command", "err", err)
				continue
			}
			if err := journal.execute(ctx, c, a.runner.Execute); err != nil {
				slog.Error("record command", "err", err)
			}
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func ramMb() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var kb int
	_, _ = fmt.Sscanf(strings.SplitN(string(b), "\n", 2)[0], "MemTotal: %d kB", &kb)
	return kb / 1024
}
