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
	"sync"
	"sync/atomic"
	"time"

	"github.com/devshohag/kella/agent/internal/actuators"
	"github.com/devshohag/kella/agent/internal/client"
	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/mailfilter"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/queue"
)

var Version = "0.1.0"

type Agent struct {
	platformAgent
	cfg      *config.Config
	api      *client.Client
	runner   *actuators.Runner
	serverID string
	authLog  string
	mailLog  string

	queue                *queue.Queue
	filter               *mailfilter.Client
	mailDockerStatus     sync.Map
	databaseDockerStatus sync.Map
	factsDirty           atomic.Bool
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
	q, err := queue.Open(filepath.Join(cfg.StatePath, "queue"))
	if err != nil {
		return nil, err
	}
	runner.TrustedSSHPath = filepath.Join(cfg.StatePath, "trusted-ssh-ips.json")
	a := &Agent{cfg: cfg, api: client.New(cfg.CloudURL, ""), runner: runner, queue: q}
	a.configurePlatform()
	if cfg.MailFilter.Endpoint != "" {
		a.filter, err = mailfilter.New(cfg.MailFilter.Endpoint, cfg.MailFilter.Adapter, os.Getenv(cfg.MailFilter.TokenEnv))
		if err != nil {
			return nil, err
		}
		if cfg.MailFilter.AllowControls {
			a.runner.MailFilterAction = a.filter.Execute
		}
	}
	return a, nil
}

func (a *Agent) Run(ctx context.Context) error {
	if err := a.ensureEnrolled(ctx); err != nil {
		return err
	}
	a.runner.ServerID = a.serverID
	platformCleanup := a.preparePlatform(ctx)
	defer platformCleanup()
	a.reportFacts(ctx)

	var wg sync.WaitGroup
	start := func(f func(context.Context)) { wg.Add(1); go func() { defer wg.Done(); f(ctx) }() }
	start(a.heartbeatLoop)
	start(a.flushLoop)
	start(a.commandLoop)
	start(a.factsLoop)
	a.startPlatform(start)
	if a.filter != nil {
		defer a.filter.Close()
		start(a.mailFilterLoop)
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
	osLabel, cpuCount, memory := osName(), runtime.NumCPU(), ramMb()
	if a.cfg.Kubernetes.Cluster != "" {
		host, osLabel, cpuCount, memory = a.cfg.Kubernetes.Cluster, "kubernetes", 0, 0
	}
	res, err := a.api.Enroll(ctx, model.EnrollRequest{
		EnrollmentKey: a.cfg.EnrollmentKey,
		Hostname:      host,
		OS:            osLabel,
		CPUCount:      cpuCount,
		RAMMb:         memory,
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
	d, g, capabilities := a.platformFacts(ctx)
	if a.filter != nil {
		capabilities["collector.mail_filter"] = "configured"
		if a.cfg.MailFilter.AllowControls && !a.cfg.Actions.DryRun {
			capabilities["executor.mail_filter"] = "available"
		}
	}
	if err := a.api.PutFacts(ctx, model.Facts{Detected: d, Guards: g, Capabilities: capabilities}); err != nil {
		slog.Warn("report facts", "err", err)
		a.factsDirty.Store(true)
		return
	}
	slog.Info("facts reported", "detected", d, "guards", g)
}

func (a *Agent) factsLoop(ctx context.Context) {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	refresh := time.NewTicker(time.Minute)
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.factsDirty.Store(false)
			a.reportFacts(ctx)
		case <-refresh.C:
			if a.factsDirty.Swap(false) {
				a.reportFacts(ctx)
			}
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	if a.cfg.Kubernetes.Cluster != "" {
		ticker := time.NewTicker(a.cfg.HeartbeatInterval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			a.push(model.Event{Ts: time.Now().UTC(), Module: "server", Type: model.TypeHeartbeat, Severity: "info"})
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
		return
	}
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

func (a *Agent) push(ev model.Event) bool {
	if ev.Type == model.TypeSSHAuthSuccess && ev.SourceIP != "" && a.runner.TrustedSSHPath != "" {
		if err := actuators.RecordTrustedSSHIP(a.runner.TrustedSSHPath, ev.SourceIP, ev.Ts); err != nil {
			slog.Warn("record trusted SSH IP", "err", err)
		}
	}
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
	platform := runtime.GOOS
	if a.cfg.Kubernetes.Cluster != "" {
		platform = "kubernetes"
	}
	if err := a.api.SendEvents(ctx, model.EventBatch{AgentVersion: Version, ServerID: a.serverID, SentAt: time.Now().UTC(), Events: batch.Events, SchemaVersion: 1, Platform: platform}); err != nil {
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
