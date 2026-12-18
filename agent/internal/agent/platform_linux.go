package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/actuators"
	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/detect"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/tail"
)

func (a *Agent) configurePlatform() {
	runner, cfg := a.runner, a.cfg
	if cfg.Kubernetes.Cluster != "" {
		runner.StateDir = cfg.StatePath
		return
	}
	runner.AllowlistPath = "/etc/kella/allowlist"
	runner.TrustedSSHPath = filepath.Join(cfg.StatePath, "trusted-ssh-ips.json")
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
	a.authLog = detect.AuthLogPath(cfg.Logs.Auth, "/var/log/auth.log", "/var/log/secure", "/var/log/messages")
	a.mailLog = detect.MailLogPath(cfg.Logs.Mail)
}

func (a *Agent) preparePlatform(ctx context.Context) func() {
	if a.cfg.Kubernetes.Cluster != "" {
		return a.prepareKubernetes()
	}
	if a.cfg.Logs.Auth == "auto" && detect.AuthSourceStatus(ctx, a.authLog) != "enabled" &&
		detect.AuthSourceStatus(ctx, "journald") == "enabled" {
		a.authLog = "journald"
	}
	a.runner.CheckSource = func(name string) (string, error) {
		if name == "mail-log" && len(a.cfg.MailDocker.Sources) > 0 {
			for _, source := range a.cfg.MailDocker.Sources {
				state, ok := a.mailDockerStatus.Load(source.Name)
				if !ok || state != "enabled" {
					return "degraded", fmt.Errorf("Docker mail source is not ready")
				}
			}
			return "enabled", nil
		}
		return detect.CheckSource(name, "/proc", a.authLog, a.mailLog)
	}
	a.runner.CheckSenderAccess = detect.CheckPostfixSenderAccess
	if path := a.cfg.Actions.DovecotPasswdFile; path != "" {
		a.runner.ResetMailbox = actuators.DovecotPasswdFileReset(path)
	}
	a.runner.FirewallStatePath = filepath.Join(a.cfg.StatePath, "firewall-"+a.serverID+".json")
	a.runner.FirewallPolicy = a.api.FirewallPolicy
	a.runner.InfrastructureAction = a.changeInfrastructure
	if err := a.runner.EnsureFirewall(ctx); err != nil {
		slog.Warn("initialize firewall", "err", err)
	}
	return func() {}
}

func (a *Agent) startPlatform(start func(func(context.Context))) {
	for _, source := range a.cfg.MailDocker.Sources {
		start(func(ctx context.Context) { a.collectDockerMail(ctx, source) })
	}
	if a.cfg.Runtime.FalcoLog != "" {
		start(a.collectRuntime)
	}
	if a.cfg.Kubernetes.Cluster != "" {
		start(a.collectKubernetes)
		return
	}
	if a.cfg.Docker.Socket != "" {
		start(a.collectDocker)
	}
	if a.cfg.Docker.Scanner.Executable != "" {
		start(a.collectVulnerabilities)
	}
	for _, database := range a.cfg.Databases {
		start(func(ctx context.Context) { a.collectDatabase(ctx, database) })
		if database.AuthDockerContainer != "" {
			start(func(ctx context.Context) { a.collectDockerDatabaseAuth(ctx, database) })
		}
		if database.AuthLog != "" {
			start(func(ctx context.Context) { a.followDatabaseAuth(ctx, database) })
		}
	}
	if len(a.cfg.FileIntegrity.Paths) > 0 {
		start(a.fileIntegrityLoop)
	}
	if len(a.cfg.MonitoredServices) > 0 {
		start(a.serviceLoop)
	}
	start(a.healthLoop)
	start(a.softwareLoop)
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
}

func (a *Agent) platformFacts(ctx context.Context) ([]string, []string, map[string]string) {
	if a.cfg.Kubernetes.Cluster != "" {
		return a.kubernetesFacts(ctx)
	}
	d, g := detect.Run("/proc")
	capabilities := detect.Capabilities(ctx, d, "/proc", a.authLog, a.mailLog, a.runner.SenderAccessPath, a.cfg.Actions.DryRun, len(a.runner.PublicKey) != 0)
	for _, database := range a.cfg.Databases {
		if database.AuthDockerContainer != "" {
			state, exists := a.databaseDockerStatus.Load(database.Name)
			if !exists {
				state = "needs-configuration"
			}
			capabilities["source.database_docker."+database.Name] = state.(string)
		}
	}
	if len(a.cfg.MailDocker.Sources) > 0 {
		capabilities["source.mail_file"] = capabilities["source.mail_log"]
		capabilities["source.mail_log"] = "enabled"
		for _, source := range a.cfg.MailDocker.Sources {
			state, exists := a.mailDockerStatus.Load(source.Name)
			if !exists {
				state = "needs-configuration"
			}
			capabilities["source.mail_docker."+source.Name] = state.(string)
			if state != "enabled" {
				capabilities["source.mail_log"] = "degraded"
			}
		}
	}
	if a.cfg.Docker.Socket != "" && len(a.cfg.Docker.PauseContainers) > 0 && !a.runner.DryRun && len(a.runner.PublicKey) != 0 {
		capabilities["executor.container_control"] = "available"
	}
	detect.AddVoiceCapabilities(capabilities, d, a.cfg.Voice.Provider, a.cfg.Voice.SecurityLog, a.cfg.Voice.CallLog,
		a.cfg.Voice.EventSocketPort != 0, len(a.runner.VoiceTrunks) > 0 && !a.runner.DryRun && len(a.runner.PublicKey) != 0)
	return d, g, capabilities
}

func (a *Agent) followLog(ctx context.Context, path string, parse func(string, time.Time) *model.Event) {
	if path == "" {
		return
	}
	checkpoint := logCheckpoint{path: filepath.Join(a.cfg.StatePath, "tail-"+checkpointName(path)+".json")}
	lines := make(chan tail.Line, 1024)
	go tail.FollowFrom(ctx, path, lines, checkpoint.load())
	save := time.NewTicker(time.Second)
	defer save.Stop()
	var last *tail.Position
	defer func() {
		if last != nil {
			checkpoint.save(*last)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-save.C:
			if last != nil {
				checkpoint.save(*last)
			}
		case line := <-lines:
			if ev := parse(line.Text, time.Now().UTC()); ev != nil && !a.push(*ev) {
				// Leave the position unchanged so the line is read again after a restart.
				continue
			}
			pos := line.Pos
			last = &pos
		}
	}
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

func platformServiceState(ctx context.Context, name string) collect.ServiceState {
	return collect.SystemdState(ctx, name)
}
