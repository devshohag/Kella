package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/parsers"
)

type windowsChannel struct {
	name, key, selector string
	enabled             bool
}

type platformAgent struct{}

func (a *Agent) windowsChannels() []windowsChannel {
	return []windowsChannel{
		{parsers.WindowsSecurityLog, "windows-security-log", "(EventID=4624 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=4688)", a.cfg.Windows.SecurityLog},
		{parsers.WindowsSystemLog, "windows-system-log", "EventID=7045", a.cfg.Windows.SystemLog},
		{parsers.WindowsDefenderLog, "windows-defender-log", "(EventID=1009 or EventID=1010 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119)", a.cfg.Windows.Defender},
	}
}

func (a *Agent) configurePlatform() {
	a.runner.StateDir = a.cfg.StatePath
	a.runner.MaxBlockedIPs = a.cfg.Actions.MaxBlockedIPs
	// The installer keeps agent credentials, checkpoints and the queue in a restricted directory.
	a.runner.RequireSigned = true
}

func (a *Agent) preparePlatform(ctx context.Context) func() {
	a.runner.FirewallPolicy = a.api.FirewallPolicy
	a.runner.CheckSource = func(name string) (string, error) {
		if name == "proc" && collect.Take(&collect.CPUSampler{}).UptimeSec > 0 {
			return "Windows uptime source available", nil
		}
		for _, channel := range a.windowsChannels() {
			if channel.key == name {
				if !channel.enabled {
					return "", errors.New("Windows source disabled in agent configuration")
				}
				if status := collect.WindowsLogStatus(ctx, channel.name); status != "available" {
					return "", fmt.Errorf("Windows Event Log %s", status)
				}
				return "Windows Event Log readable", nil
			}
		}
		return "", errors.New("Windows diagnostic source unavailable")
	}
	if a.cfg.Windows.FirewallPort != 0 && !a.cfg.Actions.DryRun {
		if err := a.runner.EnableWindowsFirewall(a.cfg.Windows.FirewallPort); err != nil {
			slog.Warn("Windows firewall unavailable", "err", err)
		}
	}
	return a.runner.CloseWindowsFirewall
}

func (a *Agent) startPlatform(start func(func(context.Context))) {
	for _, channel := range a.windowsChannels() {
		if channel.enabled {
			start(func(ctx context.Context) { a.followWindowsChannel(ctx, channel) })
		}
	}
	if len(a.cfg.FileIntegrity.Paths) > 0 {
		start(a.fileIntegrityLoop)
	}
	if len(a.cfg.MonitoredServices) > 0 {
		start(a.serviceLoop)
	}
	if a.runner.WindowsFirewallAvailable() {
		start(a.runner.ExpireWindowsFirewall)
	}
}

func (a *Agent) platformFacts(ctx context.Context) ([]string, []string, map[string]string) {
	detected := []string{"Windows"}
	capabilities := map[string]string{"platform.windows": "available", "version.windows": strings.TrimPrefix(osName(), "Windows "), "source.windows.metrics": "available",
		"executor.windows_rdp_firewall": "needs-configuration", "source.windows.file_integrity": "needs-configuration", "source.windows.services": "needs-configuration"}
	for _, channel := range a.windowsChannels() {
		status := "needs-configuration"
		if channel.enabled {
			status = collect.WindowsLogStatus(ctx, channel.name)
		}
		capabilities["source."+channel.key] = status
	}
	if a.cfg.Windows.FirewallPort != 0 && !a.cfg.Actions.DryRun {
		capabilities["executor.windows_rdp_firewall"] = "degraded"
		if a.runner.WindowsFirewallAvailable() {
			capabilities["executor.windows_rdp_firewall"] = "available"
		}
	}
	if len(a.cfg.FileIntegrity.Paths) > 0 {
		capabilities["source.windows.file_integrity"] = "available"
		for _, path := range a.cfg.FileIntegrity.Paths {
			root, err := openIntegrityRoot(filepath.Dir(path))
			if err != nil {
				capabilities["source.windows.file_integrity"] = "degraded"
				break
			}
			root.Close()
			if _, err := os.Lstat(path); err != nil {
				capabilities["source.windows.file_integrity"] = "degraded"
				break
			}
		}
	}
	if len(a.cfg.MonitoredServices) > 0 {
		capabilities["source.windows.services"] = "available"
		for _, name := range a.cfg.MonitoredServices {
			if platformServiceState(ctx, name) == collect.ServiceUnknown {
				capabilities["source.windows.services"] = "degraded"
			} else {
				detected = append(detected, name)
			}
		}
	}
	return detected, []string{"server"}, capabilities
}

func platformServiceState(ctx context.Context, name string) collect.ServiceState {
	if ctx.Err() != nil {
		return collect.ServiceUnknown
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return collect.ServiceUnknown
	}
	defer windows.CloseServiceHandle(scm)
	serviceName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return collect.ServiceUnknown
	}
	service, err := windows.OpenService(scm, serviceName, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return collect.ServiceUnknown
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var size uint32
	err = windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &size)
	if err == nil {
		switch status.CurrentState {
		case windows.SERVICE_RUNNING:
			return collect.ServiceUp
		case windows.SERVICE_STOPPED, windows.SERVICE_PAUSED:
			return collect.ServiceDown
		}
	}
	return collect.ServiceUnknown
}

func osName() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("Windows %d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
}

func ramMb() int { return collect.RAMMb() }
