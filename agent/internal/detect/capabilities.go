package detect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func AddVoiceCapabilities(facts map[string]string, detected []string, provider, securityLog, callLog string, socketConfigured, restrictConfigured bool) {
	if len(detected) == 0 {
		return
	}
	if provider == "freeswitch" && slices.Contains(detected, "freeswitch") {
		facts["source.voice_event_socket"] = "needs-configuration"
		if socketConfigured {
			facts["source.voice_event_socket"] = "available"
		}
		facts["executor.voice_trunk"] = "unsupported"
	} else if slices.Contains(detected, "asterisk") {
		facts["source.voice_security"] = readable(securityLog)
		facts["source.voice_calls"] = readable(callLog)
		facts["executor.voice_trunk"] = "needs-configuration"
		if restrictConfigured {
			facts["executor.voice_trunk"] = "available"
		}
	} else if slices.Contains(detected, "freeswitch") || slices.Contains(detected, "kamailio") {
		facts["source.voice_security"] = "unsupported"
		facts["source.voice_calls"] = "unsupported"
		facts["executor.voice_trunk"] = "unsupported"
	}
}

// Capabilities reports only what the agent can verify without changing host state.
func Capabilities(ctx context.Context, detected []string, procRoot, authLog, mailLog, senderAccessPath string, dryRun, signingKeyReady bool) map[string]string {
	if runtime.GOOS != "linux" {
		return map[string]string{"host.proc": "unsupported"}
	}
	facts := map[string]string{
		"host.proc":       readable(filepath.Join(procRoot, "uptime")),
		"source.auth_log": AuthSourceStatus(ctx, authLog),
		"source.mail_log": readable(mailLog),
		"executor.nft":    nftCapability(ctx, dryRun, signingKeyReady, runProbe),
		"executor.sender": senderCapability(senderAccessPath, dryRun, signingKeyReady),
	}
	addServiceCapabilities(ctx, facts, detected, probeVersion)
	activeConfigStatus(procRoot, facts, detected, postfixDefaultConfig(ctx, runProbe))
	return facts
}

// AuthLogPath selects the Linux auth log at startup when configured for auto
// discovery: /var/log/auth.log (Debian family), /var/log/secure (RHEL
// family incl. CloudLinux/Oracle/Amazon), /var/log/messages (openSUSE with
// rsyslog). If none is readable the caller falls back to journald, which
// covers openSUSE/Amazon Linux 2023 default installs.
func AuthLogPath(configured string, candidates ...string) string {
	if configured != "auto" {
		return configured
	}
	for _, candidate := range candidates {
		if readable(candidate) == "enabled" {
			return candidate
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return configured
}

// MailLogPath selects a readable conventional mail log when configured for auto discovery.
func MailLogPath(configured string) string {
	return resolveLogPath(configured, "/var/log/mail.log", "/var/log/maillog")
}

func resolveLogPath(configured, primary, secondary string) string {
	if configured != "auto" {
		return configured
	}
	if readable(primary) != "enabled" && readable(secondary) == "enabled" {
		return secondary
	}
	return primary
}

func AuthSourceStatus(ctx context.Context, source string) string {
	if source != "journald" {
		return readable(source)
	}
	output, status := runProbe(ctx, "journalctl", "--system", "--no-pager", "--lines=1", "--output=json",
		"--output-fields=_COMM", "--", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth")
	if strings.Contains(output, "Permission denied") || strings.Contains(output, "insufficient permissions") {
		return "permission-denied"
	}
	if strings.Contains(output, "No journal files were found") {
		return "needs-configuration"
	}
	if status == "available" {
		return "enabled"
	}
	return status
}

// CheckSource runs one fixed diagnostic against local agent configuration.
func CheckSource(name, procRoot, authLog, mailLog string) (string, error) {
	var path string
	switch name {
	case "proc":
		path = filepath.Join(procRoot, "uptime")
	case "auth-log":
		path = authLog
	case "mail-log":
		path = mailLog
	default:
		return "", fmt.Errorf("unknown diagnostic")
	}
	if runtime.GOOS != "linux" {
		return "unsupported", nil
	}
	if name == "auth-log" {
		return AuthSourceStatus(context.Background(), path), nil
	}
	return readable(path), nil
}

func readable(path string) string {
	file, status := openRegularProbeFile(path)
	if file == nil {
		return status
	}
	defer file.Close()
	var probe [1]byte
	if _, err := file.Read(probe[:]); err != nil && !errors.Is(err, io.EOF) {
		return fileStatus(err)
	}
	return status
}

func readableConfig(path string) string {
	file, status := openRegularProbeFile(path)
	if file != nil {
		file.Close()
	}
	return status
}

func openRegularProbeFile(path string) (*os.File, string) {
	if path == "" {
		return nil, "needs-configuration"
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fileStatus(err)
	}
	if !info.Mode().IsRegular() {
		return nil, "unsupported"
	}
	file, err := openProbeFile(path)
	if err != nil {
		return nil, fileStatus(err)
	}
	opened, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fileStatus(err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return nil, "degraded"
	}
	return file, "enabled"
}

func fileStatus(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission-denied"
	case errors.Is(err, os.ErrNotExist):
		return "needs-configuration"
	default:
		return "degraded"
	}
}

func executor(dryRun, signingKeyReady bool, tools ...string) string {
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if errors.Is(err, os.ErrPermission) {
				return "permission-denied"
			}
			return "needs-configuration"
		}
	}
	if dryRun || !signingKeyReady {
		return "needs-configuration"
	}
	return "available"
}
