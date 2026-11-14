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
)

// Capabilities reports only what the agent can verify without changing host state.
func Capabilities(ctx context.Context, detected []string, procRoot, authLog, mailLog, senderAccessPath string, dryRun, signingKeyReady bool) map[string]string {
	if runtime.GOOS != "linux" {
		return map[string]string{"host.proc": "unsupported"}
	}
	facts := map[string]string{
		"host.proc":       readable(filepath.Join(procRoot, "uptime")),
		"source.auth_log": readable(authLog),
		"source.mail_log": readable(mailLog),
		"executor.nft":    nftCapability(ctx, dryRun, signingKeyReady, runProbe),
		"executor.sender": senderCapability(senderAccessPath, dryRun, signingKeyReady),
	}
	addServiceCapabilities(ctx, facts, detected, probeVersion)
	activeConfigStatus(procRoot, facts, detected, postfixDefaultConfig(ctx, runProbe))
	return facts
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
	return readable(path), nil
}

func readable(path string) string {
	if path == "" {
		return "needs-configuration"
	}
	info, err := os.Stat(path)
	if err != nil {
		return fileStatus(err)
	}
	if !info.Mode().IsRegular() {
		return "unsupported"
	}
	file, err := os.Open(path)
	if err != nil {
		return fileStatus(err)
	}
	defer file.Close()
	var probe [1]byte
	if _, err := file.Read(probe[:]); err != nil && !errors.Is(err, io.EOF) {
		return fileStatus(err)
	}
	return "enabled"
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
