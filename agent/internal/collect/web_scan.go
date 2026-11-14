package collect

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ScanWebRoot runs one read-only ClamAV scan and returns only the verdict.
func ScanWebRoot(ctx context.Context, path string) string {
	if !strings.HasPrefix(path, "/var/www/") || filepath.Clean(path) != path {
		return "invalid-root"
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return "invalid-root"
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return "invalid-root"
	}
	binary := "/usr/bin/clamscan"
	if _, err := os.Stat(binary); err != nil {
		return "scanner-unavailable"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--recursive", "--no-summary",
		"--follow-file-symlinks=0", "--follow-dir-symlinks=0", "--cross-fs=no",
		"--max-filesize=25M", "--max-scansize=75M", "--fail-if-cvd-older-than=7", "--", path)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	err = cmd.Run()
	if err == nil {
		return "no-detections"
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "detected"
	}
	if ctx.Err() != nil {
		return "interrupted"
	}
	return "scanner-error"
}
