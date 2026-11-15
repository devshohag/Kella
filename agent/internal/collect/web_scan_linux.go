package collect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type WebDetection struct {
	Path string
	Hash string
}

const WebScanMaxFile = 25 * 1024 * 1024

var webScanPath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$`)

func ValidWebScanPath(path string) bool {
	return len(path) <= 512 && webScanPath.MatchString(path) && filepath.IsLocal(path) &&
		filepath.Clean(path) == path && path != "."
}

// ScanWebRoot reports bounded detections using site-relative paths and content hashes.
func ScanWebRoot(ctx context.Context, path string) (string, []WebDetection) {
	relative, belowWeb := strings.CutPrefix(path, "/var/www/")
	if !belowWeb || !ValidWebScanPath(relative) {
		return "invalid-root", nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return "invalid-root", nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return "invalid-root", nil
	}
	binary := "/usr/bin/clamscan"
	if _, err := os.Stat(binary); err != nil {
		return "scanner-unavailable", nil
	}
	if _, err := os.Stat("/usr/bin/systemd-run"); err != nil {
		return "scanner-unavailable", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute+5*time.Second)
	defer cancel()
	cmd := clamScanCommand(ctx, "5min", "--recursive", "--no-summary", "--infected",
		"--follow-file-symlinks=0", "--follow-dir-symlinks=0", "--cross-fs=no",
		"--max-filesize=25M", "--max-scansize=75M", "--max-dir-recursion=24",
		`--exclude-dir=(^|/)\.git$`, "--fail-if-cvd-older-than=7", "--", path)
	buffer := &scanOutput{}
	cmd.Stdout, cmd.Stderr = buffer, buffer
	err = cmd.Run()
	if ctx.Err() != nil {
		return "interrupted", nil
	}
	if buffer.overflow {
		return "output-limit", nil
	}
	if err == nil {
		return "no-detections", nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && hasClamDetection(buffer.String()) {
		return "detected", scanDetections(ctx, path, buffer.String())
	}
	if strings.Contains(buffer.String(), "Virus database is older than") {
		return "stale-signatures", nil
	}
	return "scanner-error", nil
}

func scanDetections(ctx context.Context, path, output string) []WebDetection {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil
	}
	defer root.Close()
	var findings []WebDetection
	seen := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		file, _, ok := strings.Cut(line, ": ")
		relative, inside := strings.CutPrefix(file, path+"/")
		if !ok || !inside || !strings.HasSuffix(line, " FOUND") || !ValidWebScanPath(relative) || seen[relative] {
			continue
		}
		seen[relative] = true
		if len(seen) > 20 || ctx.Err() != nil {
			break
		}
		handle, err := root.OpenFile(relative, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		hash, err := WebFileHash(handle)
		handle.Close()
		if err == nil {
			findings = append(findings, WebDetection{Path: relative, Hash: hash})
		}
	}
	return findings
}

func WebFileHash(file *os.File) (string, error) {
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > WebScanMaxFile {
		return "", errors.New("unsupported scan file")
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, WebScanMaxFile+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || size != before.Size() || size != after.Size() || before.ModTime() != after.ModTime() {
		return "", errors.New("file changed during verification")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func ConfirmWebDetection(ctx context.Context, file *os.File) bool {
	ctx, cancel := context.WithTimeout(ctx, 65*time.Second)
	defer cancel()
	cmd := clamScanCommand(ctx, "60s", "--no-summary", "--infected",
		"--max-filesize=25M", "--max-scansize=75M", "--fail-if-cvd-older-than=7", "-")
	output := &scanOutput{}
	cmd.Stdout, cmd.Stderr = output, output
	cmd.Stdin = io.LimitReader(file, WebScanMaxFile+1)
	var exit *exec.ExitError
	return errors.As(cmd.Run(), &exit) && exit.ExitCode() == 1 && ctx.Err() == nil &&
		!output.overflow && hasClamDetection(output.String())
}

func clamScanCommand(ctx context.Context, duration string, args ...string) *exec.Cmd {
	options := []string{"--system", "--quiet", "--wait", "--pipe", "--collect", "--unit=kella-web-scan",
		"--property=MemoryMax=2G", "--property=CPUQuota=50%", "--property=RuntimeMaxSec=" + duration,
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=PrivateNetwork=yes",
		"--property=NoNewPrivileges=yes", "--setenv=LC_ALL=C", "--", "/usr/bin/clamscan"}
	command := exec.CommandContext(ctx, "/usr/bin/systemd-run", append(options, args...)...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	return command
}

func hasClamDetection(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasSuffix(line, " FOUND") {
			return true
		}
	}
	return false
}

type scanOutput struct {
	bytes.Buffer
	overflow bool
	limit    int
}

func (b *scanOutput) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = 256 * 1024
	}
	if b.Len()+len(p) > limit {
		b.overflow = true
		return 0, errors.New("scanner output limit")
	}
	return b.Buffer.Write(p)
}
