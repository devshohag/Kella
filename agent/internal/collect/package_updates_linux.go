package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const aptCheckPath = "/usr/lib/update-notifier/apt-check"

type PackageUpdateCounts struct {
	Total    uint32
	Security uint32
}

func HasPackageUpdateSource() bool {
	if info, err := os.Stat(aptCheckPath); err == nil && info.Mode().IsRegular() {
		return true
	}
	_, err := exec.LookPath("dnf")
	return err == nil
}

// PackageUpdates reads the package manager's existing local metadata:
// apt-check on Debian/Ubuntu, dnf --cacheonly on AlmaLinux/Rocky/RHEL.
// It never refreshes metadata over the network.
func PackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if _, err := os.Stat(aptCheckPath); err != nil {
		return dnfPackageUpdates(ctx)
	}
	command := exec.CommandContext(ctx, aptCheckPath)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output packageProbeOutput
	command.Stdout, command.Stderr = &output, &output
	if err := command.Run(); err != nil {
		return PackageUpdateCounts{}, fmt.Errorf("read local package update counts: %w", err)
	}
	return parsePackageUpdates(string(output))
}

func parsePackageUpdates(output string) (PackageUpdateCounts, error) {
	total, security, _ := strings.Cut(strings.TrimSpace(output), ";")
	all, totalErr := strconv.ParseUint(total, 10, 32)
	securityOnly, securityErr := strconv.ParseUint(security, 10, 32)
	if totalErr != nil || securityErr != nil || securityOnly > all {
		return PackageUpdateCounts{}, errors.New("invalid local package update counts")
	}
	return PackageUpdateCounts{Total: uint32(all), Security: uint32(securityOnly)}, nil
}

type packageProbeOutput []byte

func (output *packageProbeOutput) Write(data []byte) (int, error) {
	const limit = 256
	if len(data) > limit-len(*output) {
		return 0, errors.New("package update count output exceeded limit")
	}
	*output = append(*output, data...)
	return len(data), nil
}

// dnfPackageUpdates counts pending updates from cached dnf metadata.
// "dnf check-update" exits 100 when updates exist, 0 when none, 1 on error.
func dnfPackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	total, err := dnfCount(ctx, []string{"-q", "--cacheonly", "check-update"}, true)
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	security, err := dnfCount(ctx, []string{"-q", "--cacheonly", "updateinfo", "list", "--security"}, false)
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	if security > total {
		security = total
	}
	return PackageUpdateCounts{Total: total, Security: security}, nil
}

func dnfCount(ctx context.Context, args []string, updatesExit bool) (uint32, error) {
	command := exec.CommandContext(ctx, "dnf", args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output dnfProbeOutput
	command.Stdout = &output
	err := command.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !(updatesExit && errors.As(err, &exitErr) && exitErr.ExitCode() == 100) {
			return 0, fmt.Errorf("read local dnf update counts: %w", err)
		}
	}
	return parseDnfCount(string(output)), nil
}

// parseDnfCount counts package/advisory lines, skipping blank lines and
// section headers ("Last metadata expiration check", "Obsoleting Packages").
func parseDnfCount(output string) uint32 {
	var count uint32
	obsoleting := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Last metadata expiration") {
			continue
		}
		if line == "Obsoleting Packages" {
			obsoleting = true
			continue
		}
		if obsoleting {
			continue
		}
		// Package lines: "name.arch  version  repo"; advisory lines:
		// "ALSA-2026:1234  Important/Sec.  name-version.arch".
		if fields := strings.Fields(line); len(fields) >= 3 {
			count++
		}
	}
	return count
}

type dnfProbeOutput []byte

func (output *dnfProbeOutput) Write(data []byte) (int, error) {
	const limit = 1 << 20
	if len(data) > limit-len(*output) {
		return 0, errors.New("dnf update count output exceeded limit")
	}
	*output = append(*output, data...)
	return len(data), nil
}
