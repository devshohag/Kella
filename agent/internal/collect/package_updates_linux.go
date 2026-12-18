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
	for _, tool := range []string{"dnf", "yum", "zypper"} {
		if _, err := exec.LookPath(tool); err == nil {
			return true
		}
	}
	return false
}

// PackageUpdates reads the package manager's existing local metadata:
// apt-check on Debian/Ubuntu/Raspberry Pi OS, dnf --cacheonly on
// AlmaLinux/Rocky/RHEL/Oracle/CloudLinux/Fedora/Amazon Linux 2023,
// yum --cacheonly on legacy CentOS 7/CloudLinux 7/Amazon Linux 2,
// zypper --no-refresh on openSUSE Leap. It never refreshes metadata
// over the network; if the security count cannot be read honestly
// (e.g. no yum security plugin) it returns an error instead of guessing.
func PackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if _, err := os.Stat(aptCheckPath); err != nil {
		if _, err := exec.LookPath("dnf"); err == nil {
			return dnfPackageUpdates(ctx)
		}
		if _, err := exec.LookPath("yum"); err == nil {
			return yumPackageUpdates(ctx)
		}
		return zypperPackageUpdates(ctx)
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
	return rpmCount(ctx, "dnf", args, updatesExit)
}

// yumPackageUpdates is the legacy path (CentOS 7, CloudLinux 7, Amazon
// Linux 2): same check-update exit-100 contract as dnf. The security count
// needs the yum security plugin / updateinfo metadata; without it the
// probe errors and counts report unavailable rather than a made-up zero.
func yumPackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	total, err := rpmCount(ctx, "yum", []string{"-q", "--cacheonly", "check-update"}, true)
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	security, err := rpmCount(ctx, "yum", []string{"-q", "--cacheonly", "updateinfo", "list", "security"}, false)
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	if security > total {
		security = total
	}
	return PackageUpdateCounts{Total: total, Security: security}, nil
}

func rpmCount(ctx context.Context, tool string, args []string, updatesExit bool) (uint32, error) {
	command := exec.CommandContext(ctx, tool, args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output dnfProbeOutput
	command.Stdout = &output
	err := command.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !(updatesExit && errors.As(err, &exitErr) && exitErr.ExitCode() == 100) {
			return 0, fmt.Errorf("read local %s update counts: %w", tool, err)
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

// zypperPackageUpdates counts pending updates and security patches on
// openSUSE Leap from local metadata only (--no-refresh).
func zypperPackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	total, err := zypperCount(ctx, []string{"--non-interactive", "--no-refresh", "list-updates"})
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	security, err := zypperPatchCount(ctx)
	if err != nil {
		return PackageUpdateCounts{}, err
	}
	if security > total {
		security = total
	}
	return PackageUpdateCounts{Total: total, Security: security}, nil
}

func zypperCount(ctx context.Context, args []string) (uint32, error) {
	command := exec.CommandContext(ctx, "zypper", args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output dnfProbeOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return 0, fmt.Errorf("read local zypper update counts: %w", err)
	}
	return parseZypperCount(string(output)), nil
}

func zypperPatchCount(ctx context.Context) (uint32, error) {
	command := exec.CommandContext(ctx, "zypper", "--non-interactive", "--no-refresh", "list-patches", "--category", "security")
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output dnfProbeOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return 0, fmt.Errorf("read local zypper patch counts: %w", err)
	}
	return parseZypperPatchCount(string(output)), nil
}

// parseZypperPatchCount counts list-patches rows whose Status is "needed".
func parseZypperPatchCount(output string) uint32 {
	var count uint32
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 6 {
			continue
		}
		if strings.TrimSpace(fields[5]) == "needed" {
			count++
		}
	}
	return count
}

// parseZypperCount counts table rows zypper marks with status "v"
// (available update/patch), skipping headers and separator lines.
func parseZypperCount(output string) uint32 {
	var count uint32
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "v |") || strings.HasPrefix(line, "v|") {
			count++
		}
	}
	return count
}
