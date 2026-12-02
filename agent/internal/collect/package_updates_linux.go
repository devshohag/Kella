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
	info, err := os.Stat(aptCheckPath)
	return err == nil && info.Mode().IsRegular()
}

// PackageUpdates reads the package manager's existing local metadata.
func PackageUpdates(ctx context.Context) (PackageUpdateCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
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
