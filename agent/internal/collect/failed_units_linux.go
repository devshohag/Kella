package collect

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// FailedUnits lists systemd units in failed state (Phase E). Empty slice with
// nil error means systemd answered and nothing is failed; error means the
// state is unknown (no systemd, no permission) and callers must not alert.
func FailedUnits(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", "--system",
		"list-units", "--failed", "--no-legend", "--plain", "--no-pager")
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	command.WaitDelay = 250 * time.Millisecond
	output, err := command.Output()
	if err != nil {
		return nil, err
	}
	return ParseFailedUnits(string(output)), nil
}

// ParseFailedUnits extracts unit names from `systemctl list-units --failed`
// plain output: first field per line, only *.service/.socket/.timer/.mount/.path.
func ParseFailedUnits(output string) []string {
	units := []string{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit := fields[0]
		for _, suffix := range []string{".service", ".socket", ".timer", ".mount", ".path"} {
			if strings.HasSuffix(unit, suffix) && len(unit) <= 128 {
				units = append(units, unit)
				break
			}
		}
		if len(units) >= 50 {
			break
		}
	}
	return units
}
