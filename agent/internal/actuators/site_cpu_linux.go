package actuators

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (r *Runner) setSiteCPU(ctx context.Context, params map[string]string, restore bool) (string, error) {
	site := params["site"]
	unit := r.SiteCPUUnits[site]
	pct, err := strconv.Atoi(params["pct"])
	if unit == "" || unit != "kella-site-"+site+".service" {
		return "", errors.New("site has no dedicated systemd unit configured")
	}
	if err != nil || len(params) != 2 || pct < 10 || pct > 90 {
		return "", errors.New("invalid site CPU quota")
	}
	if r.DryRun {
		return "", errors.New("dry run: site CPU quota unchanged")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	const systemctl = "/usr/bin/systemctl"
	const properties = "--property=LoadState,ActiveState,FragmentPath,CPUQuotaPerSecUSec"
	readQuota := func() (string, error) {
		output, err := r.run(ctx, systemctl, "--system", "show", properties, "--", unit)
		if err != nil {
			return "", errors.New("cannot verify dedicated site service")
		}
		values := map[string]string{}
		for _, line := range strings.Split(output, "\n") {
			key, value, ok := strings.Cut(line, "=")
			if ok {
				values[key] = value
			}
		}
		if values["LoadState"] != "loaded" || values["ActiveState"] != "active" ||
			values["FragmentPath"] != "/etc/systemd/system/"+unit {
			return "", errors.New("site service must be active with a dedicated system unit")
		}
		return values["CPUQuotaPerSecUSec"], nil
	}
	quota, err := readQuota()
	if err != nil {
		return "", err
	}
	const unlimited = "infinity"
	expected := time.Duration(pct) * 10 * time.Millisecond
	desired := fmt.Sprintf("CPUQuota=%d%%", pct)
	if restore {
		if quota == unlimited {
			return "site CPU quota already restored", nil
		}
		duration, parseErr := time.ParseDuration(quota)
		if parseErr != nil || duration != expected {
			return "", errors.New("site quota changed since the approved cap")
		}
		desired = "CPUQuota="
	} else if quota != unlimited {
		return "", errors.New("site already has a CPU quota")
	}
	if _, err := r.run(ctx, systemctl, "--system", "set-property", "--runtime", "--", unit, desired); err != nil {
		return "", errors.New("systemd could not apply the requested site quota")
	}
	quota, err = readQuota()
	duration, parseErr := time.ParseDuration(quota)
	if err != nil || (restore && quota != unlimited) || (!restore && (parseErr != nil || duration != expected)) {
		return "", errors.New("systemd did not confirm the requested site quota")
	}
	if restore {
		return "site CPU quota restored", nil
	}
	return fmt.Sprintf("site CPU quota set to %d%%", pct), nil
}
