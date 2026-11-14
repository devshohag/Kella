package collect

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

type ServiceState uint8

const (
	ServiceUnknown ServiceState = iota
	ServiceUp
	ServiceDown
)

func SystemdState(ctx context.Context, unit string) ServiceState {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "show",
		"--property=LoadState", "--property=ActiveState", "--", unit)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	command.WaitDelay = 250 * time.Millisecond
	output, err := command.Output()
	if err != nil {
		return ServiceUnknown
	}
	return parseSystemdState(string(output))
}

func parseSystemdState(output string) ServiceState {
	var load, active string
	for _, line := range strings.Split(output, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "LoadState":
			load = value
		case "ActiveState":
			active = value
		}
	}
	if load != "loaded" {
		return ServiceUnknown
	}
	switch active {
	case "active", "reloading":
		return ServiceUp
	case "failed", "inactive":
		return ServiceDown
	default:
		return ServiceUnknown
	}
}

// ServiceTransition requires a continuous observed down state before alerting.
type ServiceTransition struct {
	state     ServiceState
	downSince time.Time
	lastDown  time.Time
}

func (s *ServiceTransition) Observe(now time.Time, observed ServiceState, emit func(ServiceState) bool) {
	switch observed {
	case ServiceUp:
		s.downSince = time.Time{}
		if s.state == ServiceUp || emit(ServiceUp) {
			s.state = ServiceUp
		}
	case ServiceDown:
		if s.downSince.IsZero() || now.Sub(s.lastDown) > 30*time.Second {
			s.downSince = now
		}
		s.lastDown = now
		if s.state != ServiceDown && now.Sub(s.downSince) >= time.Minute && emit(ServiceDown) {
			s.state = ServiceDown
		}
	default:
		s.downSince = time.Time{}
	}
}
