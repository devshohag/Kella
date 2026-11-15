package collect

import "time"

type ServiceState uint8

const (
	ServiceUnknown ServiceState = iota
	ServiceUp
	ServiceDown
)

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
