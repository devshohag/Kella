package agent

import (
	"context"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

func (a *Agent) serviceLoop(ctx context.Context) {
	services := make(map[string]*collect.ServiceTransition, len(a.cfg.MonitoredServices))
	for _, unit := range a.cfg.MonitoredServices {
		services[unit] = &collect.ServiceTransition{}
	}
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for unit, transition := range services {
			if ctx.Err() != nil {
				return
			}
			state := platformServiceState(ctx, unit)
			now := time.Now().UTC()
			transition.Observe(now, state, func(state collect.ServiceState) bool {
				event := model.Event{Ts: now, Module: "server", Type: model.TypeServiceUp, Severity: "info",
					Attrs: map[string]string{"service": unit}}
				if state == collect.ServiceDown {
					event.Type, event.Severity = model.TypeServiceDown, "critical"
				}
				return a.push(event)
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
