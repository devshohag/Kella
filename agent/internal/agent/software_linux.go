package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

// softwareLoop reports key package versions every 6 hours so the cloud can
// match them against known-exploited CVEs (CVE Watch). Read-only.
func (a *Agent) softwareLoop(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			delay := 6 * time.Hour
			packages := collect.SoftwareVersions(ctx)
			if ctx.Err() != nil {
				return
			}
			if len(packages) == 0 {
				delay = time.Hour
			} else if encoded, err := json.Marshal(packages); err == nil && len(encoded) <= 4000 {
				if !a.push(model.Event{
					Ts: time.Now().UTC(), Module: "server", Type: model.TypeSoftwareSnapshot, Severity: "info",
					Attrs: map[string]string{"packages": string(encoded)},
				}) {
					delay = time.Minute
				}
			}
			timer.Reset(delay)
		}
	}
}
