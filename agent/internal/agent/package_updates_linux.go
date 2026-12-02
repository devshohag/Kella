package agent

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

func (a *Agent) packageUpdatesLoop(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			delay := 6 * time.Hour
			counts, err := collect.PackageUpdates(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Warn("read package update counts", "err", err)
				delay = time.Minute
			} else if !a.push(model.Event{
				Ts: time.Now().UTC(), Module: "server", Type: model.TypePackageUpdates, Severity: "info",
				Attrs: map[string]string{
					"total":    strconv.FormatUint(uint64(counts.Total), 10),
					"security": strconv.FormatUint(uint64(counts.Security), 10),
				},
			}) {
				delay = time.Minute
			}
			timer.Reset(delay)
		}
	}
}
