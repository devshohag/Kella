package agent

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/detect"
	"github.com/devshohag/kella/agent/internal/model"
)

func (a *Agent) mailQueueLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !detect.StandardPostfixActive(ctx) {
				continue
			}
			counts, err := collect.PostfixQueue(ctx)
			if err != nil {
				slog.Warn("sample Postfix queue", "err", err)
				continue
			}
			a.push(model.Event{
				Ts: time.Now().UTC(), Module: "mail", Type: model.TypeMailQueueSize, Severity: "info",
				Attrs: map[string]string{"active": strconv.Itoa(counts.Active), "deferred": strconv.Itoa(counts.Deferred)},
			})
		}
	}
}
