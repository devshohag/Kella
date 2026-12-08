package agent

import (
	"context"
	"strconv"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
)

func (a *Agent) collectDatabase(ctx context.Context, settings config.Database) {
	source := collect.OpenDatabase(settings)
	defer source.Close()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var previous *uint64
	for ctx.Err() == nil {
		attrs, failures := source.Snapshot(ctx)
		if settings.AuthDockerContainer != "" {
			attrs["authSource"] = "log-unavailable"
			if state, ok := a.databaseDockerStatus.Load(settings.Name); ok && state == "enabled" {
				attrs["authSource"] = "postgresql-log"
			}
		}
		a.push(model.Event{Ts: time.Now().UTC(), Module: "database", Type: "database.health", Severity: "info", Attrs: attrs})
		if failures != nil && previous != nil && *failures > *previous {
			a.databaseAuthFailures(settings, *failures-*previous)
		}
		previous = failures
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) followDatabaseAuth(ctx context.Context, settings config.Database) {
	a.followLog(ctx, settings.AuthLog, func(line string, _ time.Time) *model.Event {
		if parsers.PostgreSQLAuthFailure(line) {
			a.databaseAuthFailures(settings, 1)
		}
		return nil
	})
}

func (a *Agent) databaseAuthFailures(settings config.Database, count uint64) {
	a.push(model.Event{Ts: time.Now().UTC(), Module: "database", Type: "database.auth_failed", Severity: "info",
		Attrs: map[string]string{"database": settings.Name, "engine": settings.Engine, "failures": strconv.FormatUint(count, 10)}})
}
