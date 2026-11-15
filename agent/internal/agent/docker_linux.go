package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

func (a *Agent) collectDocker(ctx context.Context) {
	source := collect.OpenDocker(a.cfg.Docker.Socket)
	defer source.Close()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	cursor := time.Now().Add(-2 * time.Minute)
	previous := make(map[string]collect.DockerContainer)
	for ctx.Err() == nil {
		started := time.Now().UTC()
		read, cancel := context.WithTimeout(ctx, 24*time.Second)
		containers, err := source.Inventory(read)
		cancel()
		a.runtimeLock.Lock()
		a.runtimeContainers = containers
		a.runtimeLock.Unlock()
		status := "available"
		if err != nil {
			status = "limited"
			if containers == nil {
				status = "unavailable"
			}
		}
		eventStatus := "available"
		until := started.Add(-time.Second)
		from := cursor
		if oldest := until.Add(-15 * time.Minute); from.Before(oldest) {
			from = oldest
			eventStatus = "history-limited"
		}
		if err := source.Events(ctx, from, until, func(event collect.DockerEvent) bool {
			if ts := time.Unix(0, event.Time); ts.Before(from) || ts.After(until) {
				return true
			}
			id := sha256.Sum256([]byte(fmt.Sprintf("docker:%s:%s:%d", event.ID, event.Action, event.Time)))
			return a.push(model.Event{ID: fmt.Sprintf("%x", id), Ts: time.Unix(0, event.Time).UTC(), Module: "container",
				Type: "container.lifecycle", Severity: "info", Attrs: map[string]string{"container": event.Container, "uid": event.ID, "activity": event.Action}})
		}); err == nil {
			cursor = until
		} else {
			eventStatus = "limited"
		}
		a.infrastructureEvent("container.source", map[string]string{"status": status, "events": eventStatus})
		current := make(map[string]collect.DockerContainer, len(containers))
		for _, item := range containers {
			attrs := dockerAttrs(item)
			if before, exists := previous[item.ID]; exists && item.OnlineCPUs > 0 && before.SystemCPUUsage > 0 &&
				item.SystemCPUUsage > before.SystemCPUUsage && item.CPUUsage >= before.CPUUsage {
				percent := 100 * float64(item.OnlineCPUs) * float64(item.CPUUsage-before.CPUUsage) / float64(item.SystemCPUUsage-before.SystemCPUUsage)
				attrs["cpuPct"] = strconv.FormatFloat(percent, 'f', 1, 64)
			}
			attrs["excluded"] = strconv.FormatBool(slices.Contains(a.cfg.Docker.ExcludeFindings, item.Name))
			attrs["responseEnabled"] = strconv.FormatBool(!a.runner.DryRun && len(a.runner.PublicKey) > 0 && slices.Contains(a.cfg.Docker.PauseContainers, item.Name))
			a.infrastructureEvent("container.inventory", attrs)
			current[item.ID] = item
		}
		previous = current
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) infrastructureEvent(kind string, attrs map[string]string) bool {
	module, _, _ := strings.Cut(kind, ".")
	return a.push(model.Event{Ts: time.Now().UTC(), Module: module, Type: kind, Severity: "info", Attrs: attrs})
}

func dockerAttrs(item collect.DockerContainer) map[string]string {
	attrs := map[string]string{"container": item.Name, "uid": item.ID, "state": item.State, "health": item.Health,
		"restarts": strconv.FormatUint(item.Restarts, 10), "privileged": strconv.FormatBool(item.Privileged),
		"hostNetwork": strconv.FormatBool(item.HostNetwork), "hostPid": strconv.FormatBool(item.HostPID),
		"dockerSocket": strconv.FormatBool(item.DockerSocket), "broadPorts": strconv.FormatBool(item.BroadPublish)}
	if item.Image != "" {
		attrs["image"] = item.Image
	}
	if item.Digest != "" {
		attrs["digest"] = item.Digest
	}
	if item.MetricsAvailable {
		attrs["memoryBytes"] = strconv.FormatUint(item.MemoryBytes, 10)
		attrs["memoryLimitBytes"] = strconv.FormatUint(item.MemoryLimitBytes, 10)
	}
	if len(item.Ports) > 0 {
		attrs["ports"] = strings.Join(item.Ports, ",")
	}
	return attrs
}
