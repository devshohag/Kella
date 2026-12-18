package agent

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

// healthLoop (Phase E): every minute report failed systemd units and, when
// Docker is present, container status. Read-only; graceful when either is
// absent. Transition events open/resolve incidents; snapshot events keep the
// dashboard's per-server status current.
func (a *Agent) healthLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	failed := map[string]bool{}
	containers := map[string]collect.DockerContainer{}
	down := map[string]bool{}
	first := true
	for ctx.Err() == nil {
		now := time.Now().UTC()
		if units, err := collect.FailedUnits(ctx); err == nil {
			current := map[string]bool{}
			for _, unit := range units {
				current[unit] = true
				if !failed[unit] {
					a.push(model.Event{Ts: now, Module: "server", Type: model.TypeServiceFailed,
						Severity: "critical", Attrs: map[string]string{"service": unit}})
				}
			}
			for unit := range failed {
				if !current[unit] {
					a.push(model.Event{Ts: now, Module: "server", Type: model.TypeServiceRecovered,
						Severity: "info", Attrs: map[string]string{"service": unit}})
				}
			}
			failed = current
			sorted := units
			sort.Strings(sorted)
			a.push(model.Event{Ts: now, Module: "server", Type: model.TypeServicesSnapshot,
				Severity: "info", Attrs: map[string]string{"failed": strings.Join(sorted, ",")}})
		}
		if socket := a.dockerSocket(); socket != "" {
			source := collect.OpenDocker(socket)
			read, cancel := context.WithTimeout(ctx, 10*time.Second)
			inventory, err := source.Inventory(read)
			cancel()
			source.Close()
			if err == nil {
				type row struct {
					Name     string `json:"name"`
					Image    string `json:"image"`
					State    string `json:"state"`
					Restarts uint64 `json:"restarts"`
				}
				rows := []row{}
				current := map[string]collect.DockerContainer{}
				for _, c := range inventory {
					current[c.Name] = c
					if len(rows) < 50 {
						rows = append(rows, row{c.Name, c.Image, c.State, c.Restarts})
					}
					wasRunning := false
					if before, ok := containers[c.Name]; ok && before.State == "running" {
						wasRunning = true
					}
					restartLoop := false
					if before, ok := containers[c.Name]; ok && c.Restarts >= before.Restarts+3 {
						restartLoop = true
					}
					isDown := c.State == "exited" || c.State == "dead" || c.State == "restarting"
					if !first && isDown && (wasRunning || restartLoop) && !down[c.Name] {
						down[c.Name] = true
						a.push(model.Event{Ts: now, Module: "container", Type: model.TypeContainerDown,
							Severity: "critical", Attrs: map[string]string{
								"container": c.Name, "state": c.State,
								"restarts": strconv.FormatUint(c.Restarts, 10), "image": c.Image}})
					}
					if c.State == "running" && down[c.Name] {
						down[c.Name] = false
						a.push(model.Event{Ts: now, Module: "container", Type: model.TypeContainerUp,
							Severity: "info", Attrs: map[string]string{
								"container": c.Name, "state": c.State,
								"restarts": strconv.FormatUint(c.Restarts, 10), "image": c.Image}})
					}
				}
				containers = current
				if raw, err := json.Marshal(rows); err == nil && len(raw) <= 4000 {
					a.push(model.Event{Ts: now, Module: "server", Type: model.TypeContainersSnapshot,
						Severity: "info", Attrs: map[string]string{"containers": string(raw)}})
				}
			}
		}
		first = false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// dockerSocket returns the configured socket, or auto-detects the standard
// socket when readable (Lite: zero-config container alerts). Empty = no Docker.
func (a *Agent) dockerSocket() string {
	if a.cfg.Docker.Socket != "" || a.cfg.Kubernetes.Cluster != "" {
		return a.cfg.Docker.Socket
	}
	for _, path := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if info, err := os.Stat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
			if f, err := os.OpenFile(path, os.O_RDWR, 0); err == nil {
				f.Close()
				return path
			}
		}
	}
	return ""
}
