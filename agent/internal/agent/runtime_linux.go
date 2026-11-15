package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/tail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var falcoContainerID = regexp.MustCompile(`^[a-f0-9]{12,64}$`)

func openFalco(path string, owner uint32) (*os.File, error) {
	directory := filepath.Dir(path)
	for dir := directory; dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return nil, errors.New("Falco log directory is missing, writable by others or a link")
		}
		identity, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (identity.Uid != 0 && identity.Uid != owner) {
			return nil, errors.New("Falco log directory has an unexpected owner")
		}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0027 == 0 {
		if identity, ok := info.Sys().(*syscall.Stat_t); ok && identity.Uid == owner {
			return f, nil
		}
	}
	f.Close()
	return nil, errors.New("Falco log owner or mode does not match the trusted writer")
}

func (a *Agent) collectRuntime(ctx context.Context) {
	settings := a.cfg.Runtime
	open := func() (*os.File, error) { return openFalco(settings.FalcoLog, settings.WriterUID) }
	lines := make(chan string, 32)
	go tail.FollowWithOpen(ctx, settings.FalcoLog, lines, open)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	status := func(value string) {
		attrs := map[string]string{"engine": "falco", "status": value}
		kind := "container.runtime_status"
		if a.cfg.Kubernetes.Cluster != "" {
			kind, attrs["cluster"] = "kubernetes.runtime_status", a.cfg.Kubernetes.Cluster
		}
		a.infrastructureEvent(kind, attrs)
	}
	var lastDrop time.Time
	probe := func() {
		if f, err := open(); err != nil {
			status("unavailable")
		} else {
			f.Close()
			if time.Since(lastDrop) < 10*time.Minute {
				status("drops-observed")
			} else {
				status("source-readable")
			}
		}
	}
	probe()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probe()
		case line := <-lines:
			alert, ok := parsers.ParseFalco(line)
			if !ok || time.Since(alert.Time) > 24*time.Hour || alert.Time.After(time.Now().Add(4*time.Minute)) {
				continue
			}
			if alert.Drops {
				if time.Since(lastDrop) > time.Minute {
					status("drops-observed")
				}
				lastDrop = time.Now()
				continue
			}
			a.queueFalco(alert)
		}
	}
}

func (a *Agent) queueFalco(alert parsers.FalcoAlert) {
	attrs := map[string]string{"engine": "falco", "rule": alert.Rule, "risk": alert.Risk}
	module, key := "container", ""
	if a.cfg.Kubernetes.Cluster != "" {
		if !config.KubernetesName.MatchString(alert.Pod) {
			return
		}
		for _, ns := range a.cfg.Kubernetes.Namespaces {
			if alert.Namespace == ns {
				key = ns + "/pod/" + alert.Pod
				attrs["namespace"], attrs["name"], attrs["kind"] = ns, alert.Pod, "pod"
				break
			}
		}
		module = "kubernetes"
		attrs["cluster"], attrs["workload"] = a.cfg.Kubernetes.Cluster, key
	} else if falcoContainerID.MatchString(alert.Container) {
		a.runtimeLock.RLock()
		for _, item := range a.runtimeContainers {
			if strings.HasPrefix(item.ID, alert.Container) {
				if key != "" {
					key = ""
					break
				}
				key, attrs["container"], attrs["uid"] = item.ID, item.Name, item.ID
			}
		}
		a.runtimeLock.RUnlock()
	}
	if key == "" {
		return
	}
	id := sha256.Sum256([]byte(fmt.Sprintf("falco:%s:%s:%s", key, alert.Time.Format(time.RFC3339Nano), alert.Rule)))
	a.push(model.Event{ID: fmt.Sprintf("%x", id), Ts: alert.Time, Module: module, Type: module + ".runtime", Severity: "info", Attrs: attrs})
}
