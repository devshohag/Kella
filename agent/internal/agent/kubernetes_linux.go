package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
)

type platformAgent struct {
	kubernetes         *collect.KubernetesSource
	runtimeLock        sync.RWMutex
	runtimeContainers  []collect.DockerContainer
	infrastructureLock sync.Mutex
}

func (a *Agent) prepareKubernetes() func() {
	a.runner.InfrastructureOnly = true
	a.runner.InfrastructureAction = a.changeInfrastructure
	source, err := collect.OpenKubernetes(a.cfg.Kubernetes)
	if err != nil {
		slog.Warn("Kubernetes source unavailable", "err", err)
		return func() {}
	}
	a.kubernetes = source
	return source.Close
}

func (a *Agent) kubernetesFacts(ctx context.Context) ([]string, []string, map[string]string) {
	capabilities := map[string]string{"platform.kubernetes": "available", "source.kubernetes": "degraded"}
	if a.kubernetes != nil {
		available := true
		for _, namespace := range a.cfg.Kubernetes.Namespaces {
			check, cancel := context.WithTimeout(ctx, 2*time.Second)
			if a.kubernetes.CheckNamespace(check, namespace) != nil {
				available = false
			}
			cancel()
		}
		if available {
			capabilities["source.kubernetes"] = "available"
			if len(a.cfg.Kubernetes.PauseRollouts) > 0 && !a.runner.DryRun && len(a.runner.PublicKey) != 0 {
				capabilities["executor.rollout_control"] = "available"
			}
		}
	}
	return []string{"Kubernetes"}, []string{"kubernetes"}, capabilities
}

func (a *Agent) collectKubernetes(ctx context.Context) {
	if a.kubernetes == nil {
		for _, namespace := range a.cfg.Kubernetes.Namespaces {
			a.infrastructureEvent("kubernetes.source", map[string]string{"cluster": a.cfg.Kubernetes.Cluster, "namespace": namespace, "status": "unavailable"})
		}
		return
	}
	var watches sync.WaitGroup
	for _, namespace := range a.cfg.Kubernetes.Namespaces {
		watches.Add(1)
		go func() { defer watches.Done(); a.watchKubernetes(ctx, namespace) }()
	}
	defer watches.Wait()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		for _, namespace := range a.cfg.Kubernetes.Namespaces {
			query, cancel := context.WithTimeout(ctx, 8*time.Second)
			inventory, err := a.kubernetes.Inventory(query, namespace)
			cancel()
			status := "available"
			if err != nil {
				status = "limited"
			}
			a.infrastructureEvent("kubernetes.source", map[string]string{"cluster": a.cfg.Kubernetes.Cluster, "namespace": namespace, "status": status})
			for _, attrs := range inventory.Observations(namespace) {
				attrs["cluster"] = a.cfg.Kubernetes.Cluster
				attrs["excluded"] = strconv.FormatBool(slices.Contains(a.cfg.Kubernetes.ExcludeFindings, attrs["workload"]))
				if attrs["kind"] == "deployment" {
					attrs["responseEnabled"] = strconv.FormatBool(!a.runner.DryRun && len(a.runner.PublicKey) > 0 &&
						slices.Contains(a.cfg.Kubernetes.PauseRollouts, namespace+"/"+attrs["name"]))
				}
				a.infrastructureEvent("kubernetes.inventory", attrs)
			}
		}
		if a.cfg.Kubernetes.Nodes {
			query, cancel := context.WithTimeout(ctx, 8*time.Second)
			nodes, err := a.kubernetes.Nodes(query)
			cancel()
			status := "available"
			if err != nil {
				status = "limited"
			}
			a.infrastructureEvent("kubernetes.source", map[string]string{"cluster": a.cfg.Kubernetes.Cluster, "status": status, "kind": "node"})
			for _, node := range nodes {
				if attrs := collect.NodeObservation(node); attrs != nil {
					attrs["cluster"] = a.cfg.Kubernetes.Cluster
					a.infrastructureEvent("kubernetes.inventory", attrs)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) watchKubernetes(ctx context.Context, namespace string) {
	var version string
	var reported string
	for ctx.Err() == nil {
		next, err := a.kubernetes.WatchWarnings(ctx, namespace, version, func(item collect.KubernetesEvent) bool {
			return a.queueKubernetesWarning(namespace, item)
		})
		version = next
		status := "available"
		if err != nil {
			status = "limited"
		}
		if status != reported && a.infrastructureEvent("kubernetes.source", map[string]string{
			"cluster": a.cfg.Kubernetes.Cluster, "namespace": namespace, "kind": "watch", "status": status}) {
			reported = status
		}
		if err != nil {
			sleep(ctx, 5*time.Second)
		} else {
			sleep(ctx, time.Second)
		}
	}
}

func (a *Agent) queueKubernetesWarning(namespace string, item collect.KubernetesEvent) bool {
	if !collect.KubernetesUID.MatchString(item.Metadata.UID) || !collect.KubernetesReason.MatchString(item.Reason) ||
		item.InvolvedObject.Namespace != namespace || !config.KubernetesName.MatchString(item.InvolvedObject.Name) {
		return true
	}
	kind := strings.ToLower(item.InvolvedObject.Kind)
	switch kind {
	case "pod", "deployment", "service", "replicaset", "job", "statefulset", "daemonset":
	default:
		return true
	}
	at := item.LastTimestamp.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	if time.Since(at) > 24*time.Hour || at.After(time.Now().Add(4*time.Minute)) {
		return true
	}
	name := item.InvolvedObject.Name
	id := sha256.Sum256([]byte(fmt.Sprintf("k8s:%s:%s:%d", namespace, item.Metadata.UID, item.Count)))
	return a.push(model.Event{ID: fmt.Sprintf("%x", id), Ts: at, Module: "kubernetes", Type: "kubernetes.warning", Severity: "info",
		Attrs: map[string]string{"cluster": a.cfg.Kubernetes.Cluster, "namespace": namespace, "kind": kind, "name": name,
			"workload": namespace + "/" + kind + "/" + name, "reason": item.Reason, "count": strconv.FormatUint(item.Count, 10)}})
}
