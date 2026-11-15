package collect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

const serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount/"

var KubernetesUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var kubeResourceVersion = regexp.MustCompile(`^[0-9]{1,25}$`)
var KubernetesReason = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

type KubernetesSource struct {
	base, tokenPath string
	http            *http.Client
	namespaces      map[string]bool
	nodes           bool
}

func OpenKubernetes(settings config.Kubernetes) (*KubernetesSource, error) {
	ca, err := os.ReadFile(serviceAccount + "ca.crt")
	if err != nil {
		return nil, errors.New("Kubernetes service-account CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("Kubernetes service-account CA invalid")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, DisableCompression: true,
		MaxIdleConnsPerHost: 10, IdleConnTimeout: 45 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "https://kubernetes.default.svc"
	if host := os.Getenv("KUBERNETES_SERVICE_HOST"); net.ParseIP(host) != nil {
		base = "https://" + net.JoinHostPort(host, "443")
		if port := os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS"); port != "" && port != "443" {
			return nil, errors.New("Kubernetes requires the standard HTTPS service port")
		}
	}
	return newKubernetesSource(base, serviceAccount+"token", client, settings), nil
}

func newKubernetesSource(base, tokenPath string, client *http.Client, settings config.Kubernetes) *KubernetesSource {
	source := &KubernetesSource{base: base, tokenPath: tokenPath, http: client,
		namespaces: make(map[string]bool), nodes: settings.Nodes}
	for _, ns := range settings.Namespaces {
		source.namespaces[ns] = true
	}
	return source
}

func (s *KubernetesSource) Close() { s.http.CloseIdleConnections() }

type KubernetesAPIError int

func (e KubernetesAPIError) Error() string { return fmt.Sprintf("Kubernetes returned HTTP %d", int(e)) }

func (s *KubernetesSource) request(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	data, err := os.ReadFile(s.tokenPath)
	if err != nil || len(data) > 16384 {
		return nil, errors.New("Kubernetes service-account credentials unavailable")
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, "\r\n\t ") {
		return nil, errors.New("Kubernetes service-account credentials invalid")
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	res, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		res.Body.Close()
		return nil, KubernetesAPIError(res.StatusCode)
	}
	return res, nil
}

type kubernetesMeta struct {
	Name, Namespace, UID, ResourceVersion string
	Annotations                           map[string]string
	OwnerReferences                       []struct {
		Kind, Name, UID string
		Controller      bool
	}
}

type kubePodSpec struct {
	HostNetwork, HostPID bool
	NodeName             string
	Containers           []struct {
		Image           string
		SecurityContext struct{ Privileged bool }
	}
	InitContainers []struct{ SecurityContext struct{ Privileged bool } }
}

type kubernetesPod struct {
	Metadata kubernetesMeta
	Spec     kubePodSpec
	Status   struct {
		Phase             string
		Conditions        []struct{ Type, Status string }
		ContainerStatuses []struct {
			ContainerID  string
			RestartCount uint64
		}
	}
}

type KubernetesDeployment struct {
	Metadata kubernetesMeta
	Spec     struct {
		Paused   bool
		Replicas uint64
		Template struct{ Spec kubePodSpec }
	}
	Status struct{ ReadyReplicas, AvailableReplicas uint64 }
}

type kubeService struct {
	Metadata kubernetesMeta
	Spec     struct{ Type string }
}

type kubeNode struct {
	Metadata kubernetesMeta
	Status   struct {
		Conditions []struct{ Type, Status string }
	}
}

type KubernetesEvent struct {
	Metadata       kubernetesMeta
	Reason, Type   string
	Count          uint64
	LastTimestamp  time.Time
	InvolvedObject struct{ Kind, Name, Namespace, UID string }
}

type kubernetesPage[T any] struct {
	Metadata struct{ Continue, ResourceVersion string }
	Items    []T
}

func kubeList[T any](ctx context.Context, source *KubernetesSource, path string) ([]T, string, error) {
	query := url.Values{"limit": {"32"}}
	var items []T
	var version string
	for range 2 {
		res, err := source.request(ctx, http.MethodGet, path+"?"+query.Encode(), nil)
		if err != nil {
			return items, version, err
		}
		var page kubernetesPage[T]
		err = json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&page)
		res.Body.Close()
		if err != nil || len(page.Items) > 32 {
			return items, version, errors.New("Kubernetes list could not be read within its bounds")
		}
		items = append(items, page.Items...)
		version = page.Metadata.ResourceVersion
		if page.Metadata.Continue == "" {
			return items, version, nil
		}
		if len(page.Metadata.Continue) > 4096 {
			return items, version, errors.New("invalid Kubernetes continuation")
		}
		query.Set("continue", page.Metadata.Continue)
	}
	return items, version, errors.New("Kubernetes list reached the 64-record collection bound")
}

func (s *KubernetesSource) CheckNamespace(ctx context.Context, ns string) error {
	if !s.namespaces[ns] {
		return errors.New("Kubernetes namespace is outside local scope")
	}
	res, err := s.request(ctx, http.MethodGet, "/api/v1/namespaces/"+ns+"/pods?limit=1", nil)
	if err == nil {
		res.Body.Close()
	}
	return err
}

type KubernetesInventory struct {
	Pods        []kubernetesPod
	Deployments []KubernetesDeployment
	Services    []kubeService
}

func (s *KubernetesSource) Inventory(ctx context.Context, ns string) (KubernetesInventory, error) {
	if !s.namespaces[ns] {
		return KubernetesInventory{}, errors.New("Kubernetes namespace is outside local scope")
	}
	pods, _, podsErr := kubeList[kubernetesPod](ctx, s, "/api/v1/namespaces/"+ns+"/pods")
	deployments, _, deploymentErr := kubeList[KubernetesDeployment](ctx, s, "/apis/apps/v1/namespaces/"+ns+"/deployments")
	services, _, servicesErr := kubeList[kubeService](ctx, s, "/api/v1/namespaces/"+ns+"/services")
	return KubernetesInventory{pods, deployments, services}, errors.Join(podsErr, deploymentErr, servicesErr)
}

func (s *KubernetesSource) Nodes(ctx context.Context) ([]kubeNode, error) {
	if !s.nodes {
		return nil, errors.New("Kubernetes node inventory is disabled")
	}
	nodes, _, err := kubeList[kubeNode](ctx, s, "/api/v1/nodes")
	return nodes, err
}

// WatchWarnings bootstraps with a namespace-scoped list and resumes at the newest watch bookmark.
func (s *KubernetesSource) WatchWarnings(ctx context.Context, ns, version string, visit func(KubernetesEvent) bool) (string, error) {
	if !s.namespaces[ns] {
		return "", errors.New("Kubernetes namespace is outside local scope")
	}
	path := "/api/v1/namespaces/" + ns + "/events"
	if !kubeResourceVersion.MatchString(version) {
		items, latest, err := kubeList[KubernetesEvent](ctx, s, path)
		for _, item := range items {
			if item.Type == "Warning" && item.Metadata.Namespace == ns && !visit(item) {
				return "", errors.New("event queue unavailable")
			}
		}
		if err != nil || !kubeResourceVersion.MatchString(latest) {
			return "", errors.Join(err, errors.New("Kubernetes event history unavailable within collection bounds"))
		}
		version = latest
	}
	query := url.Values{"watch": {"true"}, "allowWatchBookmarks": {"true"}, "timeoutSeconds": {"20"},
		"fieldSelector": {"type=Warning"}, "resourceVersion": {version}}
	res, err := s.request(ctx, http.MethodGet, path+"?"+query.Encode(), nil)
	if err != nil {
		if errors.Is(err, KubernetesAPIError(410)) {
			return "", err
		}
		return version, err
	}
	defer res.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(res.Body, 2<<20))
	for range 256 {
		var frame struct {
			Type   string
			Object struct {
				KubernetesEvent
				Code int
			}
		}
		if err := decoder.Decode(&frame); err != nil {
			if errors.Is(err, io.EOF) {
				return version, nil
			}
			return version, err
		}
		if frame.Type == "ERROR" {
			if frame.Object.Code == 410 {
				return "", KubernetesAPIError(410)
			}
			return version, errors.New("Kubernetes watch reported an error")
		}
		item := frame.Object.KubernetesEvent
		if (frame.Type == "ADDED" || frame.Type == "MODIFIED") && item.Type == "Warning" && item.Metadata.Namespace == ns && !visit(item) {
			return version, errors.New("event queue unavailable")
		}
		if next := item.Metadata.ResourceVersion; kubeResourceVersion.MatchString(next) {
			version = next
		}
	}
	return version, nil
}

func (i KubernetesInventory) Observations(namespace string) []map[string]string {
	observations := make([]map[string]string, 0, len(i.Deployments)+len(i.Pods)+len(i.Services))
	for _, item := range i.Deployments {
		if attrs := kubeAttrs(item.Metadata, namespace, "deployment"); attrs != nil {
			attrs["ready"], attrs["desired"] = strconv.FormatUint(item.Status.ReadyReplicas, 10), strconv.FormatUint(item.Spec.Replicas, 10)
			attrs["paused"] = strconv.FormatBool(item.Spec.Paused)
			projectPodSecurity(attrs, item.Spec.Template.Spec)
			observations = append(observations, attrs)
		}
	}
	for _, item := range i.Pods {
		if attrs := kubeAttrs(item.Metadata, namespace, "pod"); attrs != nil {
			for _, owner := range item.Metadata.OwnerReferences {
				if owner.Controller && KubernetesReason.MatchString(owner.Kind) && config.KubernetesName.MatchString(owner.Name) && KubernetesUID.MatchString(owner.UID) {
					attrs["owner"] = owner.Kind + "/" + owner.Name
					break
				}
			}
			attrs["state"], attrs["ready"] = "unknown", "false"
			switch item.Status.Phase {
			case "Pending", "Running", "Succeeded", "Failed", "Unknown":
				attrs["state"] = strings.ToLower(item.Status.Phase)
			}
			for _, condition := range item.Status.Conditions {
				if condition.Type == "Ready" && condition.Status == "True" {
					attrs["ready"] = "true"
				}
			}
			var restarts uint64
			for _, status := range item.Status.ContainerStatuses {
				restarts += status.RestartCount
			}
			attrs["restarts"] = strconv.FormatUint(restarts, 10)
			if config.KubernetesName.MatchString(item.Spec.NodeName) {
				attrs["node"] = item.Spec.NodeName
			}
			projectPodSecurity(attrs, item.Spec)
			observations = append(observations, attrs)
		}
	}
	for _, item := range i.Services {
		if attrs := kubeAttrs(item.Metadata, namespace, "service"); attrs != nil {
			switch item.Spec.Type {
			case "ClusterIP", "NodePort", "LoadBalancer", "ExternalName":
				attrs["serviceType"] = item.Spec.Type
			default:
				attrs["serviceType"] = "unknown"
			}
			observations = append(observations, attrs)
		}
	}
	return observations
}

func projectPodSecurity(attrs map[string]string, spec kubePodSpec) {
	attrs["hostNetwork"], attrs["hostPid"], attrs["privileged"] = strconv.FormatBool(spec.HostNetwork), strconv.FormatBool(spec.HostPID), "false"
	for _, container := range spec.Containers {
		if container.SecurityContext.Privileged {
			attrs["privileged"] = "true"
		}
	}
	for _, container := range spec.InitContainers {
		if container.SecurityContext.Privileged {
			attrs["privileged"] = "true"
		}
	}
}

func NodeObservation(item kubeNode) map[string]string {
	attrs := kubeAttrs(item.Metadata, "", "node")
	if attrs == nil {
		return nil
	}
	attrs["ready"] = "false"
	for _, condition := range item.Status.Conditions {
		if condition.Type == "Ready" && condition.Status == "True" {
			attrs["ready"] = "true"
		}
	}
	return attrs
}

func kubeAttrs(meta kubernetesMeta, namespace, kind string) map[string]string {
	if meta.Namespace != namespace || !config.KubernetesName.MatchString(meta.Name) || !KubernetesUID.MatchString(meta.UID) {
		return nil
	}
	attrs := map[string]string{"kind": kind, "name": meta.Name, "uid": meta.UID, "workload": kind + "/" + meta.Name}
	if namespace != "" {
		attrs["namespace"] = namespace
		attrs["workload"] = namespace + "/" + attrs["workload"]
	}
	return attrs
}

const rolloutMarker = "kella.security/rollout-control"

func (s *KubernetesSource) ChangeRollout(ctx context.Context, target, uid, control string, pause bool) error {
	ns, name, ok := strings.Cut(target, "/")
	if !ok || !s.namespaces[ns] || !config.KubernetesName.MatchString(name) || !KubernetesUID.MatchString(uid) || !KubernetesUID.MatchString(control) {
		return errors.New("invalid rollout scope or ownership")
	}
	path := "/apis/apps/v1/namespaces/" + ns + "/deployments/" + name
	for range 5 {
		err := s.changeRolloutVersion(ctx, path, ns, name, uid, control, pause)
		if !errors.Is(err, KubernetesAPIError(http.StatusConflict)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return errors.New("Deployment rollout changed during each attempt")
}

func (s *KubernetesSource) changeRolloutVersion(ctx context.Context, path, ns, name, uid, control string, pause bool) error {
	read := func() (KubernetesDeployment, error) {
		var out KubernetesDeployment
		res, err := s.request(ctx, http.MethodGet, path, nil)
		if err != nil {
			return out, err
		}
		defer res.Body.Close()
		if err := json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&out); err != nil || out.Metadata.UID != uid ||
			out.Metadata.Name != name || out.Metadata.Namespace != ns || !kubeResourceVersion.MatchString(out.Metadata.ResourceVersion) {
			return out, errors.New("Deployment identity changed or could not be verified")
		}
		return out, nil
	}
	current, err := read()
	if err != nil {
		return err
	}
	owner := current.Metadata.Annotations[rolloutMarker]
	if (pause && current.Spec.Paused && owner == control) || (!pause && !current.Spec.Paused && owner == "") {
		return nil
	}
	if (pause && (current.Spec.Paused || owner != "")) || (!pause && owner != control) {
		return errors.New("Deployment rollout is controlled by another operation")
	}
	var marker any
	if pause {
		marker = control
	}
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{"resourceVersion": current.Metadata.ResourceVersion,
		"uid": uid, "annotations": map[string]any{rolloutMarker: marker}}, "spec": map[string]bool{"paused": pause}})
	if err != nil {
		return err
	}
	res, err := s.request(ctx, http.MethodPatch, path, patch)
	if err != nil {
		return err
	}
	res.Body.Close()
	updated, err := read()
	if err != nil {
		return err
	}
	if updated.Spec.Paused != pause || (pause && updated.Metadata.Annotations[rolloutMarker] != control) ||
		(!pause && updated.Metadata.Annotations[rolloutMarker] != "") {
		return errors.New("Kubernetes rollout state could not be confirmed")
	}
	return nil
}
