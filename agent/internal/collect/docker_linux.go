package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

var DockerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ImageID = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
var ImageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,245}$`)

type DockerSource struct{ http *http.Client }

type DockerAPIError int

func (e DockerAPIError) Error() string { return fmt.Sprintf("Docker returned HTTP %d", int(e)) }

var ErrDockerStateConflict = errors.New("container state does not permit this operation")

func OpenDocker(socket string) *DockerSource {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}, DisableCompression: true, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}
	return &DockerSource{&http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (s *DockerSource) Close() { s.http.CloseIdleConnections() }

func (s *DockerSource) request(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://local-docker/v1.44"+path, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		res.Body.Close()
		return nil, DockerAPIError(res.StatusCode)
	}
	return res, nil
}

func (s *DockerSource) get(ctx context.Context, path string, target any) error {
	res, err := s.request(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(target)
}

type DockerContainer struct {
	ID, Name, Image, Digest string
	State, Health           string
	Restarts                uint64
	MemoryBytes             uint64
	MemoryLimitBytes        uint64
	CPUUsage                uint64
	SystemCPUUsage          uint64
	OnlineCPUs              uint64
	MetricsAvailable        bool
	Ports                   []string
	BroadPublish            bool
	Privileged              bool
	HostNetwork             bool
	HostPID                 bool
	DockerSocket            bool
}

type dockerInspect struct {
	ID, Name, Image string
	RestartCount    uint64
	Config          struct{ Image string }
	State           struct {
		Status string
		Health *struct{ Status string }
	}
	HostConfig struct {
		Privileged           bool
		NetworkMode, PidMode string
	}
	Mounts          []struct{ Source, Destination string }
	NetworkSettings struct {
		Ports map[string][]struct{ HostIP, HostPort string }
	}
}

func (s *DockerSource) Inventory(ctx context.Context) ([]DockerContainer, error) {
	var list []struct{ ID string }
	if err := s.get(ctx, "/containers/json?all=1&limit=32", &list); err != nil {
		return nil, err
	}
	if len(list) > 32 {
		return nil, errors.New("Docker inventory exceeded collection limit")
	}
	images := map[string]string{}
	containers := make([]DockerContainer, 0, len(list))
	var partial error
	for _, item := range list {
		if ctx.Err() != nil {
			return containers, ctx.Err()
		}
		if !DockerID.MatchString(item.ID) {
			continue
		}
		var out dockerInspect
		if err := s.get(ctx, "/containers/"+item.ID+"/json", &out); err != nil || out.ID != item.ID {
			partial = errors.New("some Docker container details could not be read")
			continue
		}
		container, ok := projectDocker(out)
		if !ok {
			continue
		}
		if ImageID.MatchString(out.Image) {
			digest, have := images[out.Image]
			if !have {
				var image struct{ RepoDigests []string }
				if s.get(ctx, "/images/"+out.Image+"/json", &image) == nil {
					sort.Strings(image.RepoDigests)
					for _, candidate := range image.RepoDigests {
						if config.RegistryDigest.MatchString(candidate) {
							digest = candidate
							break
						}
					}
				}
				images[out.Image] = digest
			}
			container.Digest = digest
		}
		if container.State == "running" {
			var stats struct {
				MemoryStats struct{ Usage, Limit uint64 } `json:"memory_stats"`
				CPUStats    struct {
					CPUUsage struct {
						TotalUsage uint64 `json:"total_usage"`
					} `json:"cpu_usage"`
					System uint64 `json:"system_cpu_usage"`
					Online uint64 `json:"online_cpus"`
				} `json:"cpu_stats"`
			}
			if s.get(ctx, "/containers/"+item.ID+"/stats?stream=false&one-shot=true", &stats) == nil {
				container.MemoryBytes, container.MemoryLimitBytes = stats.MemoryStats.Usage, stats.MemoryStats.Limit
				container.MetricsAvailable = stats.MemoryStats.Limit > 0
				container.CPUUsage, container.SystemCPUUsage, container.OnlineCPUs = stats.CPUStats.CPUUsage.TotalUsage, stats.CPUStats.System, stats.CPUStats.Online
			}
		}
		containers = append(containers, container)
	}
	return containers, partial
}

func projectDocker(out dockerInspect) (DockerContainer, bool) {
	name := strings.ToLower(strings.TrimPrefix(out.Name, "/"))
	if !config.InfrastructureKey.MatchString(name) {
		return DockerContainer{}, false
	}
	item := DockerContainer{ID: out.ID, Name: name, Restarts: out.RestartCount, State: "unknown", Health: "unconfigured",
		Privileged: out.HostConfig.Privileged, HostNetwork: out.HostConfig.NetworkMode == "host", HostPID: out.HostConfig.PidMode == "host"}
	if ImageName.MatchString(out.Config.Image) {
		item.Image = out.Config.Image
	}
	switch out.State.Status {
	case "running", "restarting", "exited", "paused", "dead", "created", "removing":
		item.State = out.State.Status
	}
	if out.State.Health != nil {
		switch out.State.Health.Status {
		case "healthy", "unhealthy", "starting":
			item.Health = out.State.Health.Status
		}
	}
	for _, mount := range out.Mounts {
		if strings.HasSuffix(mount.Source, "/docker.sock") || strings.HasSuffix(mount.Destination, "/docker.sock") {
			item.DockerSocket = true
		}
	}
	var ports []string
	for _, bindings := range out.NetworkSettings.Ports {
		for _, binding := range bindings {
			if binding.HostIP == "" || binding.HostIP == "0.0.0.0" || binding.HostIP == "::" {
				item.BroadPublish = true
			}
			if port, err := strconv.ParseUint(binding.HostPort, 10, 16); err == nil && port > 0 {
				ports = append(ports, strconv.FormatUint(port, 10))
			}
		}
	}
	sort.Strings(ports)
	for _, port := range ports {
		if len(item.Ports) == 16 {
			break
		}
		if len(item.Ports) == 0 || item.Ports[len(item.Ports)-1] != port {
			item.Ports = append(item.Ports, port)
		}
	}
	return item, true
}

type DockerEvent struct {
	Container, ID, Action string
	Time                  int64
}

func (s *DockerSource) ContainerState(ctx context.Context, id, name string) (string, error) {
	if !DockerID.MatchString(id) || !config.InfrastructureKey.MatchString(name) {
		return "", errors.New("invalid Docker target")
	}
	var out dockerInspect
	if err := s.get(ctx, "/containers/"+id+"/json", &out); err != nil {
		return "", err
	}
	if out.ID != id || strings.ToLower(strings.TrimPrefix(out.Name, "/")) != name {
		return "", errors.New("Docker target identity changed")
	}
	return out.State.Status, nil
}

func (s *DockerSource) ChangePause(ctx context.Context, id, name string, pause bool) error {
	state, err := s.ContainerState(ctx, id, name)
	if err != nil {
		return err
	}
	want, before, action := "paused", "running", "/pause"
	if !pause {
		want, before, action = "running", "paused", "/unpause"
	}
	if state == want && !pause {
		return nil
	}
	if state != before {
		return ErrDockerStateConflict
	}
	res, err := s.request(ctx, http.MethodPost, "/containers/"+id+action)
	if err != nil {
		return err
	}
	res.Body.Close()
	verified, err := s.ContainerState(ctx, id, name)
	if err != nil || verified != want {
		return errors.New("Docker pause state could not be confirmed")
	}
	return nil
}

func (s *DockerSource) Events(ctx context.Context, since, until time.Time, visit func(DockerEvent) bool) error {
	filters := `{"type":["container"],"event":["start","die","restart","stop","pause","unpause","destroy"]}`
	timestamp := func(t time.Time) string { return fmt.Sprintf("%d.%09d", t.Unix(), t.Nanosecond()) }
	query := url.Values{"since": {timestamp(since)}, "until": {timestamp(until)}, "filters": {filters}}
	res, err := s.request(ctx, http.MethodGet, "/events?"+query.Encode())
	if err != nil {
		return err
	}
	defer res.Body.Close()
	d := json.NewDecoder(io.LimitReader(res.Body, 1<<20))
	for range 256 {
		var raw struct {
			Action   string
			TimeNano int64
			Actor    struct {
				ID         string
				Attributes struct{ Name string }
			}
		}
		if err := d.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		name := strings.ToLower(raw.Actor.Attributes.Name)
		if !config.InfrastructureKey.MatchString(name) || !DockerID.MatchString(raw.Actor.ID) || raw.TimeNano <= 0 {
			continue
		}
		switch raw.Action {
		case "start", "die", "restart", "stop", "pause", "unpause", "destroy":
			if !visit(DockerEvent{name, raw.Actor.ID, raw.Action, raw.TimeNano}) {
				return errors.New("Docker event queue unavailable")
			}
		}
	}
	return errors.New("Docker lifecycle result reached the 256-record bound")
}
