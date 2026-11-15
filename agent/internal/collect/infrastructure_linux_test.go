package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/devshohag/kella/agent/internal/config"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDatabaseAdaptersFixture(t *testing.T) {
	for _, sample := range []struct{ dsn, engine string }{{"KELLA_TEST_PG_DSN", "postgresql"}, {"KELLA_TEST_MYSQL_DSN", "mysql"}} {
		t.Run(sample.engine, func(t *testing.T) {
			if os.Getenv(sample.dsn) == "" {
				t.Skip("set DSN to an isolated read-only database fixture")
			}
			source := OpenDatabase(config.Database{Name: sample.engine, Engine: sample.engine, DSNEnv: sample.dsn})
			defer source.Close()
			attrs, failures := source.Snapshot(context.Background())
			if attrs["status"] != "available" || attrs["connections"] == "" || attrs["exposure"] == "" || attrs["tls"] == "" {
				t.Fatalf("failed read-only database observation: %v", attrs)
			}
			if sample.engine == "mysql" && (failures == nil || attrs["authSource"] != "mysql-host-cache") {
				t.Fatalf("missing MySQL authentication counter: %v", attrs)
			}
		})
	}
}

func TestDockerReadOnlyInventoryAndLifecycle(t *testing.T) {
	id := strings.Repeat("a", 64)
	digest := "sha256:" + strings.Repeat("b", 64)
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/v1.44/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/v1.44") {
		case "/containers/json":
			fmt.Fprintf(w, `[{"Id":"%s"}]`, id)
		case "/containers/" + id + "/json":
			fmt.Fprintf(w, `{"Id":"%s","Name":"/fixture","Image":"%s","RestartCount":2,"Config":{"Image":"alpine:3.22","Env":["SECRET=discard"]},"State":{"Status":"running","Health":{"Status":"healthy"}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}}`, id, digest)
		case "/containers/" + id + "/stats":
			fmt.Fprint(w, `{"memory_stats":{"usage":1048576,"limit":2097152},"cpu_stats":{"cpu_usage":{"total_usage":200},"system_cpu_usage":800,"online_cpus":2}}`)
		case "/images/" + digest + "/json":
			fmt.Fprintf(w, `{"RepoDigests":["alpine@%s"]}`, digest)
		case "/events":
			if r.URL.Query().Get("until") != fmt.Sprintf("%d.%09d", now.Unix(), now.Nanosecond()) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"Action":"restart","timeNano":%d,"Actor":{"ID":"%s","Attributes":{"name":"fixture"}}}`, now.UnixNano(), id)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	source := OpenDocker(socket)
	defer source.Close()
	items, err := source.Inventory(context.Background())
	if err != nil || len(items) != 1 || items[0].Digest != "alpine@"+digest || items[0].MemoryBytes != 1048576 ||
		items[0].MemoryLimitBytes != 2097152 || items[0].CPUUsage != 200 || items[0].SystemCPUUsage != 800 ||
		!items[0].BroadPublish || strings.Join(items[0].Ports, ",") != "8080" {
		t.Fatalf("inventory: %+v, %v", items, err)
	}
	var evidence []DockerEvent
	err = source.Events(context.Background(), now.Add(-time.Second), now, func(item DockerEvent) bool { evidence = append(evidence, item); return true })
	if err != nil || len(evidence) != 1 || evidence[0].Action != "restart" {
		t.Fatalf("lifecycle: %+v, %v", evidence, err)
	}
	if err := source.ChangePause(context.Background(), id, "fixture", true); err == nil {
		t.Fatal("read-only socket must reject changes")
	}
}

func TestDockerNativeObserverAndPauseFixture(t *testing.T) {
	observer, control := os.Getenv("KELLA_TEST_DOCKER_OBSERVER"), os.Getenv("KELLA_TEST_DOCKER_CONTROL")
	if observer == "" || control == "" {
		t.Skip("set both sockets for a dedicated empty Docker daemon with a single fixture")
	}
	readOnly := OpenDocker(observer)
	defer readOnly.Close()
	mutator := OpenDocker(control)
	defer mutator.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	items, err := readOnly.Inventory(ctx)
	if err != nil || len(items) != 1 || items[0].Name != "kella-observed" || items[0].State != "running" {
		t.Fatalf("native Docker fixture inventory: %+v, %v", items, err)
	}
	item := items[0]
	if err := readOnly.ChangePause(ctx, item.ID, item.Name, true); err == nil {
		t.Fatal("observer socket allowed a Docker change")
	}
	if err := mutator.ChangePause(ctx, item.ID, item.Name, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mutator.ChangePause(context.Background(), item.ID, item.Name, false) })
	if err := mutator.ChangePause(ctx, item.ID, item.Name, false); err != nil {
		t.Fatal(err)
	}
	var events int
	until := time.Now().Add(200 * time.Millisecond)
	err = readOnly.Events(ctx, until.Add(-time.Minute), until, func(event DockerEvent) bool {
		if event.ID == item.ID && (event.Action == "start" || event.Action == "pause" || event.Action == "unpause") {
			events++
		}
		return true
	})
	if err != nil || events < 1 {
		t.Fatalf("native Docker lifecycle: %d events, %v", events, err)
	}
}

func TestTrivyFreshnessFailureAndDuplicates(t *testing.T) {
	cache := t.TempDir()
	if err := os.Mkdir(filepath.Join(cache, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(cache, "db", "metadata.json")
	now := time.Date(2026, 11, 15, 5, 0, 0, 0, time.UTC)
	if got := TrivyDBStatus(cache, now); got != "unavailable" {
		t.Fatalf("missing database: %s", got)
	}
	if err := os.WriteFile(file, []byte(`{"UpdatedAt":"2026-11-14T13:00:00Z","NextUpdate":"2026-11-15T13:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if TrivyDBStatus(cache, now) != "available" || TrivyDBStatus(cache, now.Add(120*time.Hour)) != "stale" {
		t.Fatal("incorrect scanner database freshness")
	}
	item := `{"VulnerabilityID":"CVE-2025-1000","PkgName":"fixture","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH"}`
	records, err := parseTrivy([]byte(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[` + item + "," + item + `]}]}`))
	if err != nil || len(records) != 1 || records[0].FixedVersion != "1.1" || records[0].Severity != "high" {
		t.Fatalf("Trivy projection: %+v, %v", records, err)
	}
	var many []string
	for i := range 128 {
		many = append(many, fmt.Sprintf(`{"VulnerabilityID":"CVE-2025-%d","PkgName":"fixture","InstalledVersion":"1.0","Severity":"LOW"}`, i+2000))
	}
	many = append(many, item)
	limited, err := parseTrivy([]byte(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[` + strings.Join(many, ",") + `]}]}`))
	if err == nil || len(limited) != 128 || limited[0].Severity != "high" {
		t.Fatal("partial scanner output must retain high-severity findings")
	}
	if _, err := ScanTrivy(context.Background(), config.Scanner{Executable: "/missing-trivy", CacheDir: cache}, "alpine@sha256:"+strings.Repeat("c", 64)); err == nil {
		t.Fatal("scanner startup failure was hidden")
	}
}

func TestTrivyNativeReportFixture(t *testing.T) {
	path := os.Getenv("KELLA_TEST_TRIVY_REPORT")
	if path == "" {
		t.Skip("set a report generated by the isolated Trivy fixture")
	}
	if status := TrivyDBStatus(filepath.Dir(path), time.Now()); status != "available" {
		t.Fatalf("native vulnerability database status: %s", status)
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 2<<20 {
		t.Fatalf("native report exceeded output budget or was unavailable: %d bytes, %v", len(raw), err)
	}
	findings, parseErr := parseTrivy(raw)
	if len(findings) == 0 || len(findings) > 128 || (parseErr != nil && len(findings) != 128) {
		t.Fatalf("unexpected native report projection: %d findings, %v", len(findings), parseErr)
	}
}

func TestKubernetesScopedClusterFixture(t *testing.T) {
	base, token, ca := os.Getenv("KELLA_TEST_KUBE_BASE"), os.Getenv("KELLA_TEST_KUBE_TOKEN"), os.Getenv("KELLA_TEST_KUBE_CA")
	if base == "" || token == "" || ca == "" {
		t.Skip("set isolated Kubernetes API, token file and CA file")
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid Kubernetes fixture CA")
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "kubernetes.default.svc", MinVersion: tls.VersionTLS12}}, Timeout: 25 * time.Second}
	settings := config.Kubernetes{Cluster: "fixture", Namespaces: []string{"default", "kella-forbidden"}, Nodes: true}
	source := newKubernetesSource(base, token, client, settings)
	defer source.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	inventory, err := source.Inventory(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	var uid string
	for _, item := range inventory.Observations("default") {
		if item["workload"] == "default/deployment/example-deployment" {
			uid = item["uid"]
		}
	}
	if uid == "" {
		t.Fatal("expected exact Deployment identity")
	}
	const control = "d1c48979-2e46-41c8-983d-fcb9ab32f27f"
	if err := source.ChangeRollout(ctx, "default/example-deployment", uid, control, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = source.ChangeRollout(context.Background(), "default/example-deployment", uid, control, false)
	})
	if err := source.ChangeRollout(ctx, "default/example-deployment", uid, control, false); err != nil {
		t.Fatal(err)
	}
	if err := source.CheckNamespace(ctx, "kella-forbidden"); err != KubernetesAPIError(403) {
		t.Fatalf("unexpected cross-namespace permission: %v", err)
	}
	if err := source.CheckNamespace(ctx, "outside-local-scope"); err == nil {
		t.Fatal("unexpected local namespace access")
	}
	if nodes, err := source.Nodes(ctx); err != nil || len(nodes) != 1 {
		t.Fatalf("node scope: %d, %v", len(nodes), err)
	}
	if version, err := source.WatchWarnings(ctx, "default", "", func(KubernetesEvent) bool { return true }); err != nil || version == "" {
		t.Fatalf("native namespace event list/watch: version=%q, error=%v", version, err)
	}
}

func TestKubernetesWatchRelistsAfterExpiredVersion(t *testing.T) {
	token := filepath.Join(t.TempDir(), "service-token")
	if err := os.WriteFile(token, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Path != "/api/v1/namespaces/default/events" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Query().Get("resourceVersion") {
		case "1":
			fmt.Fprint(w, `{"type":"ERROR","object":{"code":410}}`)
		case "":
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"8"},"items":[]}`)
		case "8":
			fmt.Fprint(w, `{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"9"}}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer service.Close()
	source := newKubernetesSource(service.URL, token, service.Client(), config.Kubernetes{Namespaces: []string{"default"}})
	defer source.Close()
	visit := func(KubernetesEvent) bool { t.Error("unexpected Kubernetes event"); return true }
	version, err := source.WatchWarnings(context.Background(), "default", "1", visit)
	if version != "" || err != KubernetesAPIError(410) {
		t.Fatalf("expired cursor: version=%q err=%v", version, err)
	}
	version, err = source.WatchWarnings(context.Background(), "default", version, visit)
	if version != "9" || err != nil {
		t.Fatalf("replacement cursor: version=%q err=%v", version, err)
	}
}
