package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/mgr"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestWindowsServiceIntegration(t *testing.T) {
	binary := os.Getenv("KELLA_TEST_WINDOWS_SERVICE_BINARY")
	if binary == "" {
		t.Skip("set KELLA_TEST_WINDOWS_SERVICE_BINARY on an elevated disposable Windows host")
	}
	for _, base := range []string{os.Getenv("ProgramData"), os.Getenv("ProgramFiles")} {
		if _, err := os.Lstat(filepath.Join(base, "Kella")); !os.IsNotExist(err) {
			t.Fatal("service fixture requires a clean disposable Windows host")
		}
	}
	scm, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer scm.Disconnect()
	if existing, err := scm.OpenService(serviceName); err == nil {
		existing.Close()
		t.Fatal("a KellaAgent service is already installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	api, enrollments, reports := windowsFixtureAPI(t)
	cfg, err := json.Marshal(map[string]any{"cloudUrl": api, "enrollmentKey": "fixture", "heartbeatInterval": "1s", "flushInterval": "100ms",
		"windows": map[string]bool{"securityLog": false, "systemLog": true}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	installer, err := filepath.Abs(filepath.Join("..", "..", "..", "deploy", "install-windows.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	powershell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	invoke := func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, powershell, append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installer}, args...)...).CombinedOutput()
	}
	if out, err := invoke(ctx, "-Operation", "Install", "-AgentPath", binary, "-ConfigPath", path); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		if out, err := invoke(cleanup, "-Operation", "Uninstall"); err != nil {
			t.Errorf("uninstall: %v\n%s", err, out)
		}
	})
	for _, operation := range []string{"Start", "Restart"} {
		previous := reports.Load()
		if out, err := invoke(ctx, "-Operation", operation); err != nil {
			t.Fatalf("%s: %v\n%s", operation, err, out)
		}
		waitForWindowsReports(t, ctx, reports, previous)
	}
	service, err := scm.OpenService(serviceName)
	if err != nil {
		t.Fatal(err)
	}
	status, err := service.Query()
	service.Close()
	if err != nil || status.ProcessId == 0 {
		t.Fatalf("query fixture process: %+v, %v", status, err)
	}
	process, err := os.FindProcess(int(status.ProcessId))
	if err != nil {
		t.Fatal(err)
	}
	defer process.Release()
	if err := process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitForWindowsReports(t, ctx, reports, reports.Load()+1)
	if out, err := invoke(ctx, "-Operation", "Stop"); err != nil {
		t.Fatalf("stop: %v\n%s", err, out)
	}
	if out, err := invoke(ctx, "-Operation", "Uninstall"); err != nil {
		t.Fatalf("uninstall for replacement: %v\n%s", err, out)
	}
	if out, err := invoke(ctx, "-Operation", "Install", "-AgentPath", binary, "-ConfigPath", path); err != nil {
		t.Fatalf("reinstall: %v\n%s", err, out)
	}
	previous := reports.Load()
	if out, err := invoke(ctx, "-Operation", "Start"); err != nil {
		t.Fatalf("start after replacement: %v\n%s", err, out)
	}
	waitForWindowsReports(t, ctx, reports, previous)
	if enrollments.Load() != 1 {
		t.Fatalf("agent did not reuse enrollment after restart and reinstall: %d enrollments", enrollments.Load())
	}
}

func windowsFixtureAPI(t *testing.T) (string, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var enrollments, reports atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/agent/enroll":
			enrollments.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(model.EnrollResponse{ServerID: "a4929607-6d06-42ef-b325-a6625074cc3a", AgentToken: "fixture-token"})
		case "/api/agent/facts":
			var facts model.Facts
			if json.NewDecoder(request.Body).Decode(&facts) != nil || facts.Capabilities["platform.windows"] != "available" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case "/api/agent/events":
			body, err := gzip.NewReader(request.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer body.Close()
			var batch model.EventBatch
			if json.NewDecoder(body).Decode(&batch) != nil || batch.Platform != "windows" || batch.SchemaVersion != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			for _, event := range batch.Events {
				if event.Type == model.TypeHeartbeat && event.Attrs["memPct"] != "0" {
					reports.Add(1)
				}
			}
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			select {
			case <-request.Context().Done():
			case <-time.After(time.Second):
				_, _ = w.Write([]byte("[]"))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(api.Close)
	return api.URL, &enrollments, &reports
}

func TestWindowsAgentForegroundIntegration(t *testing.T) {
	api, enrollments, reports := windowsFixtureAPI(t)
	dir := t.TempDir()
	cfg, err := json.Marshal(map[string]any{"cloudUrl": api, "enrollmentKey": "fixture", "heartbeatInterval": "200ms", "flushInterval": "100ms",
		"tokenPath": filepath.Join(dir, "token"), "statePath": filepath.Join(dir, "state"),
		"windows": map[string]bool{"securityLog": false, "systemLog": true}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.yaml")
	if err := os.WriteFile(path, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		previous := reports.Load()
		done := make(chan error, 1)
		go func() { done <- runAgent(ctx, path, false) }()
		ticker := time.NewTicker(100 * time.Millisecond)
		for reports.Load() <= previous {
			select {
			case err := <-done:
				ticker.Stop()
				t.Fatalf("Windows agent exited before reporting: %v", err)
			case <-ctx.Done():
				ticker.Stop()
				t.Fatal("Windows agent did not report a heartbeat")
			case <-ticker.C:
			}
		}
		ticker.Stop()
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if enrollments.Load() != 1 {
		t.Fatalf("unexpected repeat enrollments: %d", enrollments.Load())
	}
}

func waitForWindowsReports(t *testing.T, ctx context.Context, reports *atomic.Int32, previous int32) {
	t.Helper()
	for reports.Load() <= previous {
		select {
		case <-ctx.Done():
			t.Fatal("Windows agent did not report a heartbeat")
		case <-time.After(150 * time.Millisecond):
		}
	}
}
