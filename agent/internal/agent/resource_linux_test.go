package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestBaseAgentResources runs the built agent against a controlled local API.
// Set KELLA_RESOURCE_AGENT to the absolute path of the Linux agent binary.
func TestBaseAgentResources(t *testing.T) {
	binary := os.Getenv("KELLA_RESOURCE_AGENT")
	if binary == "" {
		t.Skip("set KELLA_RESOURCE_AGENT to run the process workload")
	}
	var heartbeats, failures atomic.Int64
	var facts atomic.Bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/facts":
			facts.Store(true)
		case "/api/agent/events":
			reader, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "invalid gzip", 400)
				return
			}
			defer reader.Close()
			var batch struct{ Events []struct{ Type string } }
			if json.NewDecoder(reader).Decode(&batch) != nil {
				http.Error(w, "invalid batch", 400)
				return
			}
			for _, event := range batch.Events {
				switch event.Type {
				case "server.heartbeat":
					heartbeats.Add(1)
				case "server.ssh_auth_failed":
					failures.Add(1)
				}
			}
		case "/api/agent/commands":
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		default:
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()

	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	logPath := filepath.Join(dir, "auth.log")
	config := filepath.Join(dir, "agent.yaml")
	for name, data := range map[string]string{
		token:   "11111111-1111-4111-8111-111111111111 test-token",
		logPath: "",
		config:  fmt.Sprintf("cloudUrl: %s\ntokenPath: %s\nstatePath: %s\nheartbeatInterval: 5s\nflushInterval: 1s\nlogs:\n  auth: %s\n  mail: ''\n", api.URL, token, dir, logPath),
	} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	logFile, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", config)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	proc := fmt.Sprintf("/proc/%d", cmd.Process.Pid)
	ticks, err := exec.Command("getconf", "CLK_TCK").Output()
	if err != nil {
		t.Fatal(err)
	}
	hertz, err := strconv.ParseFloat(strings.TrimSpace(string(ticks)), 64)
	if err != nil || hertz <= 0 {
		t.Fatalf("invalid clock ticks: %q", ticks)
	}
	start := time.Now()
	cpuBefore, _ := processResources(t, proc)
	var peak int64
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for second := 0; second < 30; second++ {
		<-ticker.C
		_, rss := processResources(t, proc)
		peak = max(peak, rss)
		if second >= 5 {
			for range 5 {
				if _, err := io.WriteString(logFile, "Nov 14 00:00:00 fixture sshd[100]: Failed password for root from 192.0.2.10 port 51234 ssh2\n"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	cpuAfter, rss := processResources(t, proc)
	peak = max(peak, rss)
	cpuPercent := float64(cpuAfter-cpuBefore) / hertz / time.Since(start).Seconds() * 100
	const workloadCores = 4
	hostPercent := cpuPercent / workloadCores
	t.Logf("base agent: peak sampled RSS %.2f MiB, average CPU %.3f%% of four cores (%.3f%% of one core), %d heartbeats, %d SSH events",
		float64(peak)/(1<<20), hostPercent, cpuPercent, heartbeats.Load(), failures.Load())
	if !facts.Load() || heartbeats.Load() < 4 || failures.Load() < 100 {
		t.Fatal("workload did not observe enough agent telemetry")
	}
	if peak >= 50_000_000 || hostPercent >= 1 {
		t.Fatal("base agent exceeded the workload resource budget")
	}
}

func processResources(t *testing.T, proc string) (int64, int64) {
	t.Helper()
	stat, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(fields) < 13 {
		t.Fatal("missing process CPU counters")
	}
	user, userErr := strconv.ParseInt(fields[11], 10, 64)
	system, systemErr := strconv.ParseInt(fields[12], 10, 64)
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	if userErr != nil || systemErr != nil || err != nil {
		t.Fatalf("read process resources: %v %v %v", userErr, systemErr, err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			kib, err := strconv.ParseInt(strings.Fields(rest)[0], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return user + system, kib * 1024
		}
	}
	t.Fatal("missing VmRSS")
	return 0, 0
}
