//go:build linux && kella_docker_mail_native

package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
)

// The owned fixture must run fixtures/mail/dovecot-docker-info.py. The test
// reads real Engine frames and Dovecot records, then exercises the disk queue
// and gzip HTTP uploader against a loopback test receiver, including a retry.
func TestDockerMailNativeDovecotReachesUpload(t *testing.T) {
	name := os.Getenv("KELLA_DOCKER_MAIL_FIXTURE")
	if !strings.HasPrefix(name, "kella-mail-timestamp-") || !config.MailContainerName.MatchString(name) {
		t.Fatal("set the explicitly provisioned disposable Dovecot fixture name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	source := collect.OpenDocker("/var/run/docker.sock")
	defer source.Close()
	// Read the deliberately small owned fixture's history, even if compilation
	// or other regression checks outlive its initial authentication attempts.
	since, until := time.Unix(0, 0).UTC(), time.Now().UTC()
	page, err := source.MailLogs(ctx, name, since, until)
	if err != nil {
		t.Fatal(err)
	}

	received := make(chan model.EventBatch, 2)
	var attempts atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/agent/events" || r.Header.Get("Content-Encoding") != "gzip" ||
			r.Header.Get("Authorization") != "Bearer fixture-agent-token" {
			t.Error("unexpected event upload request")
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		body, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer body.Close()
		var batch model.EventBatch
		if err := json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- batch
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer api.Close()
	cfg := config.Default()
	cfg.CloudURL, cfg.StatePath = api.URL, t.TempDir()
	agent, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	agent.serverID = "11111111-1111-1111-1111-111111111111"
	agent.api.SetToken("fixture-agent-token")
	if err := agent.queueDockerMailPage(page, config.MailDockerSource{Name: name, Service: "dovecot"},
		dockerMailCursor{At: since}, until, filepath.Join(cfg.StatePath, "cursor.json"), parsers.NewMailParser()); err != nil {
		t.Fatal(err)
	}
	queued, err := agent.queue.Peek()
	if err != nil || len(queued.Events) != 2 {
		t.Fatalf("real Dovecot login and failure did not reach the disk queue: count=%d error=%v", len(queued.Events), err)
	}
	counts := map[string]int{}
	for _, event := range queued.Events {
		counts[event.Type]++
		if event.Module != "mail" || event.Attrs["user"] != "alice@tenant-a.test" || event.SourceIP != "127.0.0.1" || len(event.Attrs) != 2 {
			t.Fatalf("native Dovecot evidence changed during parsing: %+v", event)
		}
	}
	if counts[model.TypeMailAuthSuccess] != 1 || counts[model.TypeMailAuthFailed] != 1 {
		t.Fatal("native Dovecot authentication outcomes were not distinguished")
	}
	agent.flush(ctx)
	pending, err := agent.queue.Peek()
	if err != nil || len(pending.Events) != 2 {
		t.Fatal("a failed upload removed durable mail events")
	}
	agent.flush(ctx)
	remaining, err := agent.queue.Peek()
	if err != nil || len(remaining.Events) != 0 {
		t.Fatal("successful mail upload was not acknowledged")
	}
	for attempt := 0; attempt < 2; attempt++ {
		select {
		case batch := <-received:
			if batch.SchemaVersion != 1 || batch.Platform != "linux" || batch.ServerID != agent.serverID || len(batch.Events) != 2 {
				t.Fatal("mail upload lost its compatible envelope")
			}
			for index, event := range batch.Events {
				if event.ID != queued.Events[index].ID {
					t.Fatal("upload retry changed mail event identity")
				}
			}
		case <-ctx.Done():
			t.Fatal("mail events did not reach the HTTP receiver")
		}
	}
}
