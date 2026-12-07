package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/queue"
)

func TestDockerMailReadinessRefreshesReportedFacts(t *testing.T) {
	root := t.TempDir()
	socket := filepath.Join(root, "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("unexpected Docker mutation")
		}
		if strings.HasSuffix(r.URL.Path, "/json") {
			json.NewEncoder(w).Encode(map[string]any{"Id": strings.Repeat("a", 64), "Name": "/mail-test", "Config": map[string]bool{"Tty": false}})
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	cfg := config.Default()
	cfg.StatePath = filepath.Join(root, "state")
	cfg.TokenPath = filepath.Join(root, "token")
	cfg.MailDocker = config.MailDocker{Socket: socket, Sources: []config.MailDockerSource{{Name: "mail-test", Service: "dovecot"}}}
	agent, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); agent.collectDockerMail(ctx, cfg.MailDocker.Sources[0]) }()
	defer func() { cancel(); <-done }()
	deadline := time.After(3 * time.Second)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if state, ok := agent.mailDockerStatus.Load("mail-test"); ok && state == "enabled" {
			break
		}
		select {
		case <-deadline:
			t.Fatal("source did not become readable")
		case <-tick.C:
		}
	}
	_, _, capabilities := agent.platformFacts(ctx)
	if capabilities["source.mail_log"] != "enabled" || capabilities["source.mail_docker.mail-test"] != "enabled" {
		t.Fatal("readable source was not represented in reported facts")
	}
	if !agent.factsDirty.Swap(false) {
		t.Fatal("readiness change would wait for the six-hour discovery interval")
	}
}

func TestDockerMailCheckpointRetryAndDirectDovecotPrefix(t *testing.T) {
	for _, level := range []string{"", "Info: "} {
		t.Run("level="+level, func(t *testing.T) {
			root := t.TempDir()
			q, err := queue.Open(filepath.Join(root, "queue"))
			if err != nil {
				t.Fatal(err)
			}
			a := &Agent{queue: q}
			at := time.Now().UTC()
			old := dockerMailCursor{At: at.Add(-time.Second)}
			source := config.MailDockerSource{Name: "dovecot-test", Service: "dovecot"}
			page := collect.MailLogPage{ContainerID: "source-id", Lines: []collect.MailLogLine{
				{At: at, Text: "Dec 02 00:00:00 imap-login: " + level + "Login: user=<alice@example.test>, method=PLAIN, rip=192.0.2.1"},
				{At: at, Text: "Dec 02 00:00:00 imap-login: " + level + "Login: user=<alice@example.test>, method=PLAIN, rip=192.0.2.1"},
			}}
			path := filepath.Join(root, "missing", "cursor.json")
			original := parsers.NewMailParser()
			if err := a.queueDockerMailPage(page, source, old, at, path, original.Clone()); err == nil {
				t.Fatal("expected checkpoint failure")
			}
			if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := a.queueDockerMailPage(page, source, old, at, path, original.Clone()); err != nil {
				t.Fatal(err)
			}
			batch, err := q.Peek()
			if err != nil {
				t.Fatal(err)
			}
			if len(batch.Events) != 4 || batch.Events[0].ID != batch.Events[2].ID || batch.Events[0].ID == batch.Events[1].ID {
				t.Fatal("checkpoint retry changed identity or collapsed identical source records")
			}
			if batch.Events[0].Attrs["user"] != "alice@example.test" || !batch.Events[0].Ts.Equal(at) {
				t.Fatal("normalized Dovecot event lost facts")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var saved dockerMailCursor
			if json.Unmarshal(data, &saved) != nil || saved.Seen != 2 {
				t.Fatal("incorrect inclusive timestamp checkpoint")
			}
			if err := a.queueDockerMailPage(page, source, saved, at.Add(time.Second), path, original.Clone()); err != nil {
				t.Fatal(err)
			}
			batch, _ = q.Peek()
			if len(batch.Events) != 4 {
				t.Fatal("checkpoint boundary emitted duplicate observations")
			}
		})
	}
}

func TestDockerMailStagedParserDoesNotLoseQueuedMessageOnCheckpointFailure(t *testing.T) {
	root := t.TempDir()
	q, err := queue.Open(filepath.Join(root, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{queue: q}
	at := time.Now().UTC()
	page := collect.MailLogPage{ContainerID: "source-id", Lines: []collect.MailLogLine{
		{At: at, Text: "postfix/smtpd[123]: ABC123: client=host[192.0.2.1], sasl_method=PLAIN, sasl_username=alice@example.test"},
		{At: at, Text: "postfix/qmgr[123]: ABC123: from=<alice@example.test>, size=100, nrcpt=1 (queue active)"},
	}}
	source := config.MailDockerSource{Name: "postfix-test", Service: "postfix"}
	path := filepath.Join(root, "missing", "cursor.json")
	original := parsers.NewMailParser()
	if err := a.queueDockerMailPage(page, source, dockerMailCursor{}, at, path, original.Clone()); err == nil {
		t.Fatal("checkpoint unexpectedly succeeded")
	}
	os.Mkdir(filepath.Dir(path), 0700)
	if err := a.queueDockerMailPage(page, source, dockerMailCursor{}, at, path, original.Clone()); err != nil {
		t.Fatal(err)
	}
	batch, _ := q.Peek()
	if len(batch.Events) != 2 || batch.Events[0].ID != batch.Events[1].ID {
		t.Fatal("parser suppressed an uncommitted queued event on replay")
	}
}
