package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/queue"
)

func TestDockerMailCheckpointRetryAndDirectDovecotPrefix(t *testing.T) {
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
		{At: at, Text: "Dec 02 00:00:00 imap-login: Login: user=<alice@example.test>, method=PLAIN, rip=192.0.2.1"},
		{At: at, Text: "Dec 02 00:00:00 imap-login: Login: user=<alice@example.test>, method=PLAIN, rip=192.0.2.1"},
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
