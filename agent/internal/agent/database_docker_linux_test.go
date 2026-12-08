package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/queue"
)

func TestDatabaseDockerInclusiveBoundaryAndFullQueue(t *testing.T) {
	root := t.TempDir()
	q, err := queue.Open(filepath.Join(root, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{queue: q}
	at := time.Now().UTC()
	line := "2026-12-08 00:00:00.000 UTC [81] FATAL:  password authentication failed for user \"fixture\""
	page := collect.MailLogPage{ContainerID: "fixture-id", Lines: []collect.MailLogLine{{At: at, Text: line}, {At: at, Text: line}}}
	source := config.Database{Name: "fixture-db", Engine: "postgresql"}
	path := filepath.Join(root, "cursor.json")
	if err := a.queueDockerDatabasePage(page, source, dockerDatabaseCursor{}, at, path); err != nil {
		t.Fatal(err)
	}
	batch, err := q.Peek()
	if err != nil || len(batch.Events) != 2 || batch.Events[0].ID == batch.Events[1].ID {
		t.Fatal("identical simultaneous attempts collapsed")
	}
	if err := a.queueDockerDatabasePage(page, source, dockerDatabaseCursor{Container: page.ContainerID, At: at, Seen: 2}, at.Add(time.Second), path); err != nil {
		t.Fatal(err)
	}
	batch, _ = q.Peek()
	if len(batch.Events) != 2 {
		t.Fatal("inclusive boundary repeated")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(root, "full")
	if err := os.Mkdir(full, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(full, "00000000000000000001-event.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(queue.MaxBytes); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	a.queue, err = queue.Open(full)
	if err != nil {
		t.Fatal(err)
	}
	if a.queueDockerDatabasePage(page, source, dockerDatabaseCursor{}, at, path) == nil {
		t.Fatal("full queue accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("unpersisted event advanced checkpoint")
	}
}
