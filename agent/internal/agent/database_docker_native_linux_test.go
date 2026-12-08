//go:build linux && kella_docker_database_native

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/queue"
)

func TestDockerDatabaseNativeQueueReplay(t *testing.T) {
	name := os.Getenv("KELLA_DOCKER_DB_FIXTURE")
	if !strings.HasPrefix(name, "kella-db-auth-fixture-") {
		t.Fatal("owned PostgreSQL producer required")
	}
	client := collect.OpenDocker("/var/run/docker.sock")
	defer client.Close()
	until := time.Now().UTC().Add(-time.Second)
	page, err := client.ContainerLogs(context.Background(), name, time.Unix(0, 0), until)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	q, err := queue.Open(filepath.Join(root, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{queue: q}
	source := config.Database{Name: "fixture-db", Engine: "postgresql"}
	path := filepath.Join(root, "missing", "cursor.json")
	if a.queueDockerDatabasePage(page, source, dockerDatabaseCursor{}, until, path) == nil {
		t.Fatal("checkpoint failure expected")
	}
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.queueDockerDatabasePage(page, source, dockerDatabaseCursor{}, until, path); err != nil {
		t.Fatal(err)
	}
	batch, err := q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 2 || batch.Events[0].ID != batch.Events[1].ID {
		t.Fatal("one real failure and stable retry ID expected")
	}
	e := batch.Events[0]
	if e.Type != "database.auth_failed" || e.Module != "database" || e.Attrs["database"] != "fixture-db" || e.Attrs["failures"] != "1" || len(e.Attrs) != 3 {
		t.Fatal("incorrect or private event projection")
	}
	if e.Ts.IsZero() || e.Ts.After(until) {
		t.Fatal("source timestamp lost")
	}
	next, err := client.ContainerLogs(context.Background(), name, until, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.queueDockerDatabasePage(next, source, dockerDatabaseCursor{Container: page.ContainerID, At: until}, time.Now().UTC(), path); err != nil {
		t.Fatal(err)
	}
	after, err := q.Peek()
	if err != nil || len(after.Events) != 2 {
		t.Fatal("committed observations were emitted again")
	}
}

func TestDockerDatabaseNativeReadiness(t *testing.T) {
	name := os.Getenv("KELLA_DOCKER_DB_FIXTURE")
	if !strings.HasPrefix(name, "kella-db-auth-fixture-") {
		t.Fatal("owned PostgreSQL producer required")
	}
	cfg := config.Default()
	cfg.StatePath = t.TempDir()
	q, err := queue.Open(filepath.Join(cfg.StatePath, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: cfg, queue: q}
	source := config.Database{Name: "fixture-db", Engine: "postgresql", AuthDockerSocket: "/var/run/docker.sock", AuthDockerContainer: name}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.collectDockerDatabaseAuth(ctx, source) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if state, ok := a.databaseDockerStatus.Load(source.Name); ok && state == "enabled" {
			if !a.factsDirty.Load() {
				t.Fatal("readiness update not scheduled")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("native source readiness not reported")
}
