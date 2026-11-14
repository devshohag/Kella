package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestFileIntegrityBaselineAndRetry(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "config")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "app.conf")
	excluded := filepath.Join(root, "token")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "original")
	baseline := filepath.Join(dir, "baseline.json")
	var events []model.Event
	accept := true
	scan := func() error {
		return checkIntegrity(context.Background(), baseline, []string{root}, []string{excluded}, func(event model.Event) bool {
			events = append(events, event)
			return accept
		})
	}
	if err := scan(); err != nil || len(events) != 0 {
		t.Fatalf("initial baseline: %v, events %v", err, events)
	}
	write(excluded, "secret")
	write(path, "modified")
	accept = false
	if err := scan(); err == nil || len(events) != 1 {
		t.Fatalf("expected failed queue write: %v, events %v", err, events)
	}
	accept = true
	if err := scan(); err != nil || len(events) != 2 || events[0].ID != events[1].ID {
		t.Fatalf("retry: %v, events %v", err, events)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if err := scan(); err != nil || len(events) != 3 || events[2].Attrs["change"] != "permissions" {
		t.Fatalf("permissions: %v, events %v", err, events)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := scan(); err != nil || len(events) != 4 || events[3].Attrs["change"] != "deleted" {
		t.Fatalf("deletion: %v, events %v", err, events)
	}
	write(path, "new")
	if err := scan(); err != nil || len(events) != 5 || events[4].Attrs["change"] != "created" {
		t.Fatalf("creation: %v, events %v", err, events)
	}
}
