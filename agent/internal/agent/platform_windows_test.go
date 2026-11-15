package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
)

func TestWindowsServiceReadAndFileBaseline(t *testing.T) {
	ctx := context.Background()
	if platformServiceState(ctx, "EventLog") != collect.ServiceUp {
		t.Fatal("Windows Event Log service should be running")
	}
	if platformServiceState(ctx, "KellaMissingFixtureService") != collect.ServiceUnknown {
		t.Fatal("missing service is not accessible")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "watched")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(root, "site.ini")
	if err := os.WriteFile(name, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(dir, "baseline.json")
	var observed []model.Event
	push := func(event model.Event) bool { observed = append(observed, event); return true }
	if err := checkIntegrity(ctx, baseline, []string{root}, nil, push); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("after!"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := checkIntegrity(ctx, baseline, []string{root}, nil, push); err != nil {
			t.Fatal(err)
		}
	}
	if len(observed) != 1 || observed[0].Attrs["change"] != "modified" || observed[0].Attrs["path"] != name {
		t.Fatalf("unexpected file change: %+v", observed)
	}
	budget := int64(1)
	if err := scanIntegrityRoot(ctx, root, nil, map[string]fileFingerprint{}, &budget); err == nil {
		t.Fatal("integrity scan should stop at its read budget")
	}
	if _, err := openIntegrityRoot(filepath.Join(name, "invalid")); err == nil {
		t.Fatal("a file cannot be opened as the integrity scope's directory")
	}
}

func TestWindowsCursorReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "channel.cursor")
	for _, checkpoint := range []uint64{100, 105, 3} {
		if err := writeWindowsCursor(path, checkpoint); err != nil {
			t.Fatal(err)
		}
		value, err := readWindowsCursor(path)
		if err != nil || value != checkpoint {
			t.Fatalf("checkpoint = %d, err = %v", value, err)
		}
	}
}
