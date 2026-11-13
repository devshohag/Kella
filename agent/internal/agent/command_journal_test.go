package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestCommandJournalRecoversWithoutReexecution(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	journal := commandJournal{dir: dir}
	command := model.Command{ID: "completed"}
	calls := 0
	run := func(context.Context, model.Command) (string, error) {
		calls++
		return "saved result", nil
	}
	if err := journal.execute(ctx, command, run); err != nil {
		t.Fatal(err)
	}
	if err := journal.flush(ctx, func(context.Context, string, model.CommandAck) error {
		return errors.New("offline")
	}); err == nil {
		t.Fatal("expected acknowledgement failure")
	}
	if err := os.WriteFile(filepath.Join(dir, "interrupted.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := commandJournal{dir: dir}
	for _, id := range []string{"completed", "interrupted"} {
		if err := restarted.execute(ctx, model.Command{ID: id}, run); err != nil {
			t.Fatal(err)
		}
	}
	results := map[string]model.CommandAck{}
	if err := restarted.flush(ctx, func(_ context.Context, id string, ack model.CommandAck) error {
		results[id] = ack
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := restarted.execute(ctx, command, run); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(results) != 2 || !results["completed"].Ok || results["completed"].Output != "saved result" ||
		results["interrupted"].Ok || results["interrupted"].Output == "" {
		t.Fatalf("unexpected execution or results: calls=%d results=%v", calls, results)
	}
}
