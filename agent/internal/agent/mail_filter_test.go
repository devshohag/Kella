package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/mailfilter"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/queue"
)

func TestMailFilterCursorWaitsForDurableQueueAndReplaysStableIDs(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(mailfilter.Page{Schema: 1, NextCursor: "next", Events: []model.Event{{
			ID: "event1", Ts: time.Now().UTC(), Module: "mail", Type: mailfilter.Verdict,
			Attrs: map[string]string{"schema": "1", "adapter": "fixture", "messageId": "m1", "revision": "r1",
				"recipient": "alice@example.test", "direction": "incoming", "verdict": "quarantined",
				"category": "spam", "score": "6", "reasons": "[]", "state": "held"},
		}}})
	}))
	defer provider.Close()
	adapter, err := mailfilter.New(provider.URL, "fixture", "fixture-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	root := t.TempDir()
	q, err := queue.Open(filepath.Join(root, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.MailFilter.Adapter = "fixture"
	agent := &Agent{cfg: cfg, filter: adapter, queue: q}
	// A missing cursor directory makes checkpointing fail after the event has persisted.
	checkpoint := filepath.Join(root, "checkpoint", "cursor")
	if _, err := agent.collectMailFilterPage(context.Background(), checkpoint); err == nil {
		t.Fatal("expected checkpoint failure")
	}
	first, _ := q.Peek()
	if len(first.Events) != 1 {
		t.Fatal("event not persisted before checkpoint")
	}
	if err := os.Mkdir(filepath.Dir(checkpoint), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.collectMailFilterPage(context.Background(), checkpoint); err != nil {
		t.Fatal(err)
	}
	second, _ := q.Peek()
	if len(second.Events) != 2 || second.Events[0].ID != second.Events[1].ID {
		t.Fatal("retry changed the durable event identity")
	}
	value, _ := os.ReadFile(checkpoint)
	if string(value) != "next" {
		t.Fatal("cursor not checkpointed")
	}
}

func TestInvalidFilterPageDoesNotPoisonQueueOrAdvanceCursor(t *testing.T) {
	var invalid atomic.Bool
	invalid.Store(true)
	at := time.Now().UTC()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attrs := map[string]string{"schema": "1", "adapter": "fixture", "messageId": "m1", "revision": "r1",
			"recipient": "alice@example.test", "direction": "incoming", "verdict": "quarantined", "category": "spam",
			"score": "6", "reasons": "[]", "state": "held"}
		bad := make(map[string]string)
		for key, value := range attrs {
			bad[key] = value
		}
		if invalid.Load() {
			bad["direction"] = "incoming outgoing"
		}
		json.NewEncoder(w).Encode(mailfilter.Page{Schema: 1, NextCursor: "next", Events: []model.Event{
			{ID: "e1", Ts: at, Module: "mail", Type: mailfilter.Verdict, Attrs: attrs},
			{ID: "e2", Ts: at, Module: "mail", Type: mailfilter.Verdict, Attrs: bad},
		}})
	}))
	defer provider.Close()
	adapter, err := mailfilter.New(provider.URL, "fixture", "fixture-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	root := t.TempDir()
	q, err := queue.Open(filepath.Join(root, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.MailFilter.Adapter = "fixture"
	agent := &Agent{cfg: cfg, filter: adapter, queue: q}
	cursor := filepath.Join(root, "cursor")
	if _, err := agent.collectMailFilterPage(context.Background(), cursor); err == nil {
		t.Fatal("invalid page accepted")
	}
	batch, _ := q.Peek()
	if len(batch.Events) != 0 {
		t.Fatal("partially validated page entered upload queue")
	}
	if _, err := os.Stat(cursor); !os.IsNotExist(err) {
		t.Fatal("invalid page advanced cursor")
	}
	invalid.Store(false)
	if _, err := agent.collectMailFilterPage(context.Background(), cursor); err != nil {
		t.Fatal(err)
	}
	batch, _ = q.Peek()
	if len(batch.Events) != 2 {
		t.Fatal("repaired page was not replayed")
	}
}
