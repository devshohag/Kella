package queue

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

func event(id string) model.Event {
	return model.Event{ID: id, Ts: time.Now().UTC(), Module: "server", Type: "server.heartbeat", Severity: "info"}
}

func TestRestartKeepsUnacknowledgedEvents(t *testing.T) {
	dir := t.TempDir()
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Push(event("first")); err != nil {
		t.Fatal(err)
	}
	batch, err := q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 1 {
		t.Fatalf("got %d events", len(batch.Events))
	}
	// A failed HTTP request does not call Ack. Reopen as after process termination.
	q, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	batch, err = q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if batch.Events[0].ID != "first" {
		t.Fatal("event identity changed")
	}
	// A concurrent collector appends during upload. Ack must remove only uploaded events.
	if err := q.Push(event("second")); err != nil {
		t.Fatal(err)
	}
	if err := q.Ack(batch); err != nil {
		t.Fatal(err)
	}
	q, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	remaining, err := q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining.Events) != 1 || remaining.Events[0].ID != "second" {
		t.Fatalf("wrong remaining events: %+v", remaining.Events)
	}
}

func TestConcurrentCollectorsDoNotOverwriteEvents(t *testing.T) {
	q, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := q.Push(event(fmt.Sprint(i))); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	batch, err := q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 20 {
		t.Fatalf("got %d events", len(batch.Events))
	}
}

func TestFullQueueRejectsNewEventWithoutDeletingOldEvents(t *testing.T) {
	q, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Push(event("saved")); err != nil {
		t.Fatal(err)
	}
	q.bytes = MaxBytes
	if err := q.Push(event("rejected")); err == nil {
		t.Fatal("expected queue full error")
	}
	batch, err := q.Peek()
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Events) != 1 || batch.Events[0].ID != "saved" {
		t.Fatal("existing event lost")
	}
}
