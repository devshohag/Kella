package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/queue"
)

type databaseWindowReader func(context.Context, string, time.Time, time.Time) (collect.MailLogPage, error)

func (f databaseWindowReader) ContainerLogs(c context.Context, n string, s, u time.Time) (collect.MailLogPage, error) {
	return f(c, n, s, u)
}

func TestDatabaseDockerShrinksFailedWindowsWithoutDroppingEvents(t *testing.T) {
	for _, failure := range []error{collect.ErrDockerLogBudget, collect.ErrDockerLogTimeout} {
		t.Run(failure.Error(), func(t *testing.T) {
			root := t.TempDir()
			q, err := queue.Open(filepath.Join(root, "queue"))
			if err != nil {
				t.Fatal(err)
			}
			a := &Agent{queue: q}
			path := filepath.Join(root, "cursor.json")
			start := time.Now().UTC().Add(-time.Minute)
			end := start.Add(time.Minute)
			old := dockerDatabaseCursor{Container: "fixture", At: start}
			if err := saveDockerDatabaseCursor(path, old); err != nil {
				t.Fatal(err)
			}
			expectedAt := start
			failed := 0
			at := start.Add(5 * time.Second)
			reader := databaseWindowReader(func(ctx context.Context, name string, s, u time.Time) (collect.MailLogPage, error) {
				data, err := os.ReadFile(path)
				var current dockerDatabaseCursor
				if err != nil || json.Unmarshal(data, &current) != nil || !current.At.Equal(expectedAt) {
					t.Fatal("failed read advanced checkpoint")
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded poll")
				}
				if u.Sub(s) > 8*time.Second {
					failed++
					return collect.MailLogPage{}, failure
				}
				page := collect.MailLogPage{ContainerID: "fixture"}
				if !at.Before(s) && !at.After(u) {
					page.Lines = []collect.MailLogLine{{At: at, Text: `2026-12-08 00:00:00.000 UTC [81] FATAL: password authentication failed for user "fixture"`}}
				}
				expectedAt = u
				return page, nil
			})
			window := time.Minute
			source := config.Database{Name: "fixture-db", AuthDockerContainer: "fixture"}
			for round := 0; round < 10 && expectedAt.Before(end); round++ {
				if err := a.pollDockerDatabaseAuth(context.Background(), reader, source, path, &window, end.Add(time.Second)); err != nil && !errors.Is(err, failure) {
					t.Fatal(err)
				}
			}
			if failed == 0 || window > time.Minute || !expectedAt.Equal(end) {
				t.Fatal("busy window was not reduced")
			}
			batch, err := q.Peek()
			if err != nil || len(batch.Events) != 1 {
				t.Fatal("authentication event lost or duplicated")
			}
			var saved dockerDatabaseCursor
			data, _ := os.ReadFile(path)
			if json.Unmarshal(data, &saved) != nil || !saved.At.After(at) {
				t.Fatal("valid pages did not progress")
			}
		})
	}
}

func TestDatabaseDockerQuietPagesRecoverCatchupRate(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cursor.json")
	start := time.Now().UTC().Add(-time.Minute)
	end := start.Add(time.Minute)
	if err := saveDockerDatabaseCursor(path, dockerDatabaseCursor{At: start}); err != nil {
		t.Fatal(err)
	}
	reader := databaseWindowReader(func(context.Context, string, time.Time, time.Time) (collect.MailLogPage, error) {
		return collect.MailLogPage{ContainerID: "fixture"}, nil
	})
	window := time.Millisecond
	a := &Agent{}
	for round := 0; round < 3; round++ {
		if err := a.pollDockerDatabaseAuth(context.Background(), reader, config.Database{}, path, &window, end.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	var saved dockerDatabaseCursor
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &saved) != nil || !saved.At.Equal(end) || window != time.Minute {
		t.Fatal("small window permanently throttled quiet-source catchup")
	}
}

func TestDatabaseDockerImpossibleWindowRemainsDegradedAndRetainsCursor(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "cursor.json")
	start := time.Now().UTC().Add(-time.Minute)
	if err := saveDockerDatabaseCursor(path, dockerDatabaseCursor{At: start}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	calls := 0
	reader := databaseWindowReader(func(context.Context, string, time.Time, time.Time) (collect.MailLogPage, error) {
		calls++
		return collect.MailLogPage{}, collect.ErrDockerLogBudget
	})
	window := time.Minute
	a := &Agent{}
	err := a.pollDockerDatabaseAuth(context.Background(), reader, config.Database{}, path, &window, start.Add(time.Minute))
	if !errors.Is(err, collect.ErrDockerLogBudget) || calls != 10 {
		t.Fatal("retry budget or degraded state lost")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("unread records skipped")
	}
	window = time.Millisecond
	calls = 0
	err = a.pollDockerDatabaseAuth(context.Background(), reader, config.Database{}, path, &window, start.Add(time.Minute))
	if !errors.Is(err, collect.ErrDockerLogBudget) || calls != 1 {
		t.Fatal("minimum window retries without bound")
	}
}
