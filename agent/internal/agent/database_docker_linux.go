package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/storage"
)

type dockerDatabaseCursor struct {
	Container string    `json:"container"`
	At        time.Time `json:"at"`
	Seen      int       `json:"seen"`
}

func saveDockerDatabaseCursor(path string, cursor dockerDatabaseCursor) error {
	data, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".database-docker-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := storage.Move(f.Name(), path, true); err != nil {
		return err
	}
	return storage.SyncDirectory(filepath.Dir(path))
}

// Persist each normalized failure before advancing the inclusive source checkpoint.
func (a *Agent) queueDockerDatabasePage(page collect.MailLogPage, source config.Database, old dockerDatabaseCursor,
	until time.Time, path string) error {
	next := dockerDatabaseCursor{Container: page.ContainerID, At: until}
	var stamp time.Time
	occurrence := 0
	for _, line := range page.Lines {
		if line.At.Equal(stamp) {
			occurrence++
		} else {
			stamp = line.At
			occurrence = 1
		}
		if line.At.Equal(until) {
			next.Seen++
		}
		if page.ContainerID == old.Container && line.At.Equal(old.At) && occurrence <= old.Seen {
			continue
		}
		if !parsers.PostgreSQLDockerAuthFailure(line.Text) {
			continue
		}
		identity := fmt.Sprintf("docker-database:%s:%s:%s:%d:%s", source.Name, page.ContainerID,
			line.At.UTC().Format(time.RFC3339Nano), occurrence, line.Text)
		digest := sha256.Sum256([]byte(identity))
		event := model.Event{ID: hex.EncodeToString(digest[:]), Ts: line.At, Module: "database",
			Type: "database.auth_failed", Severity: "info", Attrs: map[string]string{
				"database": source.Name, "engine": "postgresql", "failures": "1"}}
		if !a.push(event) {
			return errors.New("Docker database event queue unavailable")
		}
	}
	return saveDockerDatabaseCursor(path, next)
}

type databaseLogReader interface {
	ContainerLogs(context.Context, string, time.Time, time.Time) (collect.MailLogPage, error)
}

// A failed read never advances the source boundary. Retry smaller intervals,
// retaining the learned interval across polls without changing the cursor schema.
func (a *Agent) pollDockerDatabaseAuth(ctx context.Context, client databaseLogReader, source config.Database,
	path string, window *time.Duration, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var cursor dockerDatabaseCursor
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		cursor.At = now.Add(-time.Second)
		if err := saveDockerDatabaseCursor(path, cursor); err != nil {
			return err
		}
	} else if err != nil {
		return errors.New("cannot read Docker PostgreSQL authentication checkpoint")
	} else if json.Unmarshal(data, &cursor) != nil || cursor.At.IsZero() || cursor.Seen < 0 {
		return errors.New("invalid Docker PostgreSQL authentication checkpoint")
	}
	var retryErr error
	for batch := 0; batch < 10; batch++ {
		until := now.Add(-time.Second)
		if !until.After(cursor.At) {
			return nil
		}
		if until.Sub(cursor.At) > *window {
			until = cursor.At.Add(*window)
		}
		page, err := client.ContainerLogs(ctx, source.AuthDockerContainer, cursor.At, until)
		if err != nil {
			if errors.Is(err, collect.ErrDockerLogBudget) || errors.Is(err, collect.ErrDockerLogTimeout) {
				span := until.Sub(cursor.At)
				if span <= time.Millisecond || ctx.Err() != nil {
					return err
				}
				*window = max(span/2, time.Millisecond)
				retryErr = err
				continue
			}
			return err
		}
		if err := a.queueDockerDatabasePage(page, source, cursor, until, path); err != nil {
			return err
		}
		// Grow again after quiet pages so a brief burst cannot permanently
		// reduce catch-up throughput below the rate of incoming logs.
		if page.Bytes < 1<<20 {
			*window = min(*window*2, time.Minute)
		}
		retryErr = nil
		data, err = os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &cursor); err != nil {
			return err
		}
	}
	return retryErr
}

func (a *Agent) collectDockerDatabaseAuth(ctx context.Context, source config.Database) {
	client := collect.OpenDockerLogReader(source.AuthDockerSocket)
	defer client.Close()
	path := filepath.Join(a.cfg.StatePath, "docker-database-"+source.Name+".json")
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	window := time.Minute
	for ctx.Err() == nil {
		err := a.pollDockerDatabaseAuth(ctx, client, source, path, &window, time.Now().UTC())
		if ctx.Err() != nil {
			return
		}
		state := "enabled"
		if err != nil {
			state = "degraded"
			slog.Warn("Docker PostgreSQL authentication collection unavailable", "source", source.Name, "window", window, "error", err)
		}
		previous, existed := a.databaseDockerStatus.Swap(source.Name, state)
		if !existed || previous != state {
			a.factsDirty.Store(true)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
