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

func (a *Agent) collectDockerDatabaseAuth(ctx context.Context, source config.Database) {
	client := collect.OpenDocker(source.AuthDockerSocket)
	defer client.Close()
	path := filepath.Join(a.cfg.StatePath, "docker-database-"+source.Name+".json")
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		err := func() error {
			var cursor dockerDatabaseCursor
			data, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				// Establish the first observation boundary durably before fetching any source data.
				cursor.At = time.Now().UTC().Add(-time.Second)
				if err := saveDockerDatabaseCursor(path, cursor); err != nil {
					return err
				}
			} else if err != nil {
				return errors.New("cannot read Docker PostgreSQL authentication checkpoint")
			} else if json.Unmarshal(data, &cursor) != nil || cursor.At.IsZero() || cursor.Seen < 0 {
				return errors.New("invalid Docker PostgreSQL authentication checkpoint")
			}
			for batch := 0; batch < 10; batch++ {
				until := time.Now().UTC().Add(-time.Second)
				if !until.After(cursor.At) {
					return nil
				}
				if until.Sub(cursor.At) > time.Minute {
					until = cursor.At.Add(time.Minute)
				}
				page, err := client.ContainerLogs(ctx, source.AuthDockerContainer, cursor.At, until)
				if err != nil {
					return err
				}
				if err := a.queueDockerDatabasePage(page, source, cursor, until, path); err != nil {
					return err
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(data, &cursor); err != nil {
					return err
				}
				if time.Since(until) < 2*time.Second {
					break
				}
			}
			return nil
		}()
		state := "enabled"
		if err != nil {
			state = "degraded"
			slog.Warn("Docker PostgreSQL authentication collection unavailable", "source", source.Name, "error", err)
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
