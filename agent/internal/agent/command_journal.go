package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

type commandJournal struct {
	dir string
}

func (j commandJournal) execute(ctx context.Context, command model.Command,
	run func(context.Context, model.Command) (string, error)) error {
	if _, err := os.Stat(filepath.Join(j.dir, command.ID+".acked")); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	path := filepath.Join(j.dir, command.ID+".json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// An empty record is a durable claim. A restart must never repeat an operation
	// whose result was not saved.
	if err := file.Close(); err != nil {
		return err
	}
	if err := syncJournal(j.dir); err != nil {
		return err
	}
	output, err := run(ctx, command)
	ack := model.CommandAck{Ok: err == nil, Output: output}
	if err != nil {
		ack.Output = err.Error()
	}
	return j.save(path, ack)
}

func (j commandJournal) save(path string, ack model.CommandAck) error {
	file, err := os.CreateTemp(j.dir, ".result-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(ack)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return syncJournal(j.dir)
}

func (j commandJournal) flush(ctx context.Context, send func(context.Context, string, model.CommandAck) error) error {
	entries, err := os.ReadDir(j.dir)
	if err != nil {
		return err
	}
	var firstError error
	for _, entry := range entries {
		id, pending := strings.CutSuffix(entry.Name(), ".json")
		if !pending || entry.IsDir() {
			if strings.HasSuffix(entry.Name(), ".acked") {
				info, err := entry.Info()
				if err == nil && time.Since(info.ModTime()) > 24*time.Hour {
					_ = os.Remove(filepath.Join(j.dir, entry.Name()))
				}
			}
			continue
		}
		path := filepath.Join(j.dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var ack model.CommandAck
		if len(data) == 0 {
			ack.Output = "Execution result unavailable after agent interruption"
		} else if err := json.Unmarshal(data, &ack); err != nil {
			return err
		}
		if err := send(ctx, id, ack); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if firstError == nil {
				firstError = err
			}
			continue
		}
		// Keep the original claim until the command can no longer be accepted.
		if err := os.Rename(path, filepath.Join(j.dir, id+".acked")); err != nil {
			return err
		}
	}
	return firstError
}

func syncJournal(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
