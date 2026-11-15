package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/storage"
)

func (a *Agent) followWindowsChannel(ctx context.Context, channel windowsChannel) {
	path := filepath.Join(a.cfg.StatePath, channel.key+"-"+a.serverID+".cursor")
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	lastFailed := false
	for ctx.Err() == nil {
		if err := a.readWindowsChannel(ctx, channel, path); err != nil {
			if !lastFailed && ctx.Err() == nil {
				slog.Warn("Windows Event Log collection interrupted", "channel", channel.name, "err", err)
			}
			lastFailed = true
		} else {
			lastFailed = false
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) readWindowsChannel(ctx context.Context, channel windowsChannel, path string) error {
	cursor, err := readWindowsCursor(path)
	if err != nil {
		return err
	}
	var newest uint64
	if err := collect.ReadWindowsEvents(ctx, channel.name, "*", true, 1, func(raw string) error {
		record, err := parsers.ParseWindowsRecord(raw)
		newest = record.System.Record
		return err
	}); err != nil {
		return err
	}
	limit := cursor
	if newest < cursor {
		limit = 0 // Event Log was cleared and reused record numbers.
	}
	window := fmt.Sprintf("EventRecordID > %d", limit)
	if limit == 0 {
		window = "TimeCreated[timediff(@SystemTime) <= 300000]"
	}
	query := "*[System[" + channel.selector + " and " + window + "]]"
	readErr := collect.ReadWindowsEvents(ctx, channel.name, query, false, 128, func(raw string) error {
		record, err := parsers.ParseWindowsRecord(raw)
		if err != nil {
			return err
		}
		if record.System.Channel != channel.name {
			return errors.New("unexpected Windows channel")
		}
		event := record.Event()
		if event != nil && event.Ts.After(time.Now().Add(-89*24*time.Hour)) && !a.push(*event) {
			return errors.New("Windows Event Log record could not be queued")
		}
		limit = record.System.Record
		return nil
	})
	if readErr == nil && limit == 0 {
		// Valid empty bootstrap: start following from the last observed channel record.
		limit = newest
	}
	if cursor != limit {
		err = writeWindowsCursor(path, limit)
	}
	return errors.Join(readErr, err)
}

func readWindowsCursor(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}

func writeWindowsCursor(path string, cursor uint64) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".event-cursor-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = fmt.Fprintln(file, cursor)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return storage.Move(file.Name(), path, true)
}
