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
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/parsers"
	"github.com/devshohag/kella/agent/internal/storage"
)

type dockerMailCursor struct {
	Container string    `json:"container"`
	At        time.Time `json:"at"`
	Seen      int       `json:"seen"`
}

func saveDockerMailCursor(path string, cursor dockerMailCursor) error {
	data, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".mail-docker-*")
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

// Checkpoint only after all parsed events in the bounded window are durably queued.
func (a *Agent) queueDockerMailPage(page collect.MailLogPage, source config.MailDockerSource, old dockerMailCursor,
	until time.Time, path string, parser *parsers.MailParser) error {
	next := dockerMailCursor{Container: page.ContainerID, At: until}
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
		text := line.Text
		// Direct Dovecot file/stderr logging omits the syslog program prefix.
		if source.Service == "dovecot" && !strings.Contains(text, "dovecot:") {
			for _, protocol := range []string{"imap", "pop3", "submission"} {
				if index := strings.Index(text, protocol+"-login: "); index >= 0 {
					text = text[:index] + "dovecot: " + text[index:]
					break
				}
			}
		}
		event := parser.Parse(text, line.At)
		if event == nil {
			continue
		}
		identity := fmt.Sprintf("docker-mail:%s:%s:%d:%s", page.ContainerID, line.At.UTC().Format(time.RFC3339Nano), occurrence, line.Text)
		digest := sha256.Sum256([]byte(identity))
		event.ID = hex.EncodeToString(digest[:])
		if !a.push(*event) {
			return errors.New("Docker mail event queue unavailable")
		}
	}
	return saveDockerMailCursor(path, next)
}

func (a *Agent) collectDockerMail(ctx context.Context, source config.MailDockerSource) {
	client := collect.OpenDocker(a.cfg.MailDocker.Socket)
	defer client.Close()
	parser := parsers.NewMailParser()
	path := filepath.Join(a.cfg.StatePath, "docker-mail-"+source.Name+".json")
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		err := func() error {
			var cursor dockerMailCursor
			data, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				// Establish the first observation boundary durably before fetching any source data.
				cursor.At = time.Now().UTC().Add(-time.Second)
				if err := saveDockerMailCursor(path, cursor); err != nil {
					return err
				}
			} else if err != nil {
				return errors.New("cannot read Docker mail checkpoint")
			} else if json.Unmarshal(data, &cursor) != nil || cursor.At.IsZero() || cursor.Seen < 0 {
				return errors.New("invalid Docker mail checkpoint")
			}
			for batch := 0; batch < 10; batch++ {
				until := time.Now().UTC().Add(-time.Second)
				if !until.After(cursor.At) {
					return nil
				}
				if until.Sub(cursor.At) > time.Minute {
					until = cursor.At.Add(time.Minute)
				}
				page, err := client.MailLogs(ctx, source.Name, cursor.At, until)
				if err != nil {
					return err
				}
				stagedParser := parser.Clone()
				if err := a.queueDockerMailPage(page, source, cursor, until, path, stagedParser); err != nil {
					return err
				}
				parser = stagedParser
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
			slog.Warn("Docker mail collection unavailable", "source", source.Name, "error", err)
		}
		previous, existed := a.mailDockerStatus.Swap(source.Name, state)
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
