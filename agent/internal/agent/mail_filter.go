package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/mailfilter"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/storage"
)

// Persist cursor only after the complete page is durably queued. Replays retain event IDs.
func (a *Agent) collectMailFilterPage(ctx context.Context, cursorPath string) (bool, error) {
	cursor, err := os.ReadFile(cursorPath)
	if err != nil && !os.IsNotExist(err) {
		return false, errors.New("cannot read mail filter cursor")
	}
	page, err := a.filter.Events(ctx, string(cursor))
	if err != nil {
		return false, err
	}
	for _, e := range page.Events {
		hash := sha256.Sum256([]byte("mail-filter:" + a.cfg.MailFilter.Adapter + ":" + e.ID))
		e.ID = hex.EncodeToString(hash[:])
		e.Severity = "info"
		if e.Attrs["category"] != "clean" {
			e.Severity = "warning"
		}
		if !a.push(e) {
			return false, errors.New("mail filter queue is full or unavailable")
		}
	}
	if page.NextCursor != string(cursor) {
		staged, err := os.CreateTemp(filepath.Dir(cursorPath), ".filter-cursor-*")
		if err != nil {
			return false, err
		}
		defer os.Remove(staged.Name())
		_, writeErr := staged.WriteString(page.NextCursor)
		syncErr := staged.Sync()
		closeErr := staged.Close()
		if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
			return false, err
		}
		if err := storage.Move(staged.Name(), cursorPath, true); err != nil {
			return false, err
		}
	}
	return len(page.Events) > 0, nil
}

func (a *Agent) mailFilterLoop(ctx context.Context) {
	hash := sha256.Sum256([]byte(a.cfg.MailFilter.Endpoint + ":" + a.cfg.MailFilter.Adapter))
	cursor := filepath.Join(a.cfg.StatePath, "mail-filter-"+hex.EncodeToString(hash[:8])+".cursor")
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		attrs, err := a.filter.Status(ctx)
		if err == nil {
			for page := 0; page < 10; page++ {
				more, collectErr := a.collectMailFilterPage(ctx, cursor)
				if collectErr != nil {
					err = collectErr
					break
				}
				if !more {
					break
				}
			}
		}
		severity := "info"
		if err == nil && (!a.cfg.MailFilter.AllowControls || a.cfg.Actions.DryRun) {
			var capabilities []string
			for _, capability := range strings.Split(attrs["capabilities"], ",") {
				if capability != "release" && capability != "policy" {
					capabilities = append(capabilities, capability)
				}
			}
			attrs["capabilities"] = strings.Join(capabilities, ",")
		}
		if err != nil {
			slog.Warn("mail filter polling failed", "error", err)
			attrs = map[string]string{"schema": "1", "adapter": a.cfg.MailFilter.Adapter,
				"status": "unavailable", "capabilities": ""}
			severity = "critical"
		}
		a.push(model.Event{Ts: time.Now().UTC(), Module: "mail", Type: mailfilter.Health, Severity: severity, Attrs: attrs})
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
