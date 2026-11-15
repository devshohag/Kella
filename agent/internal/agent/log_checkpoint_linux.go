package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"

	"github.com/devshohag/kella/agent/internal/tail"
)

// logCheckpoint stores how far a followed log was processed, so a restarted agent
// resumes there instead of skipping lines written while it was stopped.
type logCheckpoint struct {
	path string
}

func checkpointName(logPath string) string {
	sum := sha256.Sum256([]byte(logPath))
	return hex.EncodeToString(sum[:8])
}

func (c logCheckpoint) load() *tail.Position {
	data, err := os.ReadFile(c.path)
	if err != nil {
		return nil
	}
	var pos tail.Position
	if json.Unmarshal(data, &pos) != nil || pos.Offset < 0 {
		return nil
	}
	return &pos
}

func (c logCheckpoint) save(pos tail.Position) {
	data, err := json.Marshal(pos)
	if err != nil {
		return
	}
	temp := c.path + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		slog.Warn("save log position", "err", err)
		return
	}
	if err := os.Rename(temp, c.path); err != nil {
		slog.Warn("save log position", "err", err)
	}
}
