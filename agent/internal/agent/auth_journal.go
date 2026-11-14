package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/parsers"
)

func (a *Agent) followAuthJournal(ctx context.Context) {
	start := time.Now()
	var cursor string
	for ctx.Err() == nil {
		err := readAuthJournal(ctx, start, &cursor, a.push)
		if ctx.Err() != nil {
			return
		}
		slog.Warn("SSH journal stream interrupted", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func readAuthJournal(ctx context.Context, start time.Time, cursor *string, push func(model.Event) bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := []string{"--system", "--no-pager", "--follow", "--lines=all", "--output=json",
		"--output-fields=MESSAGE,_COMM"}
	if *cursor == "" {
		args = append(args, "--since=@"+strconv.FormatInt(start.Unix(), 10))
	} else {
		args = append(args, "--after-cursor="+*cursor)
	}
	args = append(args, "--", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth")
	command := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	command.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	stream, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	if err := command.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	for scanner.Scan() {
		next, event := parseAuthJournal(scanner.Bytes())
		if event != nil && !push(*event) {
			err = errors.New("queue SSH journal event")
			break
		}
		if next != "" {
			*cursor = next
		}
	}
	if err != nil || scanner.Err() != nil {
		cancel()
	}
	return errors.Join(err, scanner.Err(), command.Wait())
}

func parseAuthJournal(raw []byte) (string, *model.Event) {
	var entry struct {
		Cursor  string          `json:"__CURSOR"`
		Usec    string          `json:"__REALTIME_TIMESTAMP"`
		Process string          `json:"_COMM"`
		Message json.RawMessage `json:"MESSAGE"`
	}
	if json.Unmarshal(raw, &entry) != nil || len(entry.Cursor) > 512 ||
		entry.Cursor == "" || strings.ContainsAny(entry.Cursor, "\x00\r\n") {
		return "", nil
	}
	switch entry.Process {
	case "sshd", "sshd-session", "sshd-auth":
	default:
		return entry.Cursor, nil
	}
	var message string
	usec, err := strconv.ParseInt(entry.Usec, 10, 64)
	if err != nil || usec <= 0 || json.Unmarshal(entry.Message, &message) != nil {
		return entry.Cursor, nil
	}
	event := parsers.ParseSSHMessage(message, time.UnixMicro(usec).UTC())
	if event != nil {
		sum := sha256.Sum256([]byte(entry.Cursor))
		event.ID = "journal-" + hex.EncodeToString(sum[:])
	}
	return entry.Cursor, event
}
