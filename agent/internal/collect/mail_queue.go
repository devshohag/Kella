package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

type MailQueueCounts struct {
	Active   int
	Deferred int
}

// PostfixQueue reads one local instance queue using a fixed read-only command.
func PostfixQueue(ctx context.Context) (MailQueueCounts, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/sbin/postqueue", "-c", "/etc/postfix", "-j")
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	stream, err := command.StdoutPipe()
	if err != nil {
		return MailQueueCounts{}, err
	}
	if err := command.Start(); err != nil {
		return MailQueueCounts{}, err
	}
	counts, readErr := readPostfixQueue(stream)
	if readErr != nil {
		cancel()
	}
	if err := errors.Join(readErr, command.Wait()); err != nil {
		return MailQueueCounts{}, fmt.Errorf("sample Postfix queue: %w", err)
	}
	return counts, nil
}

func readPostfixQueue(input io.Reader) (MailQueueCounts, error) {
	const byteLimit = 64 * 1024 * 1024
	const rowLimit = 100_000
	reader := &io.LimitedReader{R: input, N: byteLimit + 1}
	lines := bufio.NewScanner(reader)
	lines.Buffer(make([]byte, 16*1024), 256*1024)
	seen := make(map[string]struct{})
	var counts MailQueueCounts
	for row := 0; lines.Scan(); row++ {
		if row >= rowLimit {
			return MailQueueCounts{}, errors.New("Postfix queue exceeded sample limit")
		}
		var entry struct {
			Name string `json:"queue_name"`
			ID   string `json:"queue_id"`
		}
		if json.Unmarshal(lines.Bytes(), &entry) != nil || entry.Name == "" || entry.ID == "" || len(entry.ID) > 64 {
			return MailQueueCounts{}, errors.New("invalid Postfix queue entry")
		}
		if _, exists := seen[entry.ID]; exists {
			continue
		}
		seen[entry.ID] = struct{}{}
		switch entry.Name {
		case "active":
			counts.Active++
		case "deferred":
			counts.Deferred++
		}
	}
	if err := lines.Err(); err != nil {
		return MailQueueCounts{}, fmt.Errorf("read Postfix queue: %w", err)
	}
	if reader.N == 0 {
		return MailQueueCounts{}, errors.New("Postfix queue exceeded sample byte limit")
	}
	return counts, nil
}
