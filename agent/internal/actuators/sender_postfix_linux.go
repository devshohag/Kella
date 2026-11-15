package actuators

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

const managedHold = "HOLD Kella managed"

var postfixQueueID = regexp.MustCompile(`^[A-Za-z0-9]{5,64}$`)

func (r *Runner) holdSender(ctx context.Context, sender string) (string, error) {
	return r.applySenderHold(ctx, sender, true)
}

func (r *Runner) releaseSender(ctx context.Context, sender string) (string, error) {
	return r.applySenderHold(ctx, sender, false)
}

func (r *Runner) applySenderHold(ctx context.Context, rawSender string, hold bool) (string, error) {
	sender, err := validateSender(rawSender)
	if err != nil {
		return "", err
	}
	if r.DryRun {
		return "", errors.New("dry run: sender access unchanged")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	path := r.SenderAccessPath
	if path == "" {
		return "", errors.New("Postfix sender access map is not configured")
	}
	// Only a new hold depends on containment being enforceable; releasing must
	// still work if the Postfix configuration has changed since the hold.
	if hold && r.CheckSenderAccess != nil {
		if err := r.CheckSenderAccess(ctx, path); err != nil {
			return "", err
		}
	}
	original, exists, err := readSenderAccess(path)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")
	if len(original) == 0 {
		lines = nil
	}
	var managed bool
	next := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || !strings.EqualFold(fields[0], sender) {
			next = append(next, line)
			continue
		}
		if managed || strings.Join(fields[1:], " ") != managedHold {
			return "", errors.New("sender has an existing unmanaged Postfix access entry")
		}
		managed = true
	}
	if !hold && !managed {
		// A previous release may have removed the map entry and then failed while
		// releasing queued mail; finish that work so retries are safe.
		released, err := r.releaseQueue(ctx, sender)
		if err != nil {
			return "", err
		}
		if released > 0 {
			return fmt.Sprintf("sender released; %d held messages released", released), nil
		}
		return "sender already released", nil
	}
	if hold && managed {
		if err := r.syncSenderAccess(ctx, path); err != nil {
			return "", err
		}
		return "already held" + r.holdQueuedSuffix(ctx, sender), nil
	}
	if hold {
		next = append(lines, sender+" "+managedHold)
	}

	content := strings.Join(next, "\n")
	if len(next) > 0 {
		content += "\n"
	}
	if err := writeSenderAccessAtomically(path, []byte(content)); err != nil {
		return "", err
	}
	if err := r.syncSenderAccess(ctx, path); err != nil {
		restoreErr := writeSenderAccessAtomically(path, original)
		if restoreErr != nil {
			return "", errors.Join(err, fmt.Errorf("restore sender access: %w", restoreErr))
		}
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		restoreErr = r.syncSenderAccess(rollbackCtx, path)
		if !exists && restoreErr == nil {
			restoreErr = os.Remove(path)
		}
		if restoreErr != nil {
			return "", errors.Join(err, fmt.Errorf("sync restored sender access: %w", restoreErr))
		}
		return "", err
	}
	if hold {
		return "sender held" + r.holdQueuedSuffix(ctx, sender), nil
	}
	// Release queued mail only after Postfix stops holding new mail from the sender;
	// otherwise messages accepted between the two steps would stay held.
	released, err := r.releaseQueue(ctx, sender)
	if err != nil {
		return "", fmt.Errorf("sender access released but held mail was not: %w", err)
	}
	if released > 0 {
		return fmt.Sprintf("sender released; %d held messages released", released), nil
	}
	return "sender released", nil
}

// holdQueuedSuffix moves mail that Postfix had already accepted from the sender
// into the hold queue, so a hold also stops messages waiting for delivery.
// The access map is already enforced, so failures here are reported, not fatal.
func (r *Runner) holdQueuedSuffix(ctx context.Context, sender string) string {
	raw, err := r.run(ctx, "postqueue", "-j")
	if err != nil {
		return "; queued messages could not be listed"
	}
	ids, err := senderQueueIDs(strings.NewReader(raw), sender, false)
	if err != nil {
		return "; queued messages could not be read"
	}
	failed := 0
	for _, id := range ids {
		if _, err := r.run(ctx, "postsuper", "-h", id); err != nil {
			failed++
		}
	}
	switch {
	case len(ids) == 0:
		return ""
	case failed > 0:
		return fmt.Sprintf("; %d of %d queued messages held", len(ids)-failed, len(ids))
	default:
		return fmt.Sprintf("; %d queued messages held", len(ids))
	}
}

func readSenderAccess(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect sender access: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return nil, false, errors.New("unsupported Postfix sender access file")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read sender access: %w", err)
	}
	if len(content) > 1024*1024 || strings.ContainsRune(string(content), '\x00') {
		return nil, false, errors.New("invalid Postfix sender access file")
	}
	return content, true, nil
}

func (r *Runner) syncSenderAccess(ctx context.Context, path string) error {
	if _, err := r.run(ctx, "postmap", "hash:"+path); err != nil {
		return fmt.Errorf("compile Postfix sender access: %w", err)
	}
	if _, err := r.run(ctx, "postfix", "reload"); err != nil {
		return fmt.Errorf("reload Postfix sender access: %w", err)
	}
	return nil
}

func (r *Runner) releaseQueue(ctx context.Context, sender string) (int, error) {
	raw, err := r.run(ctx, "postqueue", "-j")
	if err != nil {
		return 0, fmt.Errorf("list held Postfix messages: %w", err)
	}
	ids, err := heldQueueIDs(strings.NewReader(raw), sender)
	if err != nil {
		return 0, err
	}
	for i, id := range ids {
		if _, err := r.run(ctx, "postsuper", "-H", id); err != nil {
			return i, fmt.Errorf("release Postfix message %s: %w", id, err)
		}
	}
	return len(ids), nil
}

func (r *Runner) deleteHeldMessage(ctx context.Context, rawSender, id string) (string, error) {
	sender, err := validateSender(rawSender)
	if err != nil {
		return "", err
	}
	// Long Postfix IDs reduce the risk of reuse between inspection and deletion.
	if len(id) < 15 || !postfixQueueID.MatchString(id) {
		return "", errors.New("purge requires a long Postfix queue ID")
	}
	if r.DryRun {
		return "", errors.New("dry run: held queue unchanged")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.CheckSenderAccess == nil {
		return "", errors.New("Postfix sender access configuration is unverified")
	}
	if err := r.CheckSenderAccess(ctx, r.SenderAccessPath); err != nil {
		return "", err
	}
	longIDs, err := r.run(ctx, "postconf", "-h", "enable_long_queue_ids")
	if err != nil || strings.TrimSpace(longIDs) != "yes" {
		return "", errors.New("purge requires Postfix long queue IDs to be enabled")
	}
	raw, err := r.run(ctx, "postqueue", "-j")
	if err != nil {
		return "", fmt.Errorf("list held Postfix messages: %w", err)
	}
	ids, err := heldQueueIDs(strings.NewReader(raw), sender)
	if err != nil {
		return "", err
	}
	for _, candidate := range ids {
		if candidate != id {
			continue
		}
		if _, err := r.run(ctx, "postsuper", "-d", id, "hold"); err != nil {
			return "", fmt.Errorf("purge held Postfix message: %w", err)
		}
		return "held message purged", nil
	}
	return "", errors.New("queue ID is not held for this sender")
}

func heldQueueIDs(input io.Reader, sender string) ([]string, error) {
	return senderQueueIDs(input, sender, true)
}

// senderQueueIDs lists the sender's queue IDs from postqueue -j output: held
// messages when held is true, otherwise messages still waiting for delivery.
func senderQueueIDs(input io.Reader, sender string, held bool) ([]string, error) {
	reader := &io.LimitedReader{R: input, N: 32*1024*1024 + 1}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 256*1024)
	seen := make(map[string]bool)
	var ids []string
	for scanner.Scan() {
		var item struct {
			ID     string `json:"queue_id"`
			Queue  string `json:"queue_name"`
			Sender string `json:"sender"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &item); err != nil || !postfixQueueID.MatchString(item.ID) || item.Queue == "" {
			return nil, errors.New("invalid Postfix queue listing")
		}
		if (item.Queue == "hold") == held && strings.EqualFold(item.Sender, sender) && !seen[item.ID] {
			ids = append(ids, item.ID)
			seen[item.ID] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read Postfix queue: %w", err)
	}
	if reader.N == 0 {
		return nil, errors.New("Postfix queue listing exceeded the size limit")
	}
	return ids, nil
}
