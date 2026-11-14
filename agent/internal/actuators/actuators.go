// Package actuators executes commands from the cloud (SPEC §8.5) with safety checks.
package actuators

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

var (
	ErrUnsigned      = errors.New("command is not signed or signature is invalid")
	ErrExpired       = errors.New("command expired")
	ErrEnvelope      = errors.New("invalid command version, identity, or target")
	ErrUnknownKind   = errors.New("unknown command kind")
	ErrAllowlisted   = errors.New("ip is allowlisted")
	ErrInvalidSender = errors.New("invalid sender email address")
	commandIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	// strictEmail matches standard mailbox addresses without quotes, backticks, spaces, or shell metacharacters
	strictEmail = regexp.MustCompile(`^[a-zA-Z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

type Runner struct {
	mu                sync.Mutex
	DryRun            bool
	RequireSigned     bool
	PublicKey         ed25519.PublicKey
	ServerID          string
	CheckSource       func(string) (string, error)
	AllowlistPath     string
	FirewallStatePath string
	FirewallPolicy    func(context.Context) ([]string, bool, error)
	MaxBlockedIPs     int
	cloudHost         string
	lookupIP          func(context.Context, string, string) ([]net.IP, error)
	applyFirewall     func(context.Context, string) error
	allow             []*net.IPNet
	Exec              func(ctx context.Context, name string, args ...string) (string, error)
	Now               func() time.Time
	SenderAccessPath  string // default "/etc/postfix/sender_access"
}

// NewRunner builds a runner. cloudHost is always allowlisted so the agent never cuts itself off.
func NewRunner(dryRun, requireSigned bool, pubKeyB64 string, allowlist []string, cloudHost string) (*Runner, error) {
	r := &Runner{
		DryRun:           dryRun,
		RequireSigned:    requireSigned,
		Exec:             runCmd,
		Now:              time.Now,
		SenderAccessPath: "/etc/postfix/sender_access",
		MaxBlockedIPs:    5000,
		cloudHost:        cloudHost,
		lookupIP:         net.DefaultResolver.LookupIP,
		applyFirewall:    applyFirewall,
	}
	if pubKeyB64 != "" {
		k, err := base64.StdEncoding.DecodeString(pubKeyB64)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid commandPublicKey")
		}
		r.PublicKey = k
	}
	entries := append([]string{"127.0.0.0/8", "::1/128"}, allowlist...)
	resolveCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if ips, err := r.lookupIP(resolveCtx, "ip", cloudHost); err == nil {
		for _, ip := range ips {
			entries = append(entries, ip.String())
		}
	}
	for _, e := range entries {
		n, err := parseAllowlistEntry(e)
		if err != nil {
			return nil, fmt.Errorf("allowlist entry %q: %w", e, err)
		}
		r.allow = append(r.allow, n)
	}
	return r, nil
}

func parseAllowlistEntry(entry string) (*net.IPNet, error) {
	if ip := net.ParseIP(entry); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
	}
	_, network, err := net.ParseCIDR(entry)
	return network, err
}

// SetPublicKey decodes a base64-encoded Ed25519 public key and stores it on the runner.
func (r *Runner) SetPublicKey(b64 string) error {
	k, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(k) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid commandPublicKey")
	}
	r.PublicKey = k
	return nil
}

// VerifyEnvelope checks the signed identity before the agent records it.
func (r *Runner) VerifyEnvelope(c model.Command) error {
	if r.ServerID != "" && (c.Version != 2 || !strings.EqualFold(c.ServerID, r.ServerID) ||
		!commandIDPattern.MatchString(c.ID) || !commandIDPattern.MatchString(c.ActionID) ||
		!commandIDPattern.MatchString(c.ServerID) || c.ExpiresAt.IsZero() || c.ExpiresAt.Nanosecond() != 0 ||
		c.ExpiresAt.After(r.Now().Add(24*time.Hour))) {
		return ErrEnvelope
	}
	return r.verify(c)
}

// Execute validates and runs one command. The returned string goes into the ack output.
func (r *Runner) Execute(ctx context.Context, c model.Command) (string, error) {
	if !c.ExpiresAt.IsZero() && !r.Now().Before(c.ExpiresAt) {
		return "", ErrExpired
	}
	if err := r.VerifyEnvelope(c); err != nil {
		return "", err
	}
	switch c.Kind {
	case "block_ip":
		return r.blockIP(ctx, c.Params["ip"], c.Params["ttlSec"])
	case "unblock_ip":
		return r.unblockIP(ctx, c.Params["ip"])
	case "hold_sender":
		return r.holdSender(ctx, c.Params["sender"])
	case "release_sender":
		return r.releaseSender(ctx, c.Params["sender"])
	case "run_check":
		if r.CheckSource == nil || len(c.Params) != 1 {
			return "", ErrUnknownKind
		}
		return r.CheckSource(c.Params["name"])
	case "cap_site_cpu":
		// TODO(Phase 3): implement per SPEC §8.5.
		return "", fmt.Errorf("%s not implemented yet", c.Kind)
	default:
		return "", ErrUnknownKind
	}
}

// CanonicalPayload encodes command protocol v2 identically to the cloud signer.
func CanonicalPayload(c model.Command) []byte {
	encode := func(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }
	values := make(map[string]string, len(c.Params))
	keys := make([]string, 0, len(c.Params))
	for k, v := range c.Params {
		key := encode(k)
		keys = append(keys, key)
		values[key] = encode(v)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + ":" + values[k]
	}
	return []byte(fmt.Sprintf("kella-command-v2|%s|%s|%s|%s|%d|%s",
		c.ID, c.ServerID, c.ActionID, encode(c.Kind), c.ExpiresAt.Unix(), strings.Join(parts, "&")))
}

func (r *Runner) verify(c model.Command) error {
	if !r.RequireSigned && r.ServerID == "" {
		return nil
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || r.PublicKey == nil || !ed25519.Verify(r.PublicKey, CanonicalPayload(c), sig) {
		return ErrUnsigned
	}
	return nil
}

func (r *Runner) allowlisted(ip net.IP) bool {
	for _, n := range r.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *Runner) blockIP(ctx context.Context, raw, ttl string) (string, error) {
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", fmt.Errorf("invalid ip %q", raw)
	}
	if ip.IsUnspecified() || r.allowlisted(ip) {
		return "", ErrAllowlisted
	}
	listed, err := localAllowlistContains(r.AllowlistPath, ip)
	if err != nil {
		return "", err
	}
	if listed {
		return "", ErrAllowlisted
	}
	if ttl == "" {
		ttl = "86400"
	}
	seconds, err := strconv.ParseUint(ttl, 10, 31)
	if err != nil || seconds == 0 {
		return "", errors.New("invalid block timeout")
	}
	if err := r.checkCloudAddress(ctx, ip); err != nil {
		return "", err
	}
	set := firewallSet(ip)
	args := []string{"add", "element", "inet", "kella", set, fmt.Sprintf("{ %s timeout %ds }", ip.String(), seconds)}
	if r.DryRun {
		return r.run(ctx, "nft", args...)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	count, err := r.firewallBlockCount(ctx)
	if err != nil {
		return "", err
	}
	if count >= r.MaxBlockedIPs {
		return "", fmt.Errorf("firewall block limit reached (%d)", r.MaxBlockedIPs)
	}
	state, err := r.readFirewallState()
	if err != nil {
		return "", err
	}
	if _, tracked := state[ip.String()]; !tracked && len(state) >= r.MaxBlockedIPs {
		return "", fmt.Errorf("firewall recovery state limit reached (%d)", r.MaxBlockedIPs)
	}
	expiry := r.Now().Add(time.Duration(seconds) * time.Second)
	out, err := r.run(ctx, "nft", args...)
	if err != nil {
		return "", fmt.Errorf("add firewall block: %w", err)
	}
	state[ip.String()] = expiry
	if err := r.writeFirewallState(state); err != nil {
		_, rollbackErr := r.Exec(ctx, "nft", "delete", "element", "inet", "kella", set, fmt.Sprintf("{ %s }", ip.String()))
		return "", errors.Join(err, rollbackErr)
	}
	return out, nil
}

func (r *Runner) unblockIP(ctx context.Context, raw string) (string, error) {
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", fmt.Errorf("invalid ip %q", raw)
	}
	set := firewallSet(ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.DryRun {
		state, err := r.readFirewallState()
		if err != nil {
			return "", err
		}
		if _, exists := state[ip.String()]; exists {
			delete(state, ip.String())
			if err := r.writeFirewallState(state); err != nil {
				return "", err
			}
		}
	}
	output, err := r.run(ctx, "nft", "delete", "element", "inet", "kella", set, fmt.Sprintf("{ %s }", ip.String()))
	if err == nil {
		return output, nil
	}
	// An expired or previously removed entry also satisfies the unblock.
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	listing, inspectErr := r.Exec(check, "nft", "-j", "list", "set", "inet", "kella", set)
	if inspectErr == nil {
		present, inspectErr := firewallSetContains(listing, set, ip)
		if inspectErr == nil && !present {
			return "firewall block already absent", nil
		}
	}
	return "", fmt.Errorf("remove firewall block: %w", err)
}

func firewallSet(ip net.IP) string {
	if ip.To4() == nil {
		return "kella_block6"
	}
	return "kella_block"
}

// validateSender checks against shell injection and invalid email formats.
func validateSender(sender string) (string, error) {
	sender = strings.TrimSpace(sender)
	if sender == "" || len(sender) > 254 {
		return "", ErrInvalidSender
	}
	// Prohibit any dangerous characters
	if strings.ContainsAny(sender, " \t\r\n'\"`;$|&><()\\") {
		return "", ErrInvalidSender
	}
	if !strictEmail.MatchString(sender) {
		return "", ErrInvalidSender
	}
	return strings.ToLower(sender), nil
}

// writeSenderAccessAtomically writes content to a temp file in the same dir, fsyncs, and renames atomically, preserving file permissions.
func writeSenderAccessAtomically(accessPath string, content []byte) error {
	dir := filepath.Dir(accessPath)
	mode := os.FileMode(0644)
	if info, err := os.Stat(accessPath); err == nil {
		mode = info.Mode().Perm()
	}

	tmpFile, err := os.CreateTemp(dir, "sender_access.*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmpFile.Name()
	defer func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
	}()

	_ = tmpFile.Chmod(mode)

	if _, err := tmpFile.Write(content); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpName, accessPath); err != nil {
		return fmt.Errorf("rename to %s: %w", accessPath, err)
	}

	return nil
}

// holdSender adds the sender to Postfix check_sender_access map with HOLD action (SPEC §8.5).
// Idempotent: if sender already present, skips writing and re-syncing.
func (r *Runner) holdSender(ctx context.Context, rawSender string) (string, error) {
	sender, err := validateSender(rawSender)
	if err != nil {
		return "", err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	accessPath := r.SenderAccessPath
	if accessPath == "" {
		accessPath = "/etc/postfix/sender_access"
	}

	// Read existing file if present
	var lines []string
	alreadyHeld := false
	if data, readErr := os.ReadFile(accessPath); readErr == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				lines = append(lines, sc.Text())
				continue
			}
			parts := strings.Fields(line)
			if len(parts) >= 2 && strings.EqualFold(parts[0], sender) && strings.ToUpper(parts[1]) == "HOLD" {
				alreadyHeld = true
			}
			lines = append(lines, sc.Text())
		}
	}

	if alreadyHeld {
		return "already held", nil
	}

	lines = append(lines, fmt.Sprintf("%s HOLD", sender))
	outContent := strings.Join(lines, "\n") + "\n"

	if !r.DryRun {
		if writeErr := writeSenderAccessAtomically(accessPath, []byte(outContent)); writeErr != nil {
			return "", fmt.Errorf("write sender_access: %w", writeErr)
		}
	}

	if _, err := r.run(ctx, "postmap", accessPath); err != nil {
		return "", fmt.Errorf("postmap: %w", err)
	}
	if _, err := r.run(ctx, "postfix", "reload"); err != nil {
		return "", fmt.Errorf("postfix reload: %w", err)
	}

	return "sender held", nil
}

type postqueueItem struct {
	QueueID string `json:"queue_id"`
	Sender  string `json:"sender"`
}

// releaseSender removes sender from check_sender_access map and releases held messages via postsuper -H (SPEC §8.5).
func (r *Runner) releaseSender(ctx context.Context, rawSender string) (string, error) {
	sender, err := validateSender(rawSender)
	if err != nil {
		return "", err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	accessPath := r.SenderAccessPath
	if accessPath == "" {
		accessPath = "/etc/postfix/sender_access"
	}

	changed := false
	var newLines []string
	if data, readErr := os.ReadFile(accessPath); readErr == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				newLines = append(newLines, sc.Text())
				continue
			}
			parts := strings.Fields(line)
			if len(parts) >= 1 && strings.EqualFold(parts[0], sender) {
				changed = true
				continue // remove this line
			}
			newLines = append(newLines, sc.Text())
		}
	}

	if changed && !r.DryRun {
		outContent := ""
		if len(newLines) > 0 {
			outContent = strings.Join(newLines, "\n") + "\n"
		}
		if writeErr := writeSenderAccessAtomically(accessPath, []byte(outContent)); writeErr != nil {
			return "", fmt.Errorf("write sender_access: %w", writeErr)
		}
		if _, err := r.run(ctx, "postmap", accessPath); err != nil {
			return "", fmt.Errorf("postmap: %w", err)
		}
		if _, err := r.run(ctx, "postfix", "reload"); err != nil {
			return "", fmt.Errorf("postfix reload: %w", err)
		}
	}

	// Release queued messages matching exact sender using postqueue -j
	rawJSON, qErr := r.run(ctx, "postqueue", "-j")
	if qErr == nil && rawJSON != "" {
		dec := json.NewDecoder(strings.NewReader(rawJSON))
		for dec.More() {
			var item postqueueItem
			if err := dec.Decode(&item); err == nil {
				if strings.EqualFold(item.Sender, sender) && item.QueueID != "" {
					cleanID := strings.TrimRight(item.QueueID, "*!")
					_, _ = r.run(ctx, "postsuper", "-H", cleanID)
				}
			}
		}
	}

	return "sender released", nil
}

func (r *Runner) run(ctx context.Context, name string, args ...string) (string, error) {
	cmdline := name + " " + strings.Join(args, " ")
	if r.DryRun {
		slog.Info("dry run", "cmd", cmdline)
		return "dry run: " + cmdline, nil
	}
	return r.Exec(ctx, name, args...)
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}
