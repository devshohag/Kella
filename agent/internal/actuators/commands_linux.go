package actuators

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

type platformRunner struct{}

func (r *Runner) initPlatform() { r.applyFirewall = applyFirewall }

func (r *Runner) executePlatform(ctx context.Context, c model.Command) (string, error) {
	switch c.Kind {
	case "pause_container", "resume_container", "pause_rollout", "resume_rollout":
		if r.InfrastructureAction == nil || r.DryRun {
			return "", errors.New("infrastructure action disabled locally")
		}
		return r.InfrastructureAction(ctx, c)
	}
	if r.InfrastructureOnly {
		return "", ErrUnknownKind
	}
	switch c.Kind {
	case "block_ip":
		if c.Params["scope"] != "" {
			return "", ErrEnvelope
		}
		return r.blockIP(ctx, c.Params["ip"], c.Params["ttlSec"])
	case "unblock_ip":
		return r.unblockIP(ctx, c.Params["ip"])
	case "hold_sender":
		return r.holdSender(ctx, c.Params["sender"])
	case "release_sender":
		return r.releaseSender(ctx, c.Params["sender"])
	case "reset_mailbox_password":
		mailbox, err := validateSender(c.Params["sender"])
		if err != nil || len(c.Params) != 1 || strings.ContainsAny(mailbox, "*?[]") {
			return "", ErrInvalidSender
		}
		if r.ResetMailbox == nil {
			return "", errors.New("mailbox credential backend is unsupported")
		}
		if r.DryRun {
			return "", errors.New("dry run: mailbox access unchanged")
		}
		if err := r.ResetMailbox(ctx, mailbox); err != nil {
			return "", err
		}
		return "mailbox password reset and sessions revoked", nil
	case "delete_held_messages":
		if len(c.Params) != 2 {
			return "", errors.New("one exact held queue ID and sender are required")
		}
		return r.deleteHeldMessage(ctx, c.Params["sender"], c.Params["queueId"])
	case "run_check":
		if r.CheckSource == nil || len(c.Params) != 1 {
			return "", ErrUnknownKind
		}
		return r.CheckSource(c.Params["name"])
	case "cap_site_cpu":
		return r.setSiteCPU(ctx, c.Params, false)
	case "restore_site_cpu":
		return r.setSiteCPU(ctx, c.Params, true)
	case "quarantine_site_file":
		return r.moveSiteFile(ctx, c.Params, false)
	case "restore_site_file":
		return r.moveSiteFile(ctx, c.Params, true)
	case "restrict_voice_trunk":
		return r.changeVoiceTrunk(ctx, c.Params, false)
	case "restore_voice_trunk":
		return r.changeVoiceTrunk(ctx, c.Params, true)
	default:
		return "", ErrUnknownKind
	}
}

func (r *Runner) blockIP(ctx context.Context, raw, ttl string) (string, error) {
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", fmt.Errorf("invalid ip %q", raw)
	}
	if ProtectedBlockTarget(ip) || r.allowlisted(ip) {
		return "", ErrAllowlisted
	}
	own, err := r.protectedOwnAddress(ip)
	if err != nil {
		return "", err
	}
	if own {
		return "", ErrAllowlisted
	}
	listed, err := localAllowlistContains(r.AllowlistPath, ip)
	if err != nil {
		return "", err
	}
	if listed {
		return "", ErrAllowlisted
	}
	trusted, err := trustedSSHContains(r.TrustedSSHPath, ip, r.Now())
	if err != nil {
		return "", err
	}
	if trusted {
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
	var ownership *syscall.Stat_t
	if info, err := os.Stat(accessPath); err == nil {
		mode = info.Mode().Perm()
		ownership, _ = info.Sys().(*syscall.Stat_t)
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

	if err := tmpFile.Chmod(mode); err != nil {
		return fmt.Errorf("set sender access permissions: %w", err)
	}
	if ownership != nil {
		if err := tmpFile.Chown(int(ownership.Uid), int(ownership.Gid)); err != nil {
			return fmt.Errorf("preserve file ownership: %w", err)
		}
	}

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
