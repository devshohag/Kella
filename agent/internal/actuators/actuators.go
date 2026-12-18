// Package actuators executes commands from the cloud (SPEC §8.5) with safety checks.
package actuators

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/exec"
	"regexp"
	"sort"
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
	platformRunner
	mu                   sync.Mutex
	DryRun               bool
	RequireSigned        bool
	PublicKey            ed25519.PublicKey
	ServerID             string
	CheckSource          func(string) (string, error)
	AllowlistPath        string
	TrustedSSHPath       string
	interfaceAddresses   []net.Addr
	FirewallStatePath    string
	FirewallPolicy       func(context.Context) ([]string, bool, error)
	MaxBlockedIPs        int
	cloudHost            string
	lookupIP             func(context.Context, string, string) ([]net.IP, error)
	applyFirewall        func(context.Context, string) error
	allow                []*net.IPNet
	Exec                 func(ctx context.Context, name string, args ...string) (string, error)
	Now                  func() time.Time
	SenderAccessPath     string // default "/etc/postfix/sender_access"
	CheckSenderAccess    func(context.Context, string) error
	ResetMailbox         func(context.Context, string) error
	SiteCPUUnits         map[string]string
	VoiceTrunks          map[string]bool
	SiteScanRoots        map[string]string
	StateDir             string
	InfrastructureOnly   bool
	InfrastructureAction func(context.Context, model.Command) (string, error)
	MailFilterAction     func(context.Context, model.Command) (string, error)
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
	}
	if pubKeyB64 != "" {
		k, err := base64.StdEncoding.DecodeString(pubKeyB64)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid commandPublicKey")
		}
		r.PublicKey = k
	}
	r.initPlatform()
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
	if c.Kind == "release_filter_message" || c.Kind == "update_filter_policy" {
		if r.MailFilterAction == nil || r.DryRun || r.InfrastructureOnly {
			return "", errors.New("mail filter controls are disabled locally")
		}
		return r.MailFilterAction(ctx, c)
	}
	return r.executePlatform(ctx, c)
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
