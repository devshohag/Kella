package actuators

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"

	"github.com/devshohag/kella/agent/internal/model"
)

type filterSession interface {
	AddRule(*wf.Rule) error
	DeleteRule(wf.RuleID) error
	Close() error
}

type windowsBlock struct {
	id      wf.RuleID
	expires time.Time
}

type platformRunner struct {
	filters filterSession
	layer   wf.SublayerID
	port    uint16
	blocks  map[netip.Addr]windowsBlock
}

func (r *Runner) initPlatform() {}

// EnableWindowsFirewall opens a volatile, local WFP session. All Kella
// filters are removed by Windows when the process exits or the session closes.
func (r *Runner) EnableWindowsFirewall(port uint16) error {
	if port == 0 || r.DryRun || len(r.PublicKey) == 0 {
		return errors.New("Windows firewall requires an enabled TCP port and signed live commands")
	}
	if r.filters != nil {
		return errors.New("Windows firewall session already open")
	}
	session, err := wf.New(&wf.Options{Name: "Kella temporary firewall", Dynamic: true, TransactionStartTimeout: 2 * time.Second})
	if err != nil {
		return err
	}
	id, err := windows.GenerateGUID()
	if err == nil {
		err = session.AddSublayer(&wf.Sublayer{ID: wf.SublayerID(id), Name: "Kella inbound RDP", Weight: 0x2000})
	}
	if err != nil {
		return errors.Join(err, session.Close())
	}
	r.filters, r.layer, r.port = session, wf.SublayerID(id), port
	r.blocks = make(map[netip.Addr]windowsBlock)
	return nil
}

func (r *Runner) WindowsFirewallAvailable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.filters != nil
}

func (r *Runner) CloseWindowsFirewall() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.filters != nil {
		if err := r.filters.Close(); err != nil {
			slog.Warn("close Windows filtering session", "err", err)
		}
		r.filters = nil
	}
}

func (r *Runner) ExpireWindowsFirewall(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.expireWindowsBlocks(); err != nil {
				slog.Warn("Windows filter expiry failed, closing temporary filtering session", "err", err)
				r.CloseWindowsFirewall()
				return
			}
		}
	}
}

func (r *Runner) expireWindowsBlocks() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for addr, block := range r.blocks {
		if r.filters != nil && !r.Now().Before(block.expires) {
			if err := r.filters.DeleteRule(block.id); err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
				return err
			}
			delete(r.blocks, addr)
		}
	}
	return nil
}

func (r *Runner) executePlatform(ctx context.Context, c model.Command) (string, error) {
	switch c.Kind {
	case "run_check":
		if r.CheckSource == nil || len(c.Params) != 1 {
			return "", ErrUnknownKind
		}
		return r.CheckSource(c.Params["name"])
	case "block_ip", "unblock_ip":
		return r.windowsFirewallAction(ctx, c)
	default:
		return "", ErrUnknownKind
	}
}

func (r *Runner) windowsFirewallAction(ctx context.Context, c model.Command) (string, error) {
	addr, err := netip.ParseAddr(c.Params["ip"])
	if err != nil || addr.Zone() != "" || r.DryRun {
		return "", errors.New("Windows firewall requires an exact live target IP")
	}
	addr = addr.Unmap()
	if c.Kind == "unblock_ip" {
		if len(c.Params) != 1 && (len(c.Params) != 2 || !commandIDPattern.MatchString(c.Params["revertsActionId"])) {
			return "", ErrEnvelope
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if block, exists := r.blocks[addr]; exists && r.filters != nil {
			if err := r.filters.DeleteRule(block.id); err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
				return "", err
			}
			delete(r.blocks, addr)
		}
		return "Kella inbound TCP filter absent", nil
	}
	seconds, err := strconv.ParseUint(c.Params["ttlSec"], 10, 32)
	if len(c.Params) != 3 || c.Params["scope"] != "windows-rdp" || err != nil || seconds == 0 || seconds > 900 || !addr.IsGlobalUnicast() {
		return "", errors.New("Windows block requires a unicast IP and a lifetime of at most 15 minutes")
	}
	ip := net.IP(addr.AsSlice())
	own, err := r.protectedOwnAddress(ip)
	if err != nil {
		return "", err
	}
	trusted, err := trustedSSHContains(r.TrustedSSHPath, ip, r.Now())
	if err != nil {
		return "", err
	}
	if ProtectedBlockTarget(ip) || own || trusted || r.allowlisted(ip) {
		return "", ErrAllowlisted
	}
	if err := r.checkCloudAddress(ctx, ip); err != nil {
		return "", err
	}
	if r.FirewallPolicy == nil {
		return "", errors.New("Windows firewall policy unavailable")
	}
	policyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	entries, paused, err := r.FirewallPolicy(policyCtx)
	if err != nil || paused {
		return "", errors.New("Windows firewall policy unavailable or paused")
	}
	for _, entry := range entries {
		network, err := parseAllowlistEntry(entry)
		if err != nil {
			return "", errors.New("invalid firewall allowlist")
		}
		if addressListed(ip, []*net.IPNet{network}, nil) {
			return "", ErrAllowlisted
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.filters == nil || r.port == 0 {
		return "", errors.New("Windows firewall session unavailable")
	}
	if _, exists := r.blocks[addr]; exists {
		return "", errors.New("Kella filter already active for this IP")
	}
	if len(r.blocks) >= min(r.MaxBlockedIPs, 256) {
		return "", errors.New("Windows firewall filter limit reached")
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return "", err
	}
	rule := inboundWindowsRule(addr, r.port, r.layer, wf.RuleID(id))
	if err := r.filters.AddRule(&rule); err != nil {
		return "", err
	}
	r.blocks[addr] = windowsBlock{rule.ID, r.Now().Add(time.Duration(seconds) * time.Second)}
	return "Temporary inbound TCP filter applied to the configured RDP port", nil
}

func inboundWindowsRule(addr netip.Addr, port uint16, sublayer wf.SublayerID, id wf.RuleID) wf.Rule {
	layer := wf.LayerALEAuthRecvAcceptV6
	if addr.Is4() {
		layer = wf.LayerALEAuthRecvAcceptV4
	}
	return wf.Rule{ID: id, Name: "Kella temporary RDP block", Layer: layer, Sublayer: sublayer,
		Weight: 1, Action: wf.ActionBlock, Conditions: []*wf.Match{
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: addr},
			{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: port},
			{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP},
		}}
}
