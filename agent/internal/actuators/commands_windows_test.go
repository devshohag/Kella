package actuators

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tailscale/wf"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestWindowsNativeDynamicFirewall(t *testing.T) {
	if os.Getenv("KELLA_TEST_WINDOWS_SERVICE_BINARY") == "" {
		t.Skip("run the native WFP test on an elevated disposable Windows host")
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRunner(false, true, base64.StdEncoding.EncodeToString(public), nil, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.EnableWindowsFirewall(59389); err != nil {
		t.Fatal(err)
	}
	defer r.CloseWindowsFirewall()
	r.FirewallPolicy = func(context.Context) ([]string, bool, error) { return nil, false, nil }
	for _, ip := range []string{"198.51.100.9", "2001:db8::9"} {
		for _, command := range []model.Command{
			{Kind: "block_ip", Params: map[string]string{"ip": ip, "ttlSec": "60", "scope": "windows-rdp"}},
			{Kind: "unblock_ip", Params: map[string]string{"ip": ip}},
		} {
			command.ExpiresAt = time.Now().Add(time.Minute).Truncate(time.Second)
			command.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, CanonicalPayload(command)))
			if _, err := r.Execute(context.Background(), command); err != nil {
				t.Fatalf("%s %s: %v", command.Kind, ip, err)
			}
		}
	}
}

type testFilters struct {
	added   *wf.Rule
	deleted wf.RuleID
}

func (f *testFilters) AddRule(rule *wf.Rule) error   { f.added = rule; return nil }
func (f *testFilters) DeleteRule(id wf.RuleID) error { f.deleted = id; return nil }
func (f *testFilters) Close() error                  { return nil }

func TestWindowsFirewallScopeExpiryAndAllowlist(t *testing.T) {
	ctx := context.Background()
	r, err := NewRunner(false, false, "", []string{"198.51.100.3"}, "198.51.100.4")
	if err != nil {
		t.Fatal(err)
	}
	filters := &testFilters{}
	r.filters, r.port, r.blocks = filters, 3389, make(map[netip.Addr]windowsBlock)
	r.FirewallPolicy = func(context.Context) ([]string, bool, error) { return []string{"198.51.100.5"}, false, nil }
	now := time.Now()
	r.Now = func() time.Time { return now }
	command := model.Command{Kind: "block_ip", Params: map[string]string{"ttlSec": "900", "scope": "windows-rdp"}}
	for _, ip := range []string{"198.51.100.3", "198.51.100.4", "198.51.100.5"} {
		command.Params["ip"] = ip
		if _, err := r.Execute(ctx, command); !errors.Is(err, ErrAllowlisted) {
			t.Fatalf("ip %s: %v", ip, err)
		}
	}
	command.Params["ip"] = "198.51.100.9"
	delete(command.Params, "scope")
	if _, err := r.Execute(ctx, command); err == nil {
		t.Fatal("accepted an unscoped firewall command")
	}
	command.Params["scope"] = "windows-rdp"
	if _, err := r.Execute(ctx, command); err != nil {
		t.Fatal(err)
	}
	rule := filters.added
	if rule == nil || rule.Layer != wf.LayerALEAuthRecvAcceptV4 || rule.Persistent || len(rule.Conditions) != 3 ||
		rule.Conditions[0].Value != netip.MustParseAddr("198.51.100.9") || rule.Conditions[1].Value != uint16(3389) ||
		rule.Conditions[2].Value != wf.IPProtoTCP {
		t.Fatalf("unexpected filtering scope: %+v", rule)
	}
	now = now.Add(15 * time.Minute)
	if err := r.expireWindowsBlocks(); err != nil || filters.deleted != rule.ID || len(r.blocks) != 0 {
		t.Fatalf("filter did not expire: %v", err)
	}
	command.Params["ip"] = "2001:db8::9"
	if _, err := r.Execute(ctx, command); err != nil {
		t.Fatal(err)
	}
	if filters.added.Layer != wf.LayerALEAuthRecvAcceptV6 {
		t.Fatal("wrong IPv6 layer")
	}
	_, err = r.Execute(ctx, model.Command{Kind: "unblock_ip", Params: map[string]string{"ip": "2001:db8::9"}})
	if err != nil || filters.deleted != filters.added.ID || len(r.blocks) != 0 {
		t.Fatalf("unblock: %v", err)
	}
}
