package actuators

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEnsureFirewallInitializesMissingTableAndPreservesExistingTable(t *testing.T) {
	runner, _ := newTestRunner(t, false, "")
	var created bool
	checks, writes := 0, 0
	runner.Exec = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "nft" {
			t.Fatalf("unexpected executable %q", name)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("firewall setup must have a deadline")
		}
		if slices.Equal(args, []string{"-t", "list", "table", "inet", "kella"}) {
			checks++
			if !created {
				return "", errors.New("table is missing")
			}
			return "", nil
		}
		t.Fatalf("unexpected firewall probe: %v", args)
		return "", nil
	}
	runner.applyFirewall = func(_ context.Context, rules string) error {
		writes++
		if rules != createFirewall {
			t.Fatalf("unexpected firewall setup: %s", rules)
		}
		created = true
		return nil
	}
	for range 2 {
		if err := runner.EnsureFirewall(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	runner.DryRun = true
	if err := runner.EnsureFirewall(context.Background()); err != nil {
		t.Fatal(err)
	}
	if checks != 2 || writes != 1 {
		t.Fatalf("got %d checks and %d writes", checks, writes)
	}
}

func TestFirewallRecoveryPreservesExpiryAndCurrentPolicy(t *testing.T) {
	runner, _ := newTestRunner(t, false, "")
	runner.FirewallStatePath = filepath.Join(t.TempDir(), "firewall.json")
	now := time.Now().UTC()
	runner.Now = func() time.Time { return now }
	runner.FirewallPolicy = func(context.Context) ([]string, bool, error) {
		return []string{"192.0.2.0/24"}, false, nil
	}
	runner.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::5")}, nil
	}
	if _, err := runner.Execute(context.Background(), cmd("2001:db8::10")); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Execute(context.Background(), cmd("198.51.100.10")); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.unblockIP(context.Background(), "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	state, err := runner.readFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := state["198.51.100.10"]; exists {
		t.Fatal("removed address remains in recovery state")
	}
	state["192.0.2.10"] = now.Add(time.Hour)
	state["2001:db8::5"] = now.Add(time.Hour)
	state["2001:db8::7"] = now.Add(time.Minute)
	if err := runner.writeFirewallState(state); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Minute)
	var transaction string
	runner.Exec = func(context.Context, string, ...string) (string, error) {
		return "", errors.New("missing table")
	}
	runner.applyFirewall = func(_ context.Context, rules string) error {
		transaction = rules
		return nil
	}
	if err := runner.EnsureFirewall(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := createFirewall + "; add element inet kella kella_block6 { 2001:db8::10 timeout 3000s }"
	if transaction != want {
		t.Fatalf("unexpected recovery entries: %s", strings.TrimPrefix(transaction, createFirewall))
	}
	runner.FirewallPolicy = func(context.Context) ([]string, bool, error) { return nil, true, nil }
	if err := runner.EnsureFirewall(context.Background()); err != nil || transaction != createFirewall {
		t.Fatalf("paused recovery added blocks or failed: %v", err)
	}
}
