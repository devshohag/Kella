package actuators

import (
	"context"
	"errors"
	"slices"
	"testing"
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
		writes++
		if !slices.Equal(args, []string{createFirewall}) {
			t.Fatalf("unexpected firewall setup: %v", args)
		}
		created = true
		return "", nil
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
