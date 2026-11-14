package actuators

import (
	"context"
	"fmt"
	"time"
)

const createFirewall = "create table inet kella; " +
	"add set inet kella kella_block { type ipv4_addr; flags timeout; size 5000; }; " +
	"add set inet kella kella_block6 { type ipv6_addr; flags timeout; size 5000; }; " +
	"add chain inet kella input { type filter hook input priority -10; policy accept; }; " +
	"add rule inet kella input ip saddr @kella_block drop; " +
	"add rule inet kella input ip6 saddr @kella_block6 drop"

// EnsureFirewall installs Kella's table after a reboot if it is absent.
// The exclusive create operation protects existing sets and their active blocks.
func (r *Runner) EnsureFirewall(ctx context.Context) error {
	if r.DryRun {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := r.Exec(ctx, "nft", "-t", "list", "table", "inet", "kella"); err == nil {
		return nil
	}
	if _, err := r.Exec(ctx, "nft", createFirewall); err != nil {
		return fmt.Errorf("initialize Kella nftables table: %w", err)
	}
	return nil
}
