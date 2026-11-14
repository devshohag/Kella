package actuators

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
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
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, err := r.Exec(check, "nft", "-t", "list", "table", "inet", "kella")
	cancel()
	if err == nil {
		return nil
	}
	recovery, cancel := context.WithTimeout(ctx, 5*time.Second)
	restore, recoveryErr := r.firewallRestore(recovery)
	cancel()
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := r.applyFirewall(setup, createFirewall+restore); err != nil {
		return errors.Join(recoveryErr, fmt.Errorf("initialize Kella nftables table: %w", err))
	}
	return recoveryErr
}

func applyFirewall(ctx context.Context, rules string) error {
	command := exec.CommandContext(ctx, "nft", "-f", "-")
	command.Stdin = strings.NewReader(rules + "\n")
	return command.Run()
}
