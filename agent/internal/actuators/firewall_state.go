package actuators

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

func (r *Runner) readFirewallState() (map[string]time.Time, error) {
	state := make(map[string]time.Time)
	if r.FirewallStatePath == "" {
		return state, nil
	}
	file, err := os.OpenFile(r.FirewallStatePath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open firewall state: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("firewall state must be a private regular file")
	}
	const limit = 512 * 1024
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read firewall state: %w", err)
	}
	if len(raw) > limit || json.Unmarshal(raw, &state) != nil || state == nil || len(state) > 5000 {
		return nil, errors.New("invalid firewall state")
	}
	now := r.Now()
	for address, expiry := range state {
		ip := net.ParseIP(address)
		if ip == nil || ip.String() != address {
			return nil, errors.New("invalid address in firewall state")
		}
		if !expiry.After(now) {
			delete(state, address)
		}
	}
	return state, nil
}

func (r *Runner) writeFirewallState(state map[string]time.Time) error {
	if r.FirewallStatePath == "" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(r.FirewallStatePath))
	if err != nil {
		return fmt.Errorf("open firewall state directory: %w", err)
	}
	defer dir.Close()
	file, err := os.CreateTemp(dir.Name(), ".firewall-*")
	if err != nil {
		return fmt.Errorf("create firewall state: %w", err)
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(state)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), r.FirewallStatePath)
	}
	if err == nil {
		err = dir.Sync()
	}
	if err != nil {
		return fmt.Errorf("save firewall state: %w", err)
	}
	return nil
}

// firewallRestore returns entries for the same transaction that creates the table.
func (r *Runner) firewallRestore(ctx context.Context) (string, error) {
	state, err := r.readFirewallState()
	if err != nil || len(state) == 0 {
		return "", err
	}
	if r.FirewallPolicy == nil {
		return "", errors.New("firewall recovery requires current organization policy")
	}
	entries, paused, err := r.FirewallPolicy(ctx)
	if err != nil || paused {
		return "", err
	}
	var networks []*net.IPNet
	for _, entry := range entries {
		network, err := parseAllowlistEntry(entry)
		if err != nil {
			return "", fmt.Errorf("invalid organization allowlist: %w", err)
		}
		networks = append(networks, network)
	}
	addresses, err := r.cloudAddresses(ctx)
	if err != nil {
		return "", err
	}
	keys := make([]string, 0, len(state))
	for key := range state {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var commands strings.Builder
	count := 0
	for _, key := range keys {
		ip := net.ParseIP(key)
		if ip.IsUnspecified() || r.allowlisted(ip) || addressListed(ip, networks, addresses) {
			continue
		}
		listed, err := localAllowlistContains(r.AllowlistPath, ip)
		if err != nil {
			return "", err
		}
		seconds := int64(state[key].Sub(r.Now()) / time.Second)
		if listed || seconds <= 0 || seconds > 2147483647 {
			continue
		}
		fmt.Fprintf(&commands, "; add element inet kella %s { %s timeout %ds }", firewallSet(ip), key, seconds)
		count++
		if count >= r.MaxBlockedIPs {
			break
		}
	}
	return commands.String(), nil
}

func addressListed(ip net.IP, networks []*net.IPNet, addresses []net.IP) bool {
	for _, network := range networks {
		if network.Contains(ip) || (ip.To4() != nil && len(network.Mask) == net.IPv6len && mappedNetworkContains(network, ip)) {
			return true
		}
	}
	for _, address := range addresses {
		if address.Equal(ip) {
			return true
		}
	}
	return false
}

func mappedNetworkContains(network *net.IPNet, ip net.IP) bool {
	// net.IPNet.Contains converts IPv4-mapped targets to IPv4 before matching.
	mapped := ip.To16()
	masked := mapped.Mask(network.Mask)
	return len(masked) == net.IPv6len && string(masked) == string(network.IP)
}
