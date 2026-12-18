package actuators

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const trustedSSHRetention = 30 * 24 * time.Hour

var trustedSSHMu sync.Mutex

// RecordTrustedSSHIP persists a successful SSH login source for 30 days.
// The file is private and bounded; stale entries are pruned on every write.
func RecordTrustedSSHIP(path, raw string, at time.Time) error {
	if path == "" {
		return nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return fmt.Errorf("invalid trusted SSH IP %q", raw)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	trustedSSHMu.Lock()
	defer trustedSSHMu.Unlock()
	entries, err := readTrustedSSH(path, at)
	if err != nil {
		return err
	}
	if previous, ok := entries[ip.String()]; !ok || at.After(previous) {
		entries[ip.String()] = at.UTC()
	}
	if len(entries) > 1024 {
		keys := make([]string, 0, len(entries))
		for key := range entries {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return entries[keys[i]].Before(entries[keys[j]]) })
		for _, key := range keys[:len(entries)-1024] {
			delete(entries, key)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create trusted SSH directory: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".trusted-ssh-*")
	if err != nil {
		return fmt.Errorf("create trusted SSH state: %w", err)
	}
	defer os.Remove(file.Name())
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if err := json.NewEncoder(file).Encode(entries); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return fmt.Errorf("save trusted SSH state: %w", err)
	}
	return nil
}

func trustedSSHContains(path string, target net.IP, now time.Time) (bool, error) {
	if path == "" {
		return false, nil
	}
	trustedSSHMu.Lock()
	defer trustedSSHMu.Unlock()
	entries, err := readTrustedSSH(path, now)
	if err != nil {
		return false, err
	}
	if v4 := target.To4(); v4 != nil {
		target = v4
	}
	_, ok := entries[target.String()]
	return ok, nil
}

func readTrustedSSH(path string, now time.Time) (map[string]time.Time, error) {
	entries := make(map[string]time.Time)
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return entries, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open trusted SSH state: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("trusted SSH state must be a private regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 256*1024+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 256*1024 || json.Unmarshal(raw, &entries) != nil || entries == nil || len(entries) > 4096 {
		return nil, errors.New("invalid trusted SSH state")
	}
	cutoff := now.Add(-trustedSSHRetention)
	for address, seen := range entries {
		ip := net.ParseIP(address)
		if ip == nil || ip.String() != address || seen.IsZero() {
			return nil, errors.New("invalid trusted SSH entry")
		}
		if seen.Before(cutoff) || seen.After(now.Add(5*time.Minute)) {
			delete(entries, address)
		}
	}
	return entries, nil
}

// ProtectedBlockTarget reports addresses that must never be auto-blocked:
// private/reserved space, loopback, link-local, multicast and unspecified.
// Documentation ranges remain blockable in tests and are never real sources.
func ProtectedBlockTarget(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0:
			return true
		case v4[0] == 100 && v4[1]&0xc0 == 64: // CGNAT 100.64.0.0/10
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // IETF special registry
			return true
		case v4[0] == 198 && v4[1]&0xfe == 18: // benchmarking
			return true
		case v4[0] >= 240:
			return true
		}
	}
	return false
}

func ownInterfaceAddress(target net.IP, addresses []net.Addr) bool {
	if v4 := target.To4(); v4 != nil {
		target = v4
	}
	for _, address := range addresses {
		var ip net.IP
		switch value := address.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		if ip != nil && ip.Equal(target) {
			return true
		}
	}
	return false
}

func (r *Runner) protectedOwnAddress(target net.IP) (bool, error) {
	addresses := r.interfaceAddresses
	if addresses == nil {
		var err error
		addresses, err = net.InterfaceAddrs()
		if err != nil {
			return false, fmt.Errorf("list own interface addresses: %w", err)
		}
	}
	return ownInterfaceAddress(target, addresses), nil
}
