package actuators

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

func (r *Runner) checkCloudAddress(ctx context.Context, target net.IP) error {
	addresses, err := r.cloudAddresses(ctx)
	if err != nil {
		return err
	}
	if addressListed(target, nil, addresses) {
		return ErrAllowlisted
	}
	return nil
}

func (r *Runner) cloudAddresses(ctx context.Context) ([]net.IP, error) {
	if literal := net.ParseIP(r.cloudHost); literal != nil {
		return []net.IP{literal}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addresses, err := r.lookupIP(ctx, "ip", r.cloudHost)
	if err != nil {
		return nil, fmt.Errorf("resolve control-plane addresses before block: %w", err)
	}
	if len(addresses) == 0 {
		return nil, errors.New("no control-plane addresses available for block safety check")
	}
	return addresses, nil
}

func localAllowlistContains(path string, target net.IP) (bool, error) {
	if path == "" {
		return false, nil
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open local IP allowlist: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false, errors.New("local IP allowlist must be a regular file")
	}
	const maxBytes = 256 * 1024
	input := &io.LimitedReader{R: file, N: maxBytes + 1}
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		entry := strings.TrimSpace(line)
		if entry == "" {
			continue
		}
		network, err := parseAllowlistEntry(entry)
		if err != nil {
			return false, errors.New("invalid entry in local IP allowlist")
		}
		if network.Contains(target) {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("read local IP allowlist: %w", err)
	}
	if input.N == 0 {
		return false, errors.New("local IP allowlist is too large")
	}
	return false, nil
}
