package actuators

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
)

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
