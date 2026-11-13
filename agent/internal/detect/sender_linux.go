package detect

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func senderCapability(path string, dryRun, signingKeyReady bool) string {
	status := executor(dryRun, signingKeyReady, "postmap", "postsuper", "postfix", "postqueue")
	if status != "available" {
		return status
	}
	// The default executor uses privileged Postfix operations directly.
	// Custom unprivileged Postfix installations require separate validation.
	if os.Geteuid() != 0 {
		return "permission-denied"
	}
	if path == "" {
		return "needs-configuration"
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		if status := readable(path); status != "enabled" {
			return status
		}
	}
	const atFdcwd, atEaccess, writeAndSearch = -100, 0x200, 3
	if err := syscall.Faccessat(atFdcwd, filepath.Dir(path), writeAndSearch, atEaccess); err != nil {
		if errors.Is(err, syscall.EROFS) {
			return "permission-denied"
		}
		return fileStatus(err)
	}
	dbPath := path + ".db"
	if _, err := os.Stat(dbPath); err == nil {
		if err := syscall.Faccessat(atFdcwd, dbPath, 2, atEaccess); err != nil {
			if errors.Is(err, syscall.EROFS) {
				return "permission-denied"
			}
			return fileStatus(err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fileStatus(err)
	}
	return "available"
}
