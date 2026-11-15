package actuators

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/devshohag/kella/agent/internal/collect"
)

func (r *Runner) moveSiteFile(ctx context.Context, params map[string]string, restore bool) (string, error) {
	site, relative, hash := params["site"], params["path"], params["sha256"]
	root := r.SiteScanRoots[site]
	if root == "" || !strings.HasPrefix(root, "/var/www/") || !collect.ValidWebScanPath(relative) ||
		len(params) != 3 || len(hash) != 64 || strings.ToLower(hash) != hash {
		return "", errors.New("invalid site file target")
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return "", errors.New("invalid site file hash")
	}
	if r.DryRun {
		return "", errors.New("dry run: site file unchanged")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	parentPath := filepath.Join(root, filepath.Dir(relative))
	parent, err := trustedDirectory(parentPath)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	state, err := trustedDirectory(r.StateDir)
	if err != nil {
		return "", err
	}
	defer state.Close()
	quarantinePath := pinnedPath(state, "site-quarantine")
	if err := os.Mkdir(quarantinePath, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", errors.New("cannot open the quarantine store")
	}
	quarantine, err := os.OpenFile(quarantinePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return "", errors.New("cannot open the quarantine store")
	}
	defer quarantine.Close()
	if !safeDirectory(quarantine, true) {
		return "", errors.New("quarantine store must be owned by root and private")
	}
	key := sha256.Sum256([]byte(site + "\x00" + root + "\x00" + relative + "\x00" + hash))
	original := pinnedPath(parent, filepath.Base(relative))
	held := pinnedPath(quarantine, hex.EncodeToString(key[:]))
	if restore {
		return moveVerifiedFile(held, original, hash, quarantine, parent, nil)
	}
	return moveVerifiedFile(original, held, hash, parent, quarantine,
		func(file *os.File) bool { return collect.ConfirmWebDetection(ctx, file) })
}

func trustedDirectory(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("site action requires a dedicated directory")
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, name := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, err := os.OpenFile(pinnedPath(dir, name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		dir.Close()
		if err != nil {
			return nil, errors.New("site action directory is inaccessible or contains a symlink")
		}
		dir = next
		if !safeDirectory(dir, false) {
			dir.Close()
			return nil, errors.New("site action requires administrator-owned directories")
		}
	}
	return dir, nil
}

func safeDirectory(file *os.File, private bool) bool {
	info, err := file.Stat()
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && (!private || info.Mode().Perm() == 0700)
}

func pinnedPath(dir *os.File, name string) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), name)
}

func moveVerifiedFile(from, to, expectedHash string, fromDir, toDir *os.File, confirm func(*os.File) bool) (string, error) {
	file, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("source file is missing or cannot be verified")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", errors.New("cannot inspect source file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || !info.Mode().IsRegular() ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return "", errors.New("site action requires a regular administrator-owned file")
	}
	destination, destErr := os.Lstat(to)
	resume := destErr == nil && os.SameFile(info, destination) && stat.Nlink == 2
	if !resume && (!errors.Is(destErr, os.ErrNotExist) || stat.Nlink != 1) {
		return "", errors.New("destination already exists or file has other hard links")
	}
	hash, err := collect.WebFileHash(file)
	if err != nil || hash != expectedHash {
		return "", errors.New("file content differs from the scan finding")
	}
	if confirm != nil {
		if _, err := file.Seek(0, io.SeekStart); err != nil || !confirm(file) {
			return "", errors.New("ClamAV could not reconfirm this exact file")
		}
	}
	current, err := os.Lstat(from)
	if err != nil || !os.SameFile(info, current) || current.ModTime() != info.ModTime() || current.Size() != info.Size() {
		return "", errors.New("file changed after verification")
	}
	if !resume {
		if err := os.Link(from, to); err != nil {
			return "", errors.New("cannot move this file without overwriting an existing path or crossing filesystems")
		}
	}
	if err := toDir.Sync(); err != nil {
		return "", errors.New("destination sync failed; both paths may still exist")
	}
	if err := os.Remove(from); err != nil {
		return "", errors.New("source removal failed; both paths may still exist")
	}
	if err := fromDir.Sync(); err != nil {
		return "", errors.New("source sync failed; verify the result before retrying")
	}
	if confirm == nil {
		return "site file restored", nil
	}
	return "site file quarantined", nil
}
