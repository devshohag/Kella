package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func integrityAttributes(path string) (uint32, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(name)
}

func openIntegrityBaseline(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	skip, err := skipIntegrityEntry(path, info)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || skip {
		return nil, errors.New("invalid Windows integrity baseline")
	}
	return os.Open(path)
}

// The Windows installer protects the entire agent state directory with an ACL.
func privateIntegrityBaseline(fs.FileInfo) bool { return true }

func openIntegrityRoot(path string) (*os.Root, error) {
	for parent := path; ; parent = filepath.Dir(parent) {
		attributes, err := integrityAttributes(parent)
		if err != nil {
			return nil, &os.PathError{Op: "inspect integrity root", Path: parent, Err: err}
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return nil, errors.New("integrity root traverses a reparse point")
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	return os.OpenRoot(path)
}

func openIntegrityInput(root *os.Root, name string) (*os.File, error) { return root.Open(name) }

func withinIntegrityScope(path, scope string) bool {
	path, scope = strings.ToLower(filepath.Clean(path)), strings.ToLower(filepath.Clean(scope))
	return path == scope || strings.HasPrefix(path, scope+`\`)
}

func skipIntegrityEntry(path string, info fs.FileInfo) (bool, error) {
	if info.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	attributes, err := integrityAttributes(path)
	return attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, err
}
