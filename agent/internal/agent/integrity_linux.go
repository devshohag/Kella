package agent

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
)

const integrityReadFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW

func openIntegrityBaseline(path string) (*os.File, error) {
	return os.OpenFile(path, integrityReadFlags, 0)
}
func privateIntegrityBaseline(info fs.FileInfo) bool  { return info.Mode().Perm()&0077 == 0 }
func openIntegrityRoot(path string) (*os.Root, error) { return os.OpenRoot(path) }
func openIntegrityInput(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, integrityReadFlags, 0)
}
func withinIntegrityScope(path, scope string) bool {
	return path == scope || strings.HasPrefix(path, scope+"/")
}
func skipIntegrityEntry(string, fs.FileInfo) (bool, error) { return false, nil }
