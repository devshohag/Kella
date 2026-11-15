package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFalcoOnlyOpensTrustedWriterFiles(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "kella-falco-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "alerts.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Geteuid())
	file, err := openFalco(path, owner)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if _, err := openFalco(path, owner+1); err == nil {
		t.Fatal("wrong UID accepted")
	}
	if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := openFalco(filepath.Join(dir, "link"), owner); err == nil {
		t.Fatal("link accepted")
	}
	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	if _, err := openFalco(path, owner); err == nil {
		t.Fatal("group-writable source accepted")
	}
}
