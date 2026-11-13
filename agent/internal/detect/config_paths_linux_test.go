package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActiveConfigStatus(t *testing.T) {
	root := t.TempDir()
	config := filepath.Join(root, "custom dovecot.conf")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(config, "local-only")
	write(filepath.Join(root, "self/ns/mnt"), "")
	write(filepath.Join(root, "self/root"), "")
	addProcess := func(pid, path string) {
		t.Helper()
		write(filepath.Join(root, pid, "comm"), "dovecot\n")
		write(filepath.Join(root, pid, "cmdline"), "/usr/sbin/dovecot\x00-c\x00"+path+"\x00")
		if err := os.MkdirAll(filepath.Join(root, pid, "ns"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []string{"ns/mnt", "root"} {
			if err := os.Link(filepath.Join(root, "self", entry), filepath.Join(root, pid, entry)); err != nil {
				t.Fatal(err)
			}
		}
	}
	addProcess("10", config)
	facts := map[string]string{}
	key := "service.dovecot.active_config_file"
	activeConfigStatus(root, facts, []string{"dovecot"})
	if len(facts) != 1 || facts[key] != "enabled" {
		t.Fatalf("unexpected facts: %v", facts)
	}
	addProcess("20", filepath.Join(root, "other.conf"))
	activeConfigStatus(root, facts, []string{"dovecot"})
	if facts[key] != "degraded" {
		t.Fatalf("conflicting paths reported as %q", facts[key])
	}
}
