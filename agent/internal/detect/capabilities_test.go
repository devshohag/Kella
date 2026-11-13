package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadableSource(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		file: "enabled", dir: "unsupported", "": "needs-configuration",
		filepath.Join(dir, "missing.log"): "needs-configuration",
	} {
		if got := readable(path); got != want {
			t.Errorf("readable(%q) = %q, want %q", path, got, want)
		}
	}
}
