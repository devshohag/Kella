package detect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestServiceCapabilitiesReportsVersionAndUnsupportedProbes(t *testing.T) {
	facts := map[string]string{}
	calls := 0
	addServiceCapabilities(context.Background(), facts, []string{"nginx", "asterisk"}, func(_ context.Context, spec serviceProbe) (string, string) {
		calls++
		if spec.binary != "nginx" || len(spec.args) != 1 || spec.args[0] != "-v" {
			t.Fatalf("unexpected probe: %+v", spec)
		}
		return "1.26.3", "available"
	})
	if calls != 1 || facts["version.nginx"] != "1.26.3" || facts["service.nginx.version_probe"] != "available" ||
		facts["service.asterisk.version_probe"] != "unsupported" || facts["service.asterisk.config_file"] != "unsupported" {
		t.Fatalf("unexpected capability report: %v", facts)
	}
}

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
