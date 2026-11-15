package detect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestNftCapabilityChecksBothSetsAndClassifiesFailures(t *testing.T) {
	for _, tc := range []struct{ output, status, want string }{
		{"", "available", "available"},
		{"Operation not permitted", "degraded", "permission-denied"},
		{"No such file or directory", "degraded", "needs-configuration"},
		{"", "degraded", "degraded"},
	} {
		calls := 0
		status := nftCapability(context.Background(), false, true, func(_ context.Context, binary string, args ...string) (string, string) {
			calls++
			wantSet := "kella_block"
			if calls == 2 {
				wantSet = "kella_block6"
			}
			if binary != "nft" || len(args) != 6 || args[1] != "list" || args[5] != wantSet {
				t.Fatalf("unexpected probe: %s %v", binary, args)
			}
			if calls == 1 {
				return "", "available"
			}
			return tc.output, tc.status
		})
		if calls != 2 || status != tc.want {
			t.Errorf("status %q after %d calls, want %q", status, calls, tc.want)
		}
	}
}

func TestServiceCapabilitiesReportsVersionAndUnsupportedProbes(t *testing.T) {
	facts := map[string]string{}
	calls := 0
	addServiceCapabilities(context.Background(), facts, []string{"nginx", "kamailio"}, func(_ context.Context, spec serviceProbe) (string, string) {
		calls++
		if spec.binary != "nginx" || len(spec.args) != 1 || spec.args[0] != "-v" {
			t.Fatalf("unexpected probe: %+v", spec)
		}
		return "1.26.3", "available"
	})
	if calls != 1 || facts["version.nginx"] != "1.26.3" || facts["service.nginx.version_probe"] != "available" ||
		facts["service.kamailio.version_probe"] != "unsupported" || facts["service.kamailio.config_file"] != "unsupported" {
		t.Fatalf("unexpected capability report: %v", facts)
	}
}

func TestVoiceVersionProbeOutput(t *testing.T) {
	for output, want := range map[string]string{
		"Asterisk 20.21.0\n": "20.21.0",
		"FreeSWITCH version: 1.11.3-release-33213556856-ef32e20529~64bit (-release 64bit)\n": "1.11.3-release-33213556856-ef32e20529~64bit",
	} {
		version, status := parseProbeVersion(output)
		if version != want || status != "available" {
			t.Errorf("got %q, %s, want %q, available", version, status, want)
		}
	}
}

func TestMailVersionProbeOutput(t *testing.T) {
	for output, want := range map[string]string{
		"3.7.11\n":                "3.7.11",
		"2.3.19.1 (9b53102964)\n": "2.3.19.1",
	} {
		version, status := parseProbeVersion(output)
		if version != want || status != "available" {
			t.Errorf("got %q, %s, want %q, available", version, status, want)
		}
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

func TestAuthLogAutoUsesReadableSecureLog(t *testing.T) {
	root := t.TempDir()
	standard, secure := filepath.Join(root, "auth.log"), filepath.Join(root, "secure")
	if err := os.WriteFile(secure, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := AuthLogPath("auto", standard, secure); got != secure {
		t.Fatalf("auto path = %q, want %q", got, secure)
	}
	if got := AuthLogPath(standard, standard, secure); got != standard {
		t.Fatalf("explicit path = %q, want %q", got, standard)
	}
}
