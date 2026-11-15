package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDedicatedWebLogVerification(t *testing.T) {
	root := t.TempDir()
	access := filepath.Join(root, "site.log")
	if err := os.WriteFile(access, nil, 0600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		server string
		config string
		want   string
	}{
		{"nginx", "http { server { server_name shop.example.test; access_log " + access + " combined; } }", "enabled"},
		{"nginx", "http { include empty/*.conf; server { server_name shop.example.test; access_log " + access + "; } }", "enabled"},
		{"nginx", "http { server { server_name shop.example.test another.example.test; access_log " + access + "; } }", "shared-log"},
		{"nginx", "http { access_log " + access + "; server { server_name shop.example.test; access_log " + access + "; } }", "shared-log"},
		{"apache", "<VirtualHost *:443>\nServerName shop.example.test\nCustomLog \"" + access + "\" combined\n</VirtualHost>", "enabled"},
		{"apache", "<VirtualHost *:443>\nServerName shop.example.test\nCustomLog " + access + " custom\n</VirtualHost>", "unsupported"},
	}
	for _, tc := range tests {
		t.Run(tc.server+"/"+tc.want, func(t *testing.T) {
			config := filepath.Join(root, "main.conf")
			if err := os.WriteFile(config, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			if got := verifyWebConfig(tc.server, config, root, "shop.example.test", access); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
