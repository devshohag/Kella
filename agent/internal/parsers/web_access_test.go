package parsers

import (
	"os"
	"strings"
	"testing"
)

func TestCombinedWebAccess(t *testing.T) {
	data, err := os.ReadFile("testdata/web-access.log")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	tests := []struct {
		path   string
		status int
	}{
		{"/checkout", 200},
		{"/wp-login.php", 503},
		{"other", 404},
	}
	for i, expected := range tests {
		got, ok := ParseWebAccess(lines[i])
		if !ok || got.Path != expected.path || got.Status != expected.status {
			t.Fatalf("line %d produced %#v", i+1, got)
		}
	}
	if _, ok := ParseWebAccess("not a supported access log"); ok {
		t.Fatal("malformed line was accepted")
	}
}
