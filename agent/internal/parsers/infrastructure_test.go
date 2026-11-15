package parsers

import (
	"os"
	"strings"
	"testing"
)

func TestPostgreSQLAuthenticationFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/postgresql-auth.log")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 || !PostgreSQLAuthFailure(lines[0]) || PostgreSQLAuthFailure(lines[1]) || PostgreSQLAuthFailure(lines[2]) {
		t.Fatal("expected only the SQLSTATE authentication failure to match")
	}
}

func TestFalcoNativeSchemaAndDrops(t *testing.T) {
	data, err := os.ReadFile("testdata/falco.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	got, ok := ParseFalco(lines[0])
	if !ok || got.Rule != "Terminal shell in container" || got.Risk != "critical" || got.Container != "ee97d9c4186f" ||
		got.Namespace != "default" || got.Pod != "fixture" || got.Drops {
		t.Fatalf("unexpected normalized Falco alert: %+v", got)
	}
	if drop, ok := ParseFalco(lines[1]); !ok || !drop.Drops {
		t.Fatal("expected loss notification")
	}
}
