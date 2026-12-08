package parsers

import (
	"os"
	"strings"
	"testing"
)

func TestDockerPostgreSQLAuthentication(t *testing.T) {
	data, err := os.ReadFile("testdata/postgresql-docker-auth.log")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(data))
	if !PostgreSQLDockerAuthFailure(line) {
		t.Fatal("actual default-prefix PostgreSQL failure discarded")
	}
	for _, bad := range []string{
		strings.Replace(line, "FATAL:", "DETAIL:", 1),
		strings.Replace(line, "FATAL:", "LOG:", 1),
		"STATEMENT: " + line,
		strings.Replace(line, "password authentication failed", "database does not exist", 1),
		line + "\nSTATEMENT: private statement",
		line + " trailing diagnostic",
	} {
		if PostgreSQLDockerAuthFailure(bad) {
			t.Fatal("unrelated or multiline record became an authentication failure")
		}
	}
}
