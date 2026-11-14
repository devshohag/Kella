package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

func TestAuthJournalNormalizesSSHMessages(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "parsers", "testdata", "auth.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	_, failure, _ := strings.Cut(lines[1], "]: ")
	for _, tc := range []struct {
		name, process, message string
		want                   bool
	}{
		{"daemon failure", "sshd", strings.TrimSpace(failure), true},
		{"session process", "sshd-session", strings.TrimSpace(failure), true},
		{"auth process", "sshd-auth", strings.TrimSpace(failure), true},
		{"unrelated process", "cron", strings.TrimSpace(failure), false},
		{"non-auth message", "sshd", "Connection closed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := []byte(`{"__CURSOR":"s=fixture","__REALTIME_TIMESTAMP":"1731000000123456","_COMM":"` +
				tc.process + `","MESSAGE":"` + tc.message + `"}`)
			cursor, event := parseAuthJournal(record)
			if cursor != "s=fixture" || (event != nil) != tc.want {
				t.Fatalf("cursor=%q event=%+v", cursor, event)
			}
			if event != nil {
				_, replay := parseAuthJournal(record)
				if event.Type != model.TypeSSHAuthFailed || event.SourceIP != "45.148.10.92" ||
					event.Attrs["user"] != "root" || !event.Ts.Equal(time.UnixMicro(1731000000123456)) || replay.ID != event.ID {
					t.Fatalf("unexpected normalized event: %+v", event)
				}
			}
		})
	}
}
