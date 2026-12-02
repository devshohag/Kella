package collect

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mailDockerFixture(t *testing.T, tty bool, body []byte, inspectedNames ...string) *DockerSource {
	t.Helper()
	name := "/mail-test"
	if len(inspectedNames) > 0 {
		name = inspectedNames[0]
	}
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("collector attempted a mutation")
			w.WriteHeader(405)
			return
		}
		switch {
		case r.URL.Path == "/v1.44/containers/mail-test/json":
			fmt.Fprintf(w, `{"Id":%q,"Name":%q,"Config":{"Tty":%t}}`, strings.Repeat("a", 64), name, tty)
		case r.URL.Path == "/v1.44/containers/"+strings.Repeat("a", 64)+"/logs":
			if r.URL.Query().Get("follow") != "false" || r.URL.Query().Get("stdout") != "true" ||
				r.URL.Query().Get("stderr") != "true" || r.URL.Query().Get("timestamps") != "true" {
				t.Error("incorrect log request")
			}
			w.Write(body)
		default:
			t.Errorf("unexpected endpoint %s", r.URL.Path)
			w.WriteHeader(404)
		}
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	source := OpenDocker(socket)
	t.Cleanup(source.Close)
	return source
}

func framedMail(text string) []byte {
	header := make([]byte, 8)
	header[0] = 2
	binary.BigEndian.PutUint32(header[4:], uint32(len(text)))
	return append(header, []byte(text)...)
}

func TestDockerMailReadOnlyTTYAndMultiplexed(t *testing.T) {
	at := time.Date(2026, 12, 2, 0, 0, 0, 1, time.UTC)
	line := at.Format(time.RFC3339Nano) + " Dec 02 00:00:00 imap-login: Login: user=<alice@example.test>, rip=192.0.2.1\n"
	for _, tty := range []bool{true, false} {
		t.Run(fmt.Sprint(tty), func(t *testing.T) {
			body := []byte(line)
			if !tty {
				body = framedMail(line)
			}
			source := mailDockerFixture(t, tty, body)
			page, err := source.MailLogs(context.Background(), "mail-test", at.Add(-time.Second), at.Add(time.Second))
			if err != nil || len(page.Lines) != 1 || !page.Lines[0].At.Equal(at) || !strings.Contains(page.Lines[0].Text, "imap-login: Login:") {
				t.Fatalf("invalid decoded page: %v", err)
			}
		})
	}
}

func TestDockerMailRejectsTruncationAndPayloadBudgets(t *testing.T) {
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, body := range [][]byte{{2, 0}, framedMail("not-a-timestamp private-text\n"),
		framedMail(at.Format(time.RFC3339Nano) + " " + strings.Repeat("x", 65537) + "\n"),
		[]byte(strings.Repeat("x", (2<<20)+1))} {
		source := mailDockerFixture(t, false, body)
		if _, err := source.MailLogs(context.Background(), "mail-test", at.Add(-time.Second), at.Add(time.Second)); err == nil {
			t.Fatal("invalid/oversized log payload accepted")
		}
	}
	source := mailDockerFixture(t, true, nil)
	if _, err := source.MailLogs(context.Background(), "../escape", at, at.Add(time.Second)); err == nil {
		t.Fatal("unsafe name accepted")
	}
	alias := mailDockerFixture(t, true, nil, "/other-container")
	if _, err := alias.MailLogs(context.Background(), "mail-test", at, at.Add(time.Second)); err == nil {
		t.Fatal("container alias or identity mismatch accepted")
	}
}
