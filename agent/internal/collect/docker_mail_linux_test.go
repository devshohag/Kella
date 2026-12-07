package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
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
			// Docker's daemon parses Unix seconds with an optional nanosecond
			// fraction here. The CLI accepts RFC3339 but converts it first.
			for _, key := range []string{"since", "until"} {
				seconds, fraction, ok := strings.Cut(r.URL.Query().Get(key), ".")
				_, secondsErr := strconv.ParseInt(seconds, 10, 64)
				_, fractionErr := strconv.ParseUint(fraction, 10, 32)
				if !ok || secondsErr != nil || fractionErr != nil || len(fraction) != 9 {
					http.Error(w, "invalid Docker timestamp", http.StatusBadRequest)
					return
				}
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

func TestDockerMailUsesUnixTimestampPrecision(t *testing.T) {
	at := time.Date(2026, 12, 7, 15, 0, 0, 123456789, time.FixedZone("mail-host", 3600))
	since, until := at.Add(-time.Nanosecond), at.Add(time.Nanosecond)
	line := at.UTC().Format(time.RFC3339Nano) + " imap-login: Login: fixture-only\n"
	source := mailDockerFixture(t, true, []byte(line))
	original := source.http.Transport
	source.http.Transport = dockerMailTransportFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/logs") {
			seconds := strconv.FormatInt(at.Unix(), 10)
			if r.URL.Query().Get("since") != seconds+".123456788" || r.URL.Query().Get("until") != seconds+".123456790" {
				t.Error("log window was not converted to exact UTC Unix seconds and nanoseconds")
			}
		}
		return original.RoundTrip(r)
	})
	page, err := source.MailLogs(context.Background(), "mail-test", since, until)
	if err != nil || len(page.Lines) != 1 || !page.Lines[0].At.Equal(at) {
		t.Fatalf("Docker rejected the log window or lost timestamp precision: %v", err)
	}
}

type dockerMailTransportFunc func(*http.Request) (*http.Response, error)

func (f dockerMailTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDockerMailRequestErrorsKeepStatusWithoutPayload(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want string
		logs bool
	}{
		{"inspect_http", nil, "Docker returned HTTP 400", false},
		{"inspect_transport", errors.New("private transport details"), "mail container inspection failed", false},
		{"logs_http", nil, "Docker returned HTTP 400", true},
		{"logs_transport", errors.New("private transport details"), "mail container log request failed", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := &DockerSource{http: &http.Client{Transport: dockerMailTransportFunc(func(r *http.Request) (*http.Response, error) {
				if test.logs && strings.HasSuffix(r.URL.Path, "/json") {
					body := fmt.Sprintf(`{"Id":%q,"Name":"/mail-test","Config":{"Tty":true}}`, strings.Repeat("a", 64))
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
				}
				if test.err != nil {
					return nil, test.err
				}
				return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader("private daemon payload")),
					Header: make(http.Header)}, nil
			})}}
			_, err := source.MailLogs(context.Background(), "mail-test", time.Now().Add(-time.Minute), time.Now())
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected or unsafe Docker failure: %v", err)
			}
			if test.err == nil {
				var apiErr DockerAPIError
				if !errors.As(err, &apiErr) || int(apiErr) != http.StatusBadRequest {
					t.Fatalf("lost Docker HTTP status: %v", err)
				}
			}
		})
	}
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
