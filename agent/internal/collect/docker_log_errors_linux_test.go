package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type dockerLogBrokenReader struct{ err error }

func (r dockerLogBrokenReader) Read([]byte) (int, error) { return 0, r.err }

func TestDockerLogReadFailuresAreTypedAndPrivate(t *testing.T) {
	for _, test := range []struct {
		name string
		body io.Reader
		want error
	}{
		{"budget", strings.NewReader(strings.Repeat("x", (2<<20)+1)), ErrDockerLogBudget},
		{"read", dockerLogBrokenReader{errors.New("private database text")}, ErrDockerLogRead},
		{"timeout", dockerLogBrokenReader{context.DeadlineExceeded}, ErrDockerLogTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := &DockerSource{http: &http.Client{Transport: dockerMailTransportFunc(func(r *http.Request) (*http.Response, error) {
				body := test.body
				if strings.HasSuffix(r.URL.Path, "/json") {
					body = strings.NewReader(fmt.Sprintf(`{"Id":%q,"Name":"/mail-test","Config":{"Tty":true}}`, strings.Repeat("a", 64)))
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: make(http.Header)}, nil
			})}}
			_, err := s.ContainerLogs(context.Background(), "mail-test", time.Now().Add(-time.Minute), time.Now())
			if !errors.Is(err, test.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("wrong or private diagnostic: %v", err)
			}
		})
	}
	s := OpenDockerLogReader("/unused.sock")
	defer s.Close()
	if s.http.Timeout != 15*time.Second {
		t.Fatal("database read deadline not configured")
	}
	mail := OpenDocker("/unused.sock")
	defer mail.Close()
	if mail.http.Timeout != 5*time.Second {
		t.Fatal("existing Docker timeout changed")
	}
}
