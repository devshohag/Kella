package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

type MailLogLine struct {
	At   time.Time
	Text string
}
type MailLogPage struct {
	ContainerID string
	Lines       []MailLogLine
	Bytes       int
}

var ErrDockerLogBudget = errors.New("container log window exceeds 2 MiB")
var ErrDockerLogRead = errors.New("container log stream could not be read")
var ErrDockerLogTimeout = errors.New("container log stream timed out")

// PostgreSQL logs may require longer disk scans. The caller still bounds each poll.
func OpenDockerLogReader(socket string) *DockerSource {
	source := OpenDocker(socket)
	source.http.Timeout = 15 * time.Second
	return source
}

// MailLogs performs only GET inspect/log requests for an exact, operator-selected container.
// No daemon log files are opened, no mail configuration or container state is changed.
func (s *DockerSource) MailLogs(ctx context.Context, name string, since, until time.Time) (MailLogPage, error) {
	return s.ContainerLogs(ctx, name, since, until)
}

// ContainerLogs reads bounded timestamped logs for an exact opted-in container.
func (s *DockerSource) ContainerLogs(ctx context.Context, name string, since, until time.Time) (MailLogPage, error) {
	if !config.MailContainerName.MatchString(name) {
		return MailLogPage{}, errors.New("invalid mail container name")
	}
	var info struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Config struct {
			Tty bool `json:"Tty"`
		} `json:"Config"`
	}
	if err := s.get(ctx, "/containers/"+url.PathEscape(name)+"/json", &info); err != nil {
		return MailLogPage{}, dockerMailRequestError("mail container inspection failed", err)
	}
	if !DockerID.MatchString(info.ID) || info.Name != "/"+name {
		return MailLogPage{}, errors.New("invalid mail container identity")
	}
	query := url.Values{"stdout": {"true"}, "stderr": {"true"}, "timestamps": {"true"}, "follow": {"false"},
		"since": {fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond())},
		"until": {fmt.Sprintf("%d.%09d", until.Unix(), until.Nanosecond())}}
	res, err := s.request(ctx, http.MethodGet, "/containers/"+info.ID+"/logs?"+query.Encode())
	if err != nil {
		return MailLogPage{}, dockerMailRequestError("mail container log request failed", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if len(raw) > 2<<20 {
		return MailLogPage{}, ErrDockerLogBudget
	}
	if err != nil {
		if ctx.Err() != nil {
			return MailLogPage{}, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
			return MailLogPage{}, ErrDockerLogTimeout
		}
		return MailLogPage{}, ErrDockerLogRead
	}
	wireBytes := len(raw)
	if !info.Config.Tty {
		var decoded bytes.Buffer
		for len(raw) > 0 {
			if len(raw) < 8 || raw[0] < 1 || raw[0] > 2 || raw[1] != 0 || raw[2] != 0 || raw[3] != 0 {
				return MailLogPage{}, errors.New("invalid Docker mail log framing")
			}
			size := int(binary.BigEndian.Uint32(raw[4:8]))
			raw = raw[8:]
			if size > len(raw) {
				return MailLogPage{}, errors.New("truncated Docker mail log frame")
			}
			decoded.Write(raw[:size])
			raw = raw[size:]
		}
		raw = decoded.Bytes()
	}
	page := MailLogPage{ContainerID: info.ID, Bytes: wireBytes}
	var previous time.Time
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		if len(line) > 64*1024 {
			return MailLogPage{}, errors.New("mail log line exceeds 64 KiB")
		}
		stamp, text, ok := strings.Cut(string(line), " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil || at.Before(since) || at.After(until) || !previous.IsZero() && at.Before(previous) {
			return MailLogPage{}, errors.New("invalid or unordered Docker log timestamps")
		}
		previous = at
		page.Lines = append(page.Lines, MailLogLine{At: at, Text: text})
	}
	return page, nil
}

// Retain the safe status code without including daemon response bodies or
// transport details, which may contain private configuration or log content.
func dockerMailRequestError(message string, err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return fmt.Errorf("%s: %w", message, ErrDockerLogTimeout)
	}
	var apiErr DockerAPIError
	if errors.As(err, &apiErr) {
		return fmt.Errorf("%s: %w", message, apiErr)
	}
	return errors.New(message)
}
