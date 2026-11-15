package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/parsers"
)

func (a *Agent) followFreeSwitch(ctx context.Context, trunks map[string]bool) {
	port := a.cfg.Voice.EventSocketPort
	password := os.Getenv("KELLA_FREESWITCH_EVENT_PASSWORD")
	if port == 0 || len(password) < 12 || len(password) > 128 ||
		strings.ContainsFunc(password, func(c rune) bool { return c <= ' ' || c >= 127 }) {
		slog.Warn("FreeSWITCH event socket needs local configuration")
		return
	}
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	dialer := net.Dialer{Timeout: 5 * time.Second}
	for ctx.Err() == nil {
		conn, err := dialer.DialContext(ctx, "tcp", endpoint)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			err = readFreeSwitch(conn, password, func(body []byte) {
				if event := parsers.ParseFreeSwitchEvent(body, trunks, a.cfg.Voice.Accounts); event != nil {
					a.push(*event)
				}
			})
			stop()
			conn.Close()
		}
		if err != nil && ctx.Err() == nil {
			slog.Warn("local FreeSWITCH event subscription interrupted")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func readFreeSwitch(conn net.Conn, password string, consume func([]byte)) error {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	headers, _, err := readFreeSwitchFrame(reader)
	if err != nil || headers["Content-Type"] != "auth/request" {
		return errors.New("invalid FreeSWITCH handshake")
	}
	for _, command := range []string{
		"auth " + password,
		"event json CHANNEL_EXECUTE CHANNEL_HANGUP_COMPLETE CUSTOM sofia::register_failure",
	} {
		if _, err := fmt.Fprintf(conn, "%s\n\n", command); err != nil {
			return err
		}
		reply, _, err := readFreeSwitchFrame(reader)
		if err != nil || reply["Content-Type"] != "command/reply" || !strings.HasPrefix(reply["Reply-Text"], "+OK") {
			return errors.New("FreeSWITCH event subscription was rejected")
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	for {
		headers, body, err := readFreeSwitchFrame(reader)
		if err != nil {
			return err
		}
		if headers["Content-Type"] == "text/event-json" {
			consume(body)
		}
	}
}

func readFreeSwitchFrame(reader *bufio.Reader) (map[string]string, []byte, error) {
	headers := make(map[string]string)
	for range 24 {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, nil, err
		}
		raw := strings.TrimSpace(string(line))
		if raw == "" {
			length := 0
			if value := headers["Content-Length"]; value != "" {
				length, err = strconv.Atoi(value)
				if err != nil || length < 0 || length > 256*1024 {
					return nil, nil, errors.New("unsupported FreeSWITCH frame size")
				}
			}
			body := make([]byte, length)
			_, err = io.ReadFull(reader, body)
			return headers, body, err
		}
		key, value, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, nil, errors.New("invalid FreeSWITCH frame header")
		}
		headers[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return nil, nil, errors.New("too many FreeSWITCH frame headers")
}
