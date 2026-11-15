package agent

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestFreeSwitchSocketSubscribesWithoutSendingCallCommands(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := fmt.Fprint(server, "Content-Type: auth/request\r\n\r\n")
		if err != nil {
			done <- err
			return
		}
		reader := bufio.NewReader(server)
		for _, expected := range []string{"auth fixture-password", "event json CHANNEL_EXECUTE CHANNEL_HANGUP_COMPLETE CUSTOM sofia::register_failure"} {
			line, err := reader.ReadString('\n')
			if err != nil || strings.TrimSpace(line) != expected {
				done <- fmt.Errorf("unexpected subscription command: %q", line)
				return
			}
			if _, err := reader.ReadString('\n'); err != nil {
				done <- err
				return
			}
			if _, err := fmt.Fprint(server, "Content-Type: command/reply\nReply-Text: +OK\n\n"); err != nil {
				done <- err
				return
			}
		}
		body := `{"Event-Name":"CHANNEL_EXECUTE"}`
		_, err = fmt.Fprintf(server, "Content-Length: %d\nContent-Type: text/event-json\n\n%s", len(body), body)
		done <- err
	}()
	var observed string
	_ = readFreeSwitch(client, "fixture-password", func(p []byte) { observed = string(p) })
	if err := <-done; err != nil || observed != `{"Event-Name":"CHANNEL_EXECUTE"}` {
		t.Fatalf("unexpected subscription result: %q, %v", observed, err)
	}
}
