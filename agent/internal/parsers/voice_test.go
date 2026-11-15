package parsers

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestAsteriskSecurityNormalizesAndAttributesOnlyConfiguredAccounts(t *testing.T) {
	input, err := os.ReadFile("testdata/asterisk-security.log")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(input)), "\n")
	accounts := map[string]string{"fixture-user": "fixture"}
	cases := []struct{ kind, ip, trunk, timestamp string }{
		{"voice.sip_auth_failed", "198.51.100.7", "", "2026-11-15T05:50:01.712Z"},
		{"voice.sip_auth_succeeded", "2001:db8::7", "fixture", "2026-11-15T05:50:02.712Z"},
		{"voice.sip_auth_failed", "127.0.0.1", "fixture", "2026-11-15T06:38:31.614Z"},
		{"voice.sip_auth_succeeded", "127.0.0.1", "fixture", "2026-11-15T06:38:31.615Z"},
	}
	if len(lines) != len(cases) {
		t.Fatalf("expected %d security lines, got %d", len(cases), len(lines))
	}
	for index, want := range cases {
		event := ParseAsteriskSecurity(lines[index], time.UTC, accounts)
		if event == nil || event.Type != want.kind || event.SourceIP != want.ip || event.Attrs["trunk"] != want.trunk ||
			event.Ts.Format(time.RFC3339Nano) != want.timestamp {
			t.Fatalf("unexpected security event %d: %+v", index, event)
		}
		if _, found := event.Attrs["UsingPassword"]; found {
			t.Fatal("raw security field escaped projection")
		}
	}
}

func TestFreeSwitchEventsAreProjectedToConfiguredTrunks(t *testing.T) {
	trunks := map[string]bool{"sample": true}
	call := ParseFreeSwitchEvent([]byte(`{"Event-Name":"CHANNEL_EXECUTE","Application":"bridge","Event-Date-Timestamp":"1794710000000000","variable_kella_trunk":"sample","variable_kella_direction":"outbound","variable_kella_destination_prefix":"+880","Unique-ID":"synthetic-id","Caller-Destination-Number":"880123456789"}`), trunks, nil)
	end := ParseFreeSwitchEvent([]byte(`{"Event-Name":"CHANNEL_HANGUP_COMPLETE","Hangup-Cause":"USER_BUSY","Event-Date-Timestamp":"1794710040000000","variable_kella_trunk":"sample","variable_kella_direction":"outbound","Unique-ID":"synthetic-id"}`), trunks, nil)
	if call == nil || end == nil || call.Attrs["callId"] != end.Attrs["callId"] || end.Attrs["outcome"] != "busy" ||
		call.Attrs["destination"] != "+880" || len(call.Attrs) != 4 {
		t.Fatalf("unexpected call lifecycle: %+v / %+v", call, end)
	}
	endWithoutCause := ParseFreeSwitchEvent([]byte(`{"Event-Name":"CHANNEL_HANGUP_COMPLETE","Event-Date-Timestamp":"1794710040000000","variable_kella_trunk":"sample","variable_kella_direction":"outbound","Unique-ID":"synthetic-id"}`), trunks, nil)
	if endWithoutCause == nil || endWithoutCause.Attrs["outcome"] != "unknown" {
		t.Fatalf("expected an unknown outcome without a hangup cause: %+v", endWithoutCause)
	}
}

func TestCapturedAsteriskCELUsesOneOpaqueCallIdentity(t *testing.T) {
	data, err := os.ReadFile("testdata/asterisk-cel.csv")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	trunks := map[string]bool{"fixture": true}
	start := ParseAsteriskCEL(lines[0], time.UTC, trunks)
	end := ParseAsteriskCEL(lines[1], time.UTC, trunks)
	if start == nil || end == nil || start.Attrs["callId"] != end.Attrs["callId"] ||
		start.Attrs["destination"] != "+880" || end.Attrs["outcome"] != "answered" ||
		start.ID == end.ID || strings.Contains(start.ID, "1794723974") {
		t.Fatalf("unexpected CEL events: %+v / %+v", start, end)
	}
}
