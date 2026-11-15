package parsers

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
)

var asteriskSecurityField = regexp.MustCompile(`(?:^|,)\s*([A-Za-z][A-Za-z0-9]*)="([^"\r\n]*)"`)
var voiceCallID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)
var voicePrefix = regexp.MustCompile(`^\+[1-9][0-9]{0,3}$`)

func ParseAsteriskSecurity(line string, location *time.Location, accounts map[string]string) *model.Event {
	_, data, ok := strings.Cut(line, "SecurityEvent=")
	if !ok {
		return nil
	}
	fields := make(map[string]string)
	for _, match := range asteriskSecurityField.FindAllStringSubmatch("SecurityEvent="+data, -1) {
		if _, exists := fields[match[1]]; exists {
			return nil
		}
		fields[match[1]] = match[2]
	}
	if !strings.EqualFold(fields["Service"], "PJSIP") {
		return nil
	}
	kind := "voice.sip_auth_failed"
	switch fields["SecurityEvent"] {
	case "SuccessfulAuth":
		kind = "voice.sip_auth_succeeded"
	case "InvalidPassword", "ChallengeResponseFailed", "InvalidAccountID":
	default:
		return nil
	}
	remote := strings.Split(fields["RemoteAddress"], "/")
	if len(remote) != 4 || (remote[0] != "IPV4" && remote[0] != "IPV6") {
		return nil
	}
	ip, err := netip.ParseAddr(strings.Trim(remote[2], "[]"))
	at, valid := parsePBXTime(fields["EventTV"], location)
	if err != nil || !valid || ip.Zone() != "" {
		return nil
	}
	attrs := map[string]string{"service": "asterisk-pjsip"}
	user := strings.ToLower(fields["AccountID"])
	if config.VoiceTrunkPattern.MatchString(user) {
		attrs["user"] = user
		if trunk := accounts[user]; trunk != "" {
			attrs["trunk"] = trunk
		}
	}
	return &model.Event{Ts: at, Module: "voice", Type: kind, Severity: "info", SourceIP: ip.Unmap().String(), Attrs: attrs}
}

// ParseAsteriskCEL consumes the dedicated CSV mapping documented in SPEC §8.
func ParseAsteriskCEL(line string, location *time.Location, trunks map[string]bool) *model.Event {
	reader := csv.NewReader(strings.NewReader(line))
	reader.FieldsPerRecord = 5
	row, err := reader.Read()
	if err != nil || (row[0] != "USER_DEFINED" && row[0] != row[1]) || !voiceCallID.MatchString(row[3]) {
		return nil
	}
	at, valid := parsePBXTime(row[2], location)
	if !valid {
		return nil
	}
	var extra struct {
		Extra string `json:"extra"`
	}
	if json.Unmarshal([]byte(row[4]), &extra) != nil {
		return nil
	}
	parts := strings.Split(extra.Extra, "|")
	if len(parts) != 3 || !trunks[parts[0]] || (parts[1] != "inbound" && parts[1] != "outbound") {
		return nil
	}
	digest := sha256.Sum256([]byte(parts[0] + "\x00" + row[3]))
	call := hex.EncodeToString(digest[:])
	attrs := map[string]string{"trunk": parts[0], "direction": parts[1], "callId": call}
	var kind string
	switch row[1] {
	case "KELLA_START":
		kind = "voice.call_started"
		if voicePrefix.MatchString(parts[2]) {
			attrs["destination"] = parts[2]
		} else if parts[2] != "unknown" {
			return nil
		}
	case "KELLA_END":
		kind = "voice.call_ended"
		switch parts[2] {
		case "answered", "busy", "failed", "no-answer", "unknown":
			attrs["outcome"] = parts[2]
		default:
			return nil
		}
	default:
		return nil
	}
	return &model.Event{ID: kind + ":" + call, Ts: at, Module: "voice", Type: kind, Severity: "info", Attrs: attrs}
}

func parsePBXTime(value string, zone *time.Location) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if at, err := time.ParseInLocation(layout, value, zone); err == nil {
			return at.UTC(), true
		}
	}
	return time.Time{}, false
}
