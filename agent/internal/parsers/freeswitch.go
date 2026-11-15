package parsers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
	"github.com/devshohag/kella/agent/internal/model"
)

// ParseFreeSwitchEvent projects Event Socket JSON on the same minimal voice contract as Asterisk.
func ParseFreeSwitchEvent(input []byte, trunks map[string]bool, accounts map[string]string) *model.Event {
	var fields map[string]json.RawMessage
	if json.Unmarshal(input, &fields) != nil {
		return nil
	}
	field := func(key string) string {
		var value string
		_ = json.Unmarshal(fields[key], &value)
		return value
	}
	us, err := strconv.ParseInt(field("Event-Date-Timestamp"), 10, 64)
	if err != nil || us <= 0 {
		return nil
	}
	at := time.UnixMicro(us).UTC()
	kind := field("Event-Name")
	if kind == "CUSTOM" {
		if field("Event-Subclass") != "sofia::register_failure" {
			return nil
		}
		ip, err := netip.ParseAddr(field("network-ip"))
		if err != nil || ip.Zone() != "" {
			return nil
		}
		user := strings.ToLower(field("to-user"))
		attrs := map[string]string{"service": "freeswitch-sofia"}
		if config.VoiceTrunkPattern.MatchString(user) {
			attrs["user"] = user
			if trunk := accounts[user]; trunk != "" {
				attrs["trunk"] = trunk
			}
		}
		return &model.Event{Ts: at, Module: "voice", Type: "voice.sip_auth_failed", Severity: "info",
			SourceIP: ip.Unmap().String(), Attrs: attrs}
	}
	trunk, direction, id := field("variable_kella_trunk"), field("variable_kella_direction"), field("Unique-ID")
	if !trunks[trunk] || !voiceCallID.MatchString(id) || (direction != "inbound" && direction != "outbound") {
		return nil
	}
	digest := sha256.Sum256([]byte(trunk + "\x00" + id))
	call := hex.EncodeToString(digest[:])
	attrs := map[string]string{"trunk": trunk, "direction": direction, "callId": call}
	switch kind {
	case "CHANNEL_EXECUTE":
		if field("Application") != "bridge" {
			return nil
		}
		kind = "voice.call_started"
		if prefix := field("variable_kella_destination_prefix"); voicePrefix.MatchString(prefix) {
			attrs["destination"] = prefix
		}
	case "CHANNEL_HANGUP_COMPLETE":
		kind = "voice.call_ended"
		switch field("Hangup-Cause") {
		case "":
			attrs["outcome"] = "unknown"
		case "USER_BUSY":
			attrs["outcome"] = "busy"
		case "NO_ANSWER", "NO_USER_RESPONSE":
			attrs["outcome"] = "no-answer"
		case "NORMAL_CLEARING":
			attrs["outcome"] = "unknown"
			if value, err := strconv.ParseInt(field("variable_billsec"), 10, 64); err == nil && value > 0 {
				attrs["outcome"] = "answered"
			}
		default:
			attrs["outcome"] = "failed"
		}
	default:
		return nil
	}
	return &model.Event{ID: kind + ":" + call, Ts: at, Module: "voice", Type: kind, Severity: "info", Attrs: attrs}
}
