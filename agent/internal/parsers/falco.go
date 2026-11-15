package parsers

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var falcoRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,149}$`)

type FalcoAlert struct {
	Time                                  time.Time
	Rule, Risk, Container, Namespace, Pod string
	Drops                                 bool
}

func ParseFalco(line string) (FalcoAlert, bool) {
	var raw struct {
		Time                   time.Time
		Rule, Priority, Source string
		Fields                 map[string]json.RawMessage `json:"output_fields"`
	}
	if len(line) > 64*1024 || json.Unmarshal([]byte(line), &raw) != nil || raw.Time.IsZero() {
		return FalcoAlert{}, false
	}
	alert := FalcoAlert{Time: raw.Time.UTC(), Rule: raw.Rule}
	rule := strings.ToLower(raw.Rule)
	if (raw.Source == "internal" || strings.HasPrefix(rule, "falco internal")) && strings.Contains(rule, "drop") {
		alert.Drops = true
		return alert, true
	}
	if raw.Source != "syscall" || !falcoRule.MatchString(raw.Rule) {
		return FalcoAlert{}, false
	}
	switch strings.ToLower(raw.Priority) {
	case "emergency", "alert", "critical":
		alert.Risk = "critical"
	case "error", "warning", "notice":
		alert.Risk = "warning"
	default:
		return FalcoAlert{}, false
	}
	field := func(key string) string {
		var value string
		_ = json.Unmarshal(raw.Fields[key], &value)
		return value
	}
	alert.Container, alert.Namespace, alert.Pod = field("container.id"), field("k8s.ns.name"), field("k8s.pod.name")
	return alert, true
}
