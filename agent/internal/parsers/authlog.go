// Package parsers turns raw log lines into normalized events (SPEC §7). Raw lines never leave the server.
package parsers

import (
	"regexp"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

var (
	sshPrefix   = regexp.MustCompile(`(?:^|\s)sshd(?:-session|-auth)?\[\d+\]: `)
	sshFailed   = regexp.MustCompile(`^Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+) port \d+`)
	sshAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
)

// ParseAuthLine parses one line of /var/log/auth.log (Debian/Ubuntu). Returns nil for irrelevant lines.
// "Invalid user" lines are ignored because sshd also logs a "Failed password" line for the same attempt.
func ParseAuthLine(line string, now time.Time) *model.Event {
	prefix := sshPrefix.FindStringIndex(line)
	if prefix == nil {
		return nil
	}
	return ParseSSHMessage(line[prefix[1]:], now)
}

// ParseSSHMessage handles a message whose SSH process provenance is already checked.
func ParseSSHMessage(line string, now time.Time) *model.Event {
	if m := sshFailed.FindStringSubmatch(line); m != nil {
		return &model.Event{
			Ts: now, Module: "server", Type: model.TypeSSHAuthFailed, Severity: "info",
			SourceIP: m[2], Attrs: map[string]string{"user": m[1]},
		}
	}
	if m := sshAccepted.FindStringSubmatch(line); m != nil {
		return &model.Event{
			Ts: now, Module: "server", Type: model.TypeSSHAuthSuccess, Severity: "info",
			SourceIP: m[3], Attrs: map[string]string{"user": m[2], "method": m[1]},
		}
	}
	return nil
}
