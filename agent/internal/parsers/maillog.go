package parsers

import (
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

var (
	// Dovecot authentication failed (covers Dovecot 2.2 / 2.3 formats)
	// Format 1: dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<billing@rahmantraders.com>, method=PLAIN, rip=45.148.10.92, lip=...
	// Format 2: dovecot: imap-login: Disconnected: Connection closed: auth failed, method=PLAIN, user=<billing@rahmantraders.com>, rip=45.148.10.92, lip=...
	// Format 3: dovecot: pop3-login: Aborted login (auth failed, 1 attempts in 4 secs): user=<info@example.com>, method=PLAIN, rip=185.220.101.5, lip=...
	// Direct stdout/stderr records include an Info: marker that syslog omits.
	dovecotFailed = regexp.MustCompile(`dovecot: (?:imap|pop3|submission)-login: (?:Info: )?(?:Disconnected|Aborted login).*?auth failed.*?user=<([^>]+)>.*?rip=([0-9a-fA-F.:]+)`)

	// Dovecot authentication succeeded
	// e.g., dovecot: imap-login: Login: user=<sales@acme.com>, method=PLAIN, rip=203.0.113.15, lip=...
	dovecotSuccess = regexp.MustCompile(`dovecot: (?:imap|pop3|submission)-login: (?:Info: )?Login: user=<([^>]+)>.*?rip=([0-9a-fA-F.:]+)`)

	// Postfix smtpd SASL authentication failure
	// e.g., postfix/smtpd[1234]: warning: unknown[198.51.100.55]: SASL LOGIN authentication failed: UGFzc3dvcmQ6
	// e.g., postfix/smtpd[1234]: warning: mail.example.com[198.51.100.55]: SASL PLAIN authentication failed: authentication failure
	// Source: official Postfix documentation
	postfixSaslFailed = regexp.MustCompile(`postfix/(?:(?:submission|submissions|smtps)/)?smtpd\[(\d+)\]: warning: [^\[]*\[([0-9a-fA-F.:]+)\]: SASL [A-Za-z0-9_-]+ authentication failed(?::\s*(?:.*?(?:user=<([^>]+)>|username=([^\s,]+)))?)?`)

	// Postfix smtpd disconnect with an explicit failed authentication count.
	// e.g., postfix/smtpd[4512]: disconnect from unknown[198.51.100.55] ehlo=1 auth=0/1 quit=1 commands=2/3
	// Source: official Postfix documentation
	postfixDisconnect      = regexp.MustCompile(`postfix/(?:(?:submission|submissions|smtps)/)?smtpd\[(\d+)\]: disconnect from [^\[]*\[([0-9a-fA-F.:]+)\](.*)$`)
	postfixFailedAuthCount = regexp.MustCompile(`(?:^| )auth=0/[1-9][0-9]*(?: |$)`)

	// Postfix smtpd SASL authenticated client line
	// e.g., postfix/smtpd[4512]: 4Sxyz91234z: client=unknown[198.51.100.55], sasl_method=PLAIN, sasl_username=user@domain.com
	postfixSmtpdSaslUser = regexp.MustCompile(`postfix/(?:(?:submission|submissions|smtps)/)?smtpd\[\d+\]: ([A-Za-z0-9]+): client=[^\[]*\[([0-9a-fA-F.:]+)\], .*?sasl_username=([^\s,]+)`)

	// Postfix qmgr queued message
	// e.g., postfix/qmgr[2345]: 4Sxyz91234z: from=<spammer@badtenant.com>, size=4521, nrcpt=50 (queue active)
	// Postfix pickup: mail submitted locally through sendmail(1), e.g. PHP mail().
	// e.g., postfix/pickup[3120]: 4Sxyz71234z: uid=33 from=<www-data>
	postfixPickup = regexp.MustCompile(`postfix/pickup\[\d+\]: ([A-Za-z0-9]+): uid=(\d+) from=<([^>]*)>`)

	postfixQueued  = regexp.MustCompile(`postfix/qmgr\[\d+\]: ([A-Za-z0-9]+): from=<([^>]*)>, size=(\d+), nrcpt=(\d+)`)
	postfixRemoved = regexp.MustCompile(`postfix/qmgr\[\d+\]: ([A-Za-z0-9]+): removed$`)
)

type queueEntry struct {
	saslUser string
	ip       string
	uid      string
	ts       time.Time
}

// MailParser parses mail log lines while tracking SASL authentication context for outbound queues.
type MailParser struct {
	mu         sync.Mutex
	queueUsers map[string]queueEntry
	queued     map[string]time.Time
	warnings   map[string]time.Time
}

// NewMailParser creates a new MailParser instance.
func NewMailParser() *MailParser {
	return &MailParser{
		queueUsers: make(map[string]queueEntry),
		queued:     make(map[string]time.Time),
		warnings:   make(map[string]time.Time),
	}
}

var defaultMailParser = NewMailParser()

// Clone stages stateful parsing until its corresponding source checkpoint commits.
func (p *MailParser) Clone() *MailParser {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := NewMailParser()
	for key, value := range p.queueUsers {
		next.queueUsers[key] = value
	}
	for key, value := range p.queued {
		next.queued[key] = value
	}
	for key, value := range p.warnings {
		next.warnings[key] = value
	}
	return next
}

// ParseMailLine parses a line from /var/log/mail.log or journald mail logs (SPEC §7).
func ParseMailLine(line string, now time.Time) *model.Event {
	return defaultMailParser.Parse(line, now)
}

// Parse processes a single log line with queue tracking.
func (p *MailParser) Parse(line string, now time.Time) *model.Event {
	if m := postfixRemoved.FindStringSubmatch(line); m != nil {
		p.mu.Lock()
		delete(p.queueUsers, m[1])
		delete(p.queued, m[1])
		p.mu.Unlock()
		return nil
	}
	if m := postfixSmtpdSaslUser.FindStringSubmatch(line); m != nil {
		p.rememberQueue(m[1], queueEntry{
			saslUser: normalizeMailUser(m[3]),
			ip:       normalizeMailIP(m[2]),
			ts:       now,
		})
		return nil
	}
	if m := postfixPickup.FindStringSubmatch(line); m != nil {
		p.rememberQueue(m[1], queueEntry{uid: m[2], ts: now})
		return nil
	}

	if m := dovecotFailed.FindStringSubmatch(line); m != nil {
		return &model.Event{
			Ts:       now,
			Module:   "mail",
			Type:     model.TypeMailAuthFailed,
			Severity: "info",
			SourceIP: normalizeMailIP(m[2]),
			Attrs: map[string]string{
				"user":    normalizeMailUser(m[1]),
				"service": "dovecot",
			},
		}
	}

	if m := dovecotSuccess.FindStringSubmatch(line); m != nil {
		return &model.Event{
			Ts:       now,
			Module:   "mail",
			Type:     model.TypeMailAuthSuccess,
			Severity: "info",
			SourceIP: normalizeMailIP(m[2]),
			Attrs: map[string]string{
				"user":    normalizeMailUser(m[1]),
				"service": "dovecot",
			},
		}
	}

	if m := postfixSaslFailed.FindStringSubmatch(line); m != nil {
		ip := normalizeMailIP(m[2])
		if ip == "" {
			return nil
		}
		p.mu.Lock()
		recordMailTime(p.warnings, m[1]+":"+ip, now)
		p.mu.Unlock()
		attrs := map[string]string{
			"service": "postfix-smtpd",
		}
		user := ""
		if len(m) > 3 && m[3] != "" {
			user = m[3]
		} else if len(m) > 4 && m[4] != "" {
			user = m[4]
		}
		if user != "" {
			attrs["user"] = normalizeMailUser(user)
		}
		return &model.Event{
			Ts:       now,
			Module:   "mail",
			Type:     model.TypeMailAuthFailed,
			Severity: "info",
			SourceIP: ip,
			Attrs:    attrs,
		}
	}

	if m := postfixDisconnect.FindStringSubmatch(line); m != nil {
		ip := normalizeMailIP(m[2])
		key := m[1] + ":" + ip
		p.mu.Lock()
		warnedAt, warned := p.warnings[key]
		delete(p.warnings, key)
		p.mu.Unlock()
		if ip == "" || !postfixFailedAuthCount.MatchString(m[3]) ||
			(warned && now.Sub(warnedAt) >= 0 && now.Sub(warnedAt) <= 10*time.Minute) {
			return nil
		}
		return &model.Event{
			Ts:       now,
			Module:   "mail",
			Type:     model.TypeMailAuthFailed,
			Severity: "info",
			SourceIP: ip,
			Attrs: map[string]string{
				"service": "postfix-smtpd",
			},
		}
	}

	if m := postfixQueued.FindStringSubmatch(line); m != nil {
		queueID := m[1]
		sender := m[2]
		if sender == "" {
			sender = "MAILER-DAEMON"
		}

		p.mu.Lock()
		if _, ok := p.queued[queueID]; ok {
			p.mu.Unlock()
			return nil
		}
		recordMailTime(p.queued, queueID, now)
		entry, found := p.queueUsers[queueID]
		if found {
			delete(p.queueUsers, queueID)
		}
		p.mu.Unlock()

		authenticated := "false"
		var saslUser string
		var sourceIP string
		if found && entry.saslUser != "" && entry.ip != "" && now.Sub(entry.ts) >= 0 && now.Sub(entry.ts) <= 10*time.Minute {
			authenticated = "true"
			saslUser = entry.saslUser
			sourceIP = entry.ip
		}

		attrs := map[string]string{
			"queueId":       queueID,
			"sender":        sender,
			"size":          m[3],
			"recipients":    m[4],
			"authenticated": authenticated,
		}
		if authenticated == "true" {
			attrs["sasl_username"] = saslUser
		}
		if found && entry.uid != "" && now.Sub(entry.ts) >= 0 && now.Sub(entry.ts) <= 10*time.Minute {
			attrs["origin"] = "local"
			attrs["uid"] = entry.uid
		}

		return &model.Event{
			Ts:       now,
			Module:   "mail",
			Type:     model.TypeMailMessageQueue,
			Severity: "info",
			SourceIP: sourceIP,
			Attrs:    attrs,
		}
	}

	return nil
}

func (p *MailParser) rememberQueue(queueID string, entry queueEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queueUsers) >= 10000 {
		for qid, existing := range p.queueUsers {
			if entry.ts.Sub(existing.ts) > 10*time.Minute {
				delete(p.queueUsers, qid)
			}
		}
		if len(p.queueUsers) >= 10000 {
			for qid := range p.queueUsers {
				delete(p.queueUsers, qid)
				break
			}
		}
	}
	p.queueUsers[queueID] = entry
}

func normalizeMailUser(user string) string {
	return strings.ToLower(strings.TrimSpace(user))
}

func normalizeMailIP(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

func recordMailTime(entries map[string]time.Time, key string, now time.Time) {
	if len(entries) >= 10_000 {
		for id, seen := range entries {
			if now.Sub(seen) > 10*time.Minute {
				delete(entries, id)
			}
		}
		if len(entries) >= 10_000 {
			for id := range entries {
				delete(entries, id)
				break
			}
		}
	}
	entries[key] = now
}
