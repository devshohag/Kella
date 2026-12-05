// Package mailfilter implements Kella's provider-neutral mail filter contract.
package mailfilter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/devshohag/kella/agent/internal/model"
)

const Health = "mail.filter_health"
const Verdict = "mail.filter_verdict"

var identity = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}$`)
var decimal = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)

type Client struct {
	base    string
	adapter string
	token   string
	http    *http.Client
}

type Status struct {
	Schema          int      `json:"schema"`
	Adapter         string   `json:"adapter"`
	Status          string   `json:"status"`
	Capabilities    []string `json:"capabilities"`
	PolicyVersion   string   `json:"policyVersion"`
	SpamThreshold   float64  `json:"spamThreshold"`
	RejectThreshold float64  `json:"rejectThreshold"`
}

type Page struct {
	Schema     int           `json:"schema"`
	NextCursor string        `json:"nextCursor"`
	Events     []model.Event `json:"events"`
}

func ValidEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && ip != nil && ip.IsLoopback()
}

func New(endpoint, adapter, token string) (*Client, error) {
	if !ValidEndpoint(endpoint) || !identity.MatchString(adapter) || len(token) < 16 ||
		strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("mail filter endpoint, adapter identity or token is invalid")
	}
	return &Client{base: strings.TrimSuffix(endpoint, "/"), adapter: adapter, token: token,
		http: &http.Client{Timeout: 15 * time.Second,
			Transport:     &http.Transport{MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) request(ctx context.Context, method, path string, body any, revision, operation string, result any) error {
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	if revision != "" {
		req.Header.Set("If-Match", "\""+revision+"\"")
		req.Header.Set("Idempotency-Key", operation)
	}
	response, err := c.http.Do(req)
	if err != nil {
		return errors.New("mail filter connection failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("mail filter returned HTTP %d", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20+1))
	if err != nil || len(raw) > 2<<20 {
		return errors.New("mail filter response exceeded its size budget")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return errors.New("mail filter returned an invalid contract")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("mail filter returned trailing data")
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (map[string]string, error) {
	var status Status
	if err := c.request(ctx, "GET", "/v1/kella/status", nil, "", "", &status); err != nil {
		return nil, err
	}
	attrs := map[string]string{"schema": "1", "adapter": c.adapter, "status": status.Status,
		"capabilities": strings.Join(status.Capabilities, ",")}
	if status.PolicyVersion != "" {
		attrs["policyVersion"] = status.PolicyVersion
		attrs["spamThreshold"] = strconv.FormatFloat(status.SpamThreshold, 'g', -1, 64)
		attrs["rejectThreshold"] = strconv.FormatFloat(status.RejectThreshold, 'g', -1, 64)
	}
	if status.Schema != 1 || status.Adapter != c.adapter || !Valid(Health, attrs) {
		return nil, errors.New("mail filter status is incompatible")
	}
	return attrs, nil
}

func (c *Client) Events(ctx context.Context, cursor string) (*Page, error) {
	var page Page
	if err := c.request(ctx, "GET", "/v1/kella/events?cursor="+url.QueryEscape(cursor)+"&limit=100", nil, "", "", &page); err != nil {
		return nil, err
	}
	if page.Schema != 1 || len(page.Events) > 100 || len(page.NextCursor) > 256 ||
		strings.IndexFunc(page.NextCursor, unicode.IsControl) >= 0 || len(page.Events) > 0 && page.NextCursor == cursor {
		return nil, errors.New("invalid mail filter pagination")
	}
	now := time.Now()
	for _, e := range page.Events {
		if !identity.MatchString(e.ID) || e.Ts.Before(now.Add(-30*24*time.Hour)) || e.Ts.After(now.Add(time.Minute)) ||
			e.Type != Verdict || e.Module != "mail" || e.SourceIP != "" ||
			e.Attrs["adapter"] != c.adapter || !Valid(e.Type, e.Attrs) {
			return nil, errors.New("invalid mail filter event")
		}
	}
	return &page, nil
}

func number(raw string) (float64, bool) {
	n, err := strconv.ParseFloat(raw, 64)
	return n, decimal.MatchString(raw) && err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}

// The ingestion contract uses .NET string lengths (UTF-16 code units).
func textWithin(raw string, limit int) bool {
	if !utf8.ValidString(raw) {
		return false
	}
	length := 0
	for _, r := range raw {
		length++
		if r > 0xffff {
			length++
		}
		if length > limit {
			return false
		}
	}
	return true
}

func oneOf(raw string, values ...string) bool {
	for _, value := range values {
		if raw == value {
			return true
		}
	}
	return false
}

func mailbox(raw string) bool {
	parsed, err := mail.ParseAddress(raw)
	return len(raw) > 2 && textWithin(raw, 254) && err == nil && parsed.Address == raw
}

func Valid(kind string, attrs map[string]string) bool {
	if attrs["schema"] != "1" || !identity.MatchString(attrs["adapter"]) {
		return false
	}
	allowed := "schema adapter "
	if kind == Health {
		allowed += "status capabilities policyVersion spamThreshold rejectThreshold"
		if attrs["status"] != "available" && attrs["status"] != "unavailable" && attrs["status"] != "degraded" {
			return false
		}
		for _, capability := range strings.Split(attrs["capabilities"], ",") {
			if capability != "" && !oneOf(capability, "verdicts", "quarantine", "release", "policy", "attachments", "urls", "bayes") {
				return false
			}
		}
		if _, versioned := attrs["policyVersion"]; versioned {
			spam, s := number(attrs["spamThreshold"])
			reject, r := number(attrs["rejectThreshold"])
			if !identity.MatchString(attrs["policyVersion"]) || !s || !r || spam < 0 || reject <= spam || reject > 100 {
				return false
			}
		}
	} else if kind == Verdict {
		allowed += "messageId recipient sender subject direction verdict category score reasons revision state"
		score, ok := number(attrs["score"])
		if !identity.MatchString(attrs["messageId"]) || !identity.MatchString(attrs["revision"]) ||
			!mailbox(attrs["recipient"]) || attrs["sender"] != "" && !mailbox(attrs["sender"]) ||
			!textWithin(attrs["subject"], 200) || !ok || score < -1000 || score > 1000 ||
			!oneOf(attrs["direction"], "incoming", "outgoing") ||
			!oneOf(attrs["verdict"], "delivered", "spam", "quarantined", "rejected") ||
			!oneOf(attrs["category"], "clean", "spam", "phishing", "malware") ||
			!oneOf(attrs["state"], "held", "released", "deleted", "none") ||
			attrs["state"] == "held" && attrs["verdict"] != "quarantined" {
			return false
		}
		var reasons []struct {
			Code        string   `json:"code"`
			Score       *float64 `json:"score"`
			Description *string  `json:"description"`
		}
		d := json.NewDecoder(strings.NewReader(attrs["reasons"]))
		d.DisallowUnknownFields()
		if d.Decode(&reasons) != nil || reasons == nil || len(reasons) > 20 || d.Decode(new(any)) != io.EOF {
			return false
		}
		for _, r := range reasons {
			if !identity.MatchString(r.Code) || r.Score == nil || r.Description == nil ||
				math.IsNaN(*r.Score) || math.IsInf(*r.Score, 0) ||
				*r.Score < -1000 || *r.Score > 1000 || !textWithin(*r.Description, 160) ||
				strings.IndexFunc(*r.Description, unicode.IsControl) >= 0 {
				return false
			}
		}
	} else {
		return false
	}
	for key, value := range attrs {
		if !oneOf(key, strings.Fields(allowed)...) || !textWithin(value, 4096) ||
			strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

// Execute reconfirms provider state, pins its revision, and uses a stable action identity.
func (c *Client) Execute(ctx context.Context, command model.Command) (string, error) {
	p := command.Params
	if !identity.MatchString(p["adapter"]) || p["adapter"] != c.adapter {
		return "", errors.New("mail filter adapter mismatch")
	}
	status, err := c.Status(ctx)
	if err != nil || status["status"] != "available" {
		return "", errors.New("mail filter is unavailable")
	}
	revision := p["expectedVersion"]
	if command.Kind == "release_filter_message" {
		if len(p) != 5 || !identity.MatchString(p["messageId"]) || !identity.MatchString(p["revision"]) ||
			!mailbox(p["recipient"]) || !strings.Contains(","+status["capabilities"]+",", ",release,") ||
			!strings.Contains(","+status["capabilities"]+",", ",quarantine,") {
			return "", errors.New("mail quarantine release is unsupported")
		}
		var record map[string]string
		if err := c.request(ctx, "GET", "/v1/kella/messages/"+url.PathEscape(p["messageId"])+"?recipient="+url.QueryEscape(p["recipient"]),
			nil, "", "", &record); err != nil {
			return "", err
		}
		if !Valid(Verdict, record) || record["adapter"] != c.adapter || record["messageId"] != p["messageId"] ||
			record["recipient"] != p["recipient"] || record["state"] != "held" || record["revision"] != p["revision"] {
			return "", errors.New("quarantine record changed")
		}
		revision = p["revision"]
	} else if command.Kind == "update_filter_policy" {
		spam, s := number(p["spamThreshold"])
		reject, r := number(p["rejectThreshold"])
		if len(p) != 5 || !identity.MatchString(revision) || status["policyVersion"] != revision ||
			!strings.Contains(","+status["capabilities"]+",", ",policy,") || !s || !r || spam < 0 || reject <= spam || reject > 100 {
			return "", errors.New("mail filter policy changed or unsupported")
		}
	} else {
		return "", errors.New("unsupported mail filter operation")
	}
	var result struct {
		Schema    int    `json:"schema"`
		CommandID string `json:"commandId"`
		Applied   bool   `json:"applied"`
	}
	if err := c.request(ctx, "POST", "/v1/kella/commands", map[string]any{
		"schema": 1, "id": command.ActionID, "kind": command.Kind, "params": p,
	}, revision, command.ActionID, &result); err != nil {
		return "", err
	}
	if result.Schema != 1 || result.CommandID != command.ActionID || !result.Applied {
		return "", errors.New("mail filter did not confirm the operation")
	}
	return "mail filter confirmed operation " + command.ActionID, nil
}
