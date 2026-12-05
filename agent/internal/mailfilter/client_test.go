package mailfilter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

func record() map[string]string {
	return map[string]string{"schema": "1", "adapter": "fixture", "messageId": "q-123", "recipient": "alice@example.test",
		"sender": "billing@vendor.test", "direction": "incoming", "subject": "Invoice", "verdict": "quarantined",
		"category": "phishing", "score": "9", "reasons": `[{"code":"URL_REPUTATION","score":9,"description":"Known phishing domain"}]`,
		"revision": "r1", "state": "held"}
}

func TestContractRejectsPrivateOrMalformedEvidence(t *testing.T) {
	if !Valid(Verdict, record()) {
		t.Fatal("valid metadata rejected")
	}
	for _, change := range []struct{ key, value string }{
		{"body", "private mail"}, {"rawMime", "contents"}, {"recipient", "display <a@test.example>"},
		{"score", "NaN"}, {"score", "Inf"}, {"state", "unknown"}, {"revision", "../bad"},
		{"direction", "incoming outgoing"}, {"verdict", "spam quarantined"}, {"category", "spam phishing"},
		{"state", "released deleted"}, {"score", "0x1p2"}, {"schema adapter", "bad key"},
		{"reasons", "null"}, {"reasons", `[{"code":"x","score":1,"description":"fine","url":"private"}]`},
		{"reasons", `[{"code":"x","description":"missing score"}]`}, {"reasons", `[{"code":"x","score":1}]`},
	} {
		row := record()
		row[change.key] = change.value
		if Valid(Verdict, row) {
			t.Errorf("accepted %s", change.key)
		}
	}
	for _, endpoint := range []string{"http://10.0.0.1:80", "http://localhost:80", "https://user:password@example.test", "https://example.test?token=private"} {
		if ValidEndpoint(endpoint) {
			t.Errorf("unsafe endpoint %s", endpoint)
		}
	}
}

func TestMetadataLengthsMatchUTF16IngestionLimits(t *testing.T) {
	for _, test := range []struct {
		name, value string
		accepted    bool
	}{
		{"bmp boundary", strings.Repeat("ক", 200), true},
		{"emoji boundary", strings.Repeat("😀", 100), true},
		{"emoji overflow", strings.Repeat("😀", 101), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			row := record()
			row["subject"] = test.value
			if Valid(Verdict, row) != test.accepted {
				t.Fatal("subject length disagrees with ingestion")
			}
		})
	}
	for _, count := range []int{80, 81} {
		row := record()
		encoded, _ := json.Marshal([]map[string]any{{"code": "unicode", "score": 1, "description": strings.Repeat("😀", count)}})
		row["reasons"] = string(encoded)
		if Valid(Verdict, row) != (count == 80) {
			t.Fatal("reason length disagrees with ingestion")
		}
	}
}

func TestGenericProviderReadsAndRevisionPinnedControls(t *testing.T) {
	applied := 0
	revision := "r1"
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-secret-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/kella/status":
			json.NewEncoder(w).Encode(Status{Schema: 1, Adapter: "fixture", Status: "available",
				Capabilities: []string{"verdicts", "quarantine", "release", "policy"}, PolicyVersion: "p1", SpamThreshold: 5, RejectThreshold: 12})
		case "/v1/kella/events":
			if r.URL.Query().Get("cursor") != "old+cursor" {
				t.Error("cursor was not encoded")
			}
			json.NewEncoder(w).Encode(Page{Schema: 1, NextCursor: "next", Events: []model.Event{{
				ID: "e1", Ts: time.Now().UTC(), Type: Verdict, Module: "mail", Attrs: record(),
			}}})
		case "/v1/kella/messages/q-123":
			if r.URL.Query().Get("recipient") != "alice@example.test" {
				t.Error("recipient missing")
			}
			row := record()
			row["revision"] = revision
			json.NewEncoder(w).Encode(row)
		case "/v1/kella/commands":
			if r.Header.Get("Idempotency-Key") != "operation-1" || r.Header.Get("If-Match") == "" {
				t.Error("idempotency or revision missing")
			}
			applied++
			json.NewEncoder(w).Encode(map[string]any{"schema": 1, "commandId": "operation-1", "applied": true})
		default:
			w.WriteHeader(404)
		}
	}))
	defer provider.Close()
	client, err := New(provider.URL, "fixture", "fixture-secret-token")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx := context.Background()
	if _, err := client.Status(ctx); err != nil {
		t.Fatal(err)
	}
	if page, err := client.Events(ctx, "old+cursor"); err != nil || len(page.Events) != 1 {
		t.Fatalf("events: %v", err)
	}
	command := model.Command{ActionID: "operation-1", Kind: "release_filter_message", Params: map[string]string{
		"adapter": "fixture", "messageId": "q-123", "recipient": "alice@example.test", "revision": "r1", "evidenceId": "evidence",
	}}
	if _, err := client.Execute(ctx, command); err != nil || applied != 1 {
		t.Fatalf("release: %v", err)
	}
	revision = "r2"
	if _, err := client.Execute(ctx, command); err == nil || applied != 1 {
		t.Fatal("changed quarantine revision was released")
	}
	command.Kind = "update_filter_policy"
	command.Params = map[string]string{"adapter": "fixture", "evidenceId": "evidence", "expectedVersion": "p1",
		"spamThreshold": "6", "rejectThreshold": "13"}
	if _, err := client.Execute(ctx, command); err != nil || applied != 2 {
		t.Fatalf("policy: %v", err)
	}
	command.Params["expectedVersion"] = "obsolete"
	if _, err := client.Execute(ctx, command); err == nil || applied != 2 {
		t.Fatal("obsolete policy was accepted")
	}
}

func TestProviderRedirectAndUnknownPayloadAreRejected(t *testing.T) {
	for _, response := range []string{`{"schema":1,"adapter":"fixture","status":"available","rawBody":"private"}`, strings.Repeat("x", 2<<20+1)} {
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(response)) }))
		client, _ := New(provider.URL, "fixture", "fixture-secret-token")
		if _, err := client.Status(context.Background()); err == nil {
			t.Fatal("invalid provider payload accepted")
		}
		client.Close()
		provider.Close()
	}
	destinationHit := false
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationHit = true }))
	defer destination.Close()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, 302) }))
	defer provider.Close()
	client, _ := New(provider.URL, "fixture", "fixture-secret-token")
	defer client.Close()
	if _, err := client.Status(context.Background()); err == nil || destinationHit {
		t.Fatal("redirect forwarded the adapter credential")
	}
}
