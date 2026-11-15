package agent

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/parsers"
)

func TestWebMinuteRollupFromCapturedNginxAndApacheLogs(t *testing.T) {
	// First two lines came from Nginx 1.28, last two from Apache 2.4.
	log, err := os.Open("../parsers/testdata/web-services.log")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	lines := bufio.NewScanner(log)
	summary := newWebMinute()
	bucket := time.Date(2026, 11, 15, 5, 53, 0, 0, time.UTC)
	for lines.Scan() {
		req, ok := parsers.ParseWebAccess(lines.Text())
		if !ok || !req.At.UTC().Truncate(time.Minute).Equal(bucket) {
			t.Fatal("captured request did not match the expected minute")
		}
		summary.add(req)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	event := summary.event("shop.example.test", bucket)
	for key, want := range map[string]string{"rpm": "4", "status5xx": "1", "uniqueIps": "1",
		"uniqueNetworks": "1", "loginRequests": "1", "checkoutRequests": "2", "invalidLines": "0"} {
		if got := event.Attrs[key]; got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
	wire, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), "fixture-secret") || strings.Contains(string(wire), "127.0.0.1") {
		t.Fatal("rollup leaked request-level data")
	}
}
