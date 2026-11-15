package actuators

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
)

func newTestRunner(t *testing.T, requireSigned bool, pub string) (*Runner, *[]string) {
	t.Helper()
	r, err := NewRunner(false, requireSigned, pub, []string{"10.0.0.0/8", "203.0.113.5"}, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	r.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
	}
	r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		if name == "nft" && args[0] == "-j" {
			return fmt.Sprintf(`{"nftables":[{"set":{"family":"inet","table":"kella","name":%q}}]}`, args[len(args)-1]), nil
		}
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	return r, &calls
}

func TestUnblockVerifiesAbsenceAfterDeleteFailure(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	r.FirewallStatePath = filepath.Join(t.TempDir(), "firewall.json")
	ip := "2001:db8::10"
	deleteErr := errors.New("nft delete failed")
	for _, tc := range []struct {
		name, elements string
		listErr        error
		wantOK         bool
	}{
		{"still present", `[{"elem":{"val":"2001:db8::10","expires":20}}]`, nil, false},
		{"set unreadable", "", errors.New("nft list failed"), false},
		{"already absent", `["2001:db8::11"]`, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := r.writeFirewallState(map[string]time.Time{ip: r.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			r.Exec = func(_ context.Context, _ string, args ...string) (string, error) {
				if args[0] == "delete" {
					return "", deleteErr
				}
				return fmt.Sprintf(`{"nftables":[{"set":{"family":"inet","table":"kella","name":"kella_block6","elem":%s}}]}`, tc.elements), tc.listErr
			}
			output, err := r.unblockIP(context.Background(), ip)
			if tc.wantOK && (err != nil || output != "firewall block already absent") {
				t.Fatalf("confirmed absence reported as %q, %v", output, err)
			}
			if !tc.wantOK && !errors.Is(err, deleteErr) {
				t.Fatalf("unconfirmed removal reported as %q, %v", output, err)
			}
			state, err := r.readFirewallState()
			if err != nil || len(state) != 0 {
				t.Fatalf("unblock must suppress future restoration: %v, %v", state, err)
			}
		})
	}
}

func TestBlockProtectsCurrentControlPlaneAddresses(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.cloudHost = "control.example"
	r.lookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
		if _, ok := ctx.Deadline(); !ok || network != "ip" || host != "control.example" {
			t.Fatalf("unexpected control-plane lookup: %s %s", network, host)
		}
		return []net.IP{net.ParseIP("192.0.2.21"), net.ParseIP("2001:db8::21")}, nil
	}
	for _, target := range []string{"::ffff:192.0.2.21", "2001:db8::21"} {
		if _, err := r.Execute(context.Background(), cmd(target)); !errors.Is(err, ErrAllowlisted) {
			t.Fatalf("control-plane address %s was not protected: %v", target, err)
		}
	}
	r.lookupIP = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("resolver unavailable")
	}
	if _, err := r.Execute(context.Background(), cmd("192.0.2.24")); err == nil {
		t.Fatal("block proceeded without control-plane addresses")
	}
	if len(*calls) != 0 {
		t.Fatalf("unexpected firewall mutations: %v", *calls)
	}
	r.cloudHost = "192.0.2.21"
	if _, err := r.Execute(context.Background(), cmd("192.0.2.24")); err != nil {
		t.Fatalf("IP-literal control plane should not require DNS: %v", err)
	}
}

func TestBlockCapacityUsesBothLiveSets(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	r.MaxBlockedIPs = 2
	var actions []string
	ipv6 := `{"elem":{"val":"2001:db8::3","timeout":3600,"expires":1800}}`
	r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		if args[0] != "-j" {
			actions = append(actions, args[0])
			return "", nil
		}
		set := args[len(args)-1]
		elements := `["192.0.2.3"]`
		if set == "kella_block6" {
			elements = ipv6
		}
		return fmt.Sprintf(`{"nftables":[{"metainfo":{}},{"set":{"family":"inet","table":"kella","name":%q,"elem":%s}}]}`, set, elements), nil
	}
	ctx := context.Background()
	if _, err := r.Execute(ctx, cmd("192.0.2.5")); err == nil {
		t.Fatal("block allowed at combined capacity")
	}
	ipv6 = `{}`
	if _, err := r.Execute(ctx, cmd("192.0.2.5")); err == nil {
		t.Fatal("block allowed with malformed set listing")
	}
	if len(actions) != 0 {
		t.Fatalf("unexpected mutations: %v", actions)
	}
	ipv6 = `[]`
	if _, err := r.Execute(ctx, cmd("192.0.2.5")); err != nil {
		t.Fatal(err)
	}
	if len(actions) != 1 || actions[0] != "add" {
		t.Fatalf("unexpected mutations: %v", actions)
	}
}

func cmd(ip string) model.Command {
	return model.Command{ID: "c1", Kind: "block_ip", Params: map[string]string{"ip": ip, "ttlSec": "3600"}, ExpiresAt: time.Now().Add(time.Minute)}
}

func TestBlockIPRunsNft(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	if _, err := r.Execute(context.Background(), cmd("45.148.10.92")); err != nil {
		t.Fatal(err)
	}
	want := "nft add element inet kella kella_block { 45.148.10.92 timeout 3600s }"
	if len(*calls) != 1 || (*calls)[0] != want {
		t.Fatalf("calls = %v", *calls)
	}
}

func TestRefusesAllowlistedAndLoopback(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	for _, ip := range []string{"10.1.2.3", "203.0.113.5", "127.0.0.1"} {
		if _, err := r.Execute(context.Background(), cmd(ip)); !errors.Is(err, ErrAllowlisted) {
			t.Errorf("%s: err = %v, want ErrAllowlisted", ip, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("nothing should run, got %v", *calls)
	}
}

func TestBlockIPChecksFileAndTimeout(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.AllowlistPath = filepath.Join(t.TempDir(), "allowlist")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(r.AllowlistPath, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("# local networks\n2001:db8:42::/48\n198.51.100.4 # management\n")
	for _, ip := range []string{"2001:db8:42::1", "::ffff:198.51.100.4", "::"} {
		if _, err := r.Execute(context.Background(), cmd(ip)); !errors.Is(err, ErrAllowlisted) {
			t.Errorf("expected protected address %s, got %v", ip, err)
		}
	}
	write("malformed\n")
	if _, err := r.Execute(context.Background(), cmd("2001:db8:1::1")); err == nil {
		t.Fatal("invalid allowlist should stop a block")
	}
	write("")
	for _, timeout := range []string{"0", "-1", "86400 seconds", "2147483648"} {
		command := cmd("2001:db8:1::1")
		command.Params["ttlSec"] = timeout
		if _, err := r.Execute(context.Background(), command); err == nil {
			t.Fatalf("invalid timeout %q was accepted", timeout)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("invalid commands reached nft: %v", *calls)
	}
	if _, err := r.Execute(context.Background(), cmd("2001:db8:1::1")); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[0]; got != "nft add element inet kella kella_block6 { 2001:db8:1::1 timeout 3600s }" {
		t.Fatalf("unexpected IPv6 command %q", got)
	}
}

func TestRejectsInvalidIPExpiredAndUnknown(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	if _, err := r.Execute(context.Background(), cmd("1.2.3.4; rm -rf /")); err == nil {
		t.Error("invalid ip must fail")
	}
	c := cmd("45.148.10.92")
	c.ExpiresAt = time.Now().Add(-time.Second)
	if _, err := r.Execute(context.Background(), c); !errors.Is(err, ErrExpired) {
		t.Errorf("err = %v, want ErrExpired", err)
	}
	if _, err := r.Execute(context.Background(), model.Command{Kind: "format_disk"}); !errors.Is(err, ErrUnknownKind) {
		t.Errorf("err = %v, want ErrUnknownKind", err)
	}
}

func TestSignatureRequired(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	r, calls := newTestRunner(t, true, base64.StdEncoding.EncodeToString(pub))

	c := cmd("45.148.10.92")
	r.ServerID = "11111111-1111-4111-8111-111111111111"
	c.Version = 2
	c.ServerID = r.ServerID
	c.ID = "22222222-2222-4222-8222-222222222222"
	c.ActionID = "33333333-3333-4333-8333-333333333333"
	c.ExpiresAt = c.ExpiresAt.Truncate(time.Second)
	if _, err := r.Execute(context.Background(), c); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: err = %v", err)
	}
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, CanonicalPayload(c)))
	for _, change := range []func(*model.Command){
		func(cmd *model.Command) { cmd.Version = 1 },
		func(cmd *model.Command) { cmd.ServerID = "44444444-4444-4444-8444-444444444444" },
		func(cmd *model.Command) { cmd.ActionID = "44444444-4444-4444-8444-444444444444" },
		func(cmd *model.Command) { cmd.ID = "44444444-4444-4444-8444-444444444444" },
		func(cmd *model.Command) { cmd.ExpiresAt = cmd.ExpiresAt.Add(time.Second) },
	} {
		modified := c
		change(&modified)
		if _, err := r.Execute(context.Background(), modified); err == nil {
			t.Fatal("modified command accepted")
		}
	}
	if _, err := r.Execute(context.Background(), c); err != nil {
		t.Fatalf("signed: %v", err)
	}
	c.Params["ip"] = "45.148.10.93" // tampered after signing
	if _, err := r.Execute(context.Background(), c); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("tampered: err = %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("exactly one command should run, got %v", *calls)
	}
}

func TestHoldSenderRejectsInjectionAndInvalidEmail(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	badEmails := []string{
		"victim@test.org; rm -rf /",
		"victim@test.org`whoami`",
		"victim@test.org$(id)",
		"\"victim\"@test.org",
		"victim@test.org\nroot HOLD",
		"not-an-email",
		"victim @test.org",
		"",
	}

	for _, bad := range badEmails {
		holdCmd := model.Command{
			ID:        "c_bad",
			Kind:      "hold_sender",
			Params:    map[string]string{"sender": bad},
			ExpiresAt: time.Now().Add(time.Minute),
		}
		if _, err := r.Execute(context.Background(), holdCmd); !errors.Is(err, ErrInvalidSender) {
			t.Errorf("expected ErrInvalidSender for %q, got %v", bad, err)
		}
	}
}

func TestHoldSenderIdempotencyAndNoShell(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "sender_access")

	r, calls := newTestRunner(t, false, "")
	r.SenderAccessPath = accessPath

	holdCmd := model.Command{
		ID:        "c_hold",
		Kind:      "hold_sender",
		Params:    map[string]string{"sender": "spammer@badtenant.com"},
		ExpiresAt: time.Now().Add(time.Minute),
	}

	// First execution adds sender, runs postmap, postfix reload
	res, err := r.Execute(context.Background(), holdCmd)
	if err != nil {
		t.Fatalf("first hold error: %v", err)
	}
	if res != "sender held" {
		t.Fatalf("unexpected res: %s", res)
	}
	for _, call := range *calls {
		if strings.Contains(call, "sh -c") {
			t.Errorf("sh -c must not be used, found %s", call)
		}
	}

	// Verify file content
	content, _ := os.ReadFile(accessPath)
	if !strings.Contains(string(content), "spammer@badtenant.com HOLD") {
		t.Fatalf("sender_access missing entry: %s", string(content))
	}

	// Repeating a hold confirms the live map without adding another entry.
	res2, err := r.Execute(context.Background(), holdCmd)
	if err != nil {
		t.Fatalf("second hold error: %v", err)
	}
	if res2 != "already held" {
		t.Fatalf("expected 'already held', got %s", res2)
	}
	after, err := os.ReadFile(accessPath)
	if err != nil || string(after) != string(content) {
		t.Fatalf("duplicate hold changed the map: %q, %v", after, err)
	}
}

func TestReleaseSenderWithPostqueueJson(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "sender_access")
	_ = os.WriteFile(accessPath, []byte("spammer@badtenant.com HOLD Kella managed\nother@good.com OK\n"), 0644)

	r, calls := newTestRunner(t, false, "")
	r.SenderAccessPath = accessPath
	r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		full := name + " " + strings.Join(args, " ")
		*calls = append(*calls, full)
		if name == "postqueue" && len(args) == 1 && args[0] == "-j" {
			// Mock json output with queue items
			return `{"queue_id": "4Sxyz91234z", "queue_name": "hold", "sender": "spammer@badtenant.com"}
{"queue_id": "4Sxyz95678z", "queue_name": "hold", "sender": "other@good.com"}
{"queue_id": "4Sxyz01234z", "queue_name": "deferred", "sender": "spammer@badtenant.com"}
{"queue_id": "4Sxyz99999z", "queue_name": "hold", "sender": "spammer@badtenant.com"}`, nil
		}
		return "", nil
	}

	relCmd := model.Command{
		ID:        "c_rel",
		Kind:      "release_sender",
		Params:    map[string]string{"sender": "spammer@badtenant.com"},
		ExpiresAt: time.Now().Add(time.Minute),
	}

	if _, err := r.Execute(context.Background(), relCmd); err != nil {
		t.Fatalf("releaseSender error: %v", err)
	}

	// Verify file had sender removed
	content, _ := os.ReadFile(accessPath)
	if strings.Contains(string(content), "spammer@badtenant.com") {
		t.Fatalf("spammer should be removed from file, content: %s", string(content))
	}
	if !strings.Contains(string(content), "other@good.com") {
		t.Fatalf("other sender must remain in file, content: %s", string(content))
	}

	// Verify postsuper -H was called for the matching held messages.
	hasId1 := false
	hasId2 := false
	hasBadId := false
	for _, call := range *calls {
		if strings.Contains(call, "sh -c") {
			t.Errorf("sh -c must not be used, found: %s", call)
		}
		if call == "postsuper -H 4Sxyz91234z" {
			hasId1 = true
		}
		if call == "postsuper -H 4Sxyz99999z" {
			hasId2 = true
		}
		if strings.Contains(call, "4Sxyz95678z") || strings.Contains(call, "4Sxyz01234z") {
			hasBadId = true
		}
	}

	if !hasId1 || !hasId2 {
		t.Errorf("postsuper -H not called correctly for matching IDs: %v", *calls)
	}
	if hasBadId {
		t.Errorf("postsuper -H should not be called for non-matching sender: %v", *calls)
	}
}

func TestHoldSenderRollsBackAfterReloadFailure(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	r.SenderAccessPath = filepath.Join(t.TempDir(), "sender_access")
	original := []byte("other@example.com OK\n")
	if err := os.WriteFile(r.SenderAccessPath, original, 0644); err != nil {
		t.Fatal(err)
	}
	reloads := 0
	r.Exec = func(_ context.Context, name string, _ ...string) (string, error) {
		if name == "postfix" {
			reloads++
			if reloads == 1 {
				return "", errors.New("reload failed")
			}
		}
		return "", nil
	}
	if _, err := r.holdSender(context.Background(), "target@example.com"); err == nil {
		t.Fatal("expected a reload failure")
	}
	content, err := os.ReadFile(r.SenderAccessPath)
	if err != nil || string(content) != string(original) || reloads != 2 {
		t.Fatalf("sender map was not restored: content=%q reloads=%d err=%v", content, reloads, err)
	}
}

func TestMailboxRemediationRejectsUnscopedRequests(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.ResetMailbox = func(context.Context, string) error {
		t.Fatal("wildcard mailbox reached credential adapter")
		return nil
	}
	cmd := model.Command{Kind: "reset_mailbox_password", Params: map[string]string{"sender": "*@example.com"}}
	if _, err := r.Execute(context.Background(), cmd); !errors.Is(err, ErrInvalidSender) {
		t.Fatalf("expected exact mailbox error, got %v", err)
	}
	cmd = model.Command{Kind: "delete_held_messages", Params: map[string]string{"sender": "target@example.com", "queueId": "ALL"}}
	if _, err := r.Execute(context.Background(), cmd); err == nil || len(*calls) != 0 {
		t.Fatalf("purge accepted an unscoped queue action: %v, %v", err, *calls)
	}
	r.CheckSenderAccess = func(context.Context, string) error { return nil }
	r.Exec = func(_ context.Context, name string, _ ...string) (string, error) {
		if name == "postconf" {
			return "yes\n", nil
		}
		if name != "postqueue" {
			t.Fatalf("unexpected command %q", name)
		}
		return `{"queue_id":"4fznK2064DxCSLY","queue_name":"hold","sender":"other@example.com"}`, nil
	}
	cmd.Params["queueId"] = "4fznK2064DxCSLY"
	if _, err := r.Execute(context.Background(), cmd); err == nil {
		t.Fatal("purge accepted a held message from another sender")
	}
}

func TestDovecotResetPreservesOtherAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	contents := "target@example.test:{PLAIN}old:5000:5000\nother@example.test:{PLAIN}separate:5000:5000\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	var commands []string
	reset := dovecotPasswdFileReset(path, func(_ context.Context, args ...string) error {
		commands = append(commands, strings.Join(args, " "))
		return nil
	})
	if err := reset(context.Background(), "unknown@example.test"); err == nil || len(commands) != 0 {
		t.Fatalf("missing mailbox was accepted: %v", err)
	}
	if err := reset(context.Background(), "target@example.test"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(data), "target@example.test:{SHA256}") ||
		!strings.HasSuffix(string(data), ":5000:5000\nother@example.test:{PLAIN}separate:5000:5000\n") {
		t.Fatalf("passwd-file was not updated as expected: %v", err)
	}
	if strings.Join(commands, ";") != "auth cache flush target@example.test;kick target@example.test" {
		t.Fatalf("unexpected Dovecot commands: %v", commands)
	}
}

func TestDovecotPassdbRequiresExactConfiguredFile(t *testing.T) {
	const path = "/etc/dovecot/users"
	const config = "passdb {\n  args = /etc/dovecot/users\n  driver = passwd-file\n}\n"
	if !configuredDovecotPassdb(config, path) {
		t.Fatal("literal passwd-file configuration rejected")
	}
	for _, unsupported := range []string{
		strings.Replace(config, path, "/etc/dovecot/other", 1),
		strings.Replace(config, "passwd-file", "sql", 1),
		config + config,
		config + "auth_username_format = %Ln\n",
	} {
		if configuredDovecotPassdb(unsupported, path) {
			t.Fatal("unsupported credential configuration accepted")
		}
	}
}

func TestHoldSenderConcurrent50(t *testing.T) {
	tmpDir := t.TempDir()
	accessPath := filepath.Join(tmpDir, "sender_access")

	r, _ := newTestRunner(t, false, "")
	r.SenderAccessPath = accessPath

	const n = 50
	var wg sync.WaitGroup
	wg.Add(n)

	errs := make(chan error, n)

	for i := 0; i < n; i++ {
		idx := i
		go func() {
			defer wg.Done()
			sender := fmt.Sprintf("user%d@company.com", idx)
			cmd := model.Command{
				ID:        fmt.Sprintf("cmd_%d", idx),
				Kind:      "hold_sender",
				Params:    map[string]string{"sender": sender},
				ExpiresAt: time.Now().Add(time.Minute),
			}
			_, err := r.Execute(context.Background(), cmd)
			if err != nil {
				errs <- err
			}
		}()
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent hold error: %v", err)
	}

	data, err := os.ReadFile(accessPath)
	if err != nil {
		t.Fatalf("read sender_access: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != n {
		t.Fatalf("expected %d lines, got %d: %q", n, len(lines), string(data))
	}

	seen := make(map[string]bool)
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) != 4 || strings.Join(parts[1:], " ") != managedHold {
			t.Fatalf("corrupted line %q", line)
		}
		if seen[parts[0]] {
			t.Fatalf("duplicate entry %q", parts[0])
		}
		seen[parts[0]] = true
	}

	for i := 0; i < n; i++ {
		expected := fmt.Sprintf("user%d@company.com", i)
		if !seen[expected] {
			t.Fatalf("missing sender %s", expected)
		}
	}
}

func TestReleaseSenderUpdatesMapBeforeReleasingQueue(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.SenderAccessPath = filepath.Join(t.TempDir(), "sender_access")
	if err := os.WriteFile(r.SenderAccessPath, []byte("target@example.com HOLD Kella managed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	failRelease := true
	mapAtRelease := ""
	r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "postqueue":
			return `{"queue_id":"4Sxyz91234z","queue_name":"hold","sender":"target@example.com"}`, nil
		case name == "postsuper" && args[0] == "-H":
			content, _ := os.ReadFile(r.SenderAccessPath)
			mapAtRelease = string(content)
			if failRelease {
				return "", errors.New("postsuper failed")
			}
		}
		return "", nil
	}
	if _, err := r.releaseSender(context.Background(), "target@example.com"); err == nil {
		t.Fatal("expected the queue release failure to be reported")
	}
	if strings.Contains(mapAtRelease, "target@example.com") {
		t.Fatalf("held mail was released while the sender was still held: %q", mapAtRelease)
	}
	order := strings.Join(*calls, "|")
	if strings.Index(order, "postfix reload") > strings.Index(order, "postsuper -H") {
		t.Fatalf("postfix reload must run before postsuper -H: %v", *calls)
	}

	// A retry finds the map already clean and still releases the held message.
	failRelease = false
	*calls = nil
	result, err := r.releaseSender(context.Background(), "target@example.com")
	if err != nil || !strings.Contains(result, "1 held messages released") {
		t.Fatalf("retry did not finish the release: %q, %v", result, err)
	}
}

func TestHoldSenderHoldsAlreadyQueuedMail(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.SenderAccessPath = filepath.Join(t.TempDir(), "sender_access")
	r.Exec = func(_ context.Context, name string, args ...string) (string, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		if name == "postqueue" {
			return `{"queue_id":"4Sxyz11111z","queue_name":"deferred","sender":"Target@Example.com"}
{"queue_id":"4Sxyz22222z","queue_name":"active","sender":"target@example.com"}
{"queue_id":"4Sxyz33333z","queue_name":"hold","sender":"target@example.com"}
{"queue_id":"4Sxyz44444z","queue_name":"deferred","sender":"other@example.com"}`, nil
		}
		return "", nil
	}
	result, err := r.holdSender(context.Background(), "target@example.com")
	if err != nil || result != "sender held; 2 queued messages held" {
		t.Fatalf("unexpected hold result: %q, %v", result, err)
	}
	held := []string{}
	for _, call := range *calls {
		if strings.HasPrefix(call, "postsuper -h ") {
			held = append(held, strings.TrimPrefix(call, "postsuper -h "))
		}
	}
	if strings.Join(held, ",") != "4Sxyz11111z,4Sxyz22222z" {
		t.Fatalf("unexpected queued messages held: %v", held)
	}
}

func TestReleaseSenderWorksWhenContainmentIsNoLongerEnforceable(t *testing.T) {
	r, _ := newTestRunner(t, false, "")
	r.SenderAccessPath = filepath.Join(t.TempDir(), "sender_access")
	if err := os.WriteFile(r.SenderAccessPath, []byte("target@example.com HOLD Kella managed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	r.CheckSenderAccess = func(context.Context, string) error { return errors.New("login mismatch check missing") }
	if _, err := r.holdSender(context.Background(), "new@example.com"); err == nil {
		t.Fatal("hold must fail closed when containment cannot be enforced")
	}
	if _, err := r.releaseSender(context.Background(), "target@example.com"); err != nil {
		t.Fatalf("release must not depend on containment checks: %v", err)
	}
	content, _ := os.ReadFile(r.SenderAccessPath)
	if strings.Contains(string(content), "target@example.com") {
		t.Fatalf("sender still held: %q", content)
	}
}

func TestDoveadmKickWithoutSessionsSucceeds(t *testing.T) {
	noUsers := exec.Command("sh", "-c", "exit 68").Run()
	otherFailure := exec.Command("sh", "-c", "exit 75").Run()
	if !doveadmSucceeded([]string{"kick", "a@example.test"}, noUsers) {
		t.Fatal("kick with no open sessions must count as revoked")
	}
	if doveadmSucceeded([]string{"auth", "cache", "flush", "a@example.test"}, noUsers) {
		t.Fatal("exit 68 only means success for kick")
	}
	if doveadmSucceeded([]string{"kick", "a@example.test"}, otherFailure) {
		t.Fatal("other kick failures must be reported")
	}
}
