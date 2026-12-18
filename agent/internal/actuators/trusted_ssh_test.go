package actuators

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestTrustedSSHIPIsNeverBlockedAndExpiresAfter30Days(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	r.TrustedSSHPath = filepath.Join(t.TempDir(), "trusted-ssh-ips.json")
	if err := RecordTrustedSSHIP(r.TrustedSSHPath, "::ffff:45.148.10.92", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	command := cmd("45.148.10.92")
	command.ExpiresAt = now.Add(time.Minute)
	if _, err := r.Execute(context.Background(), command); !errors.Is(err, ErrAllowlisted) {
		t.Fatalf("trusted SSH IP block err = %v", err)
	}
	now = now.Add(31 * 24 * time.Hour)
	command = cmd("45.148.10.92")
	command.ExpiresAt = now.Add(time.Minute)
	if _, err := r.Execute(context.Background(), command); err != nil {
		t.Fatalf("expired trusted SSH entry still blocks protection: %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("calls = %v", *calls)
	}
}

func TestOwnAndPrivateAddressesAreNeverBlocked(t *testing.T) {
	r, calls := newTestRunner(t, false, "")
	r.interfaceAddresses = []net.Addr{&net.IPNet{IP: net.ParseIP("45.148.10.92"), Mask: net.CIDRMask(24, 32)}}
	for _, ip := range []string{"45.148.10.92", "192.168.1.5", "100.64.1.5", "169.254.1.5", "fd00::5", "224.0.0.1"} {
		if _, err := r.Execute(context.Background(), cmd(ip)); !errors.Is(err, ErrAllowlisted) {
			t.Errorf("%s err = %v, want ErrAllowlisted", ip, err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("protected addresses reached nft: %v", *calls)
	}
}
