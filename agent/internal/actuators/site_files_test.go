package actuators

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestSiteFileRoundTripRejectsReplacementAndExistingDestination(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("quarantine supports administrator-owned files")
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	siteFile := pinnedPath(dir, "site.txt")
	heldFile := pinnedPath(dir, "quarantine")
	data := []byte("safe fixture")
	if err := os.WriteFile(siteFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	hash := hex.EncodeToString(digest[:])
	confirm := func(_ *os.File) bool { return true }
	if _, err := moveVerifiedFile(siteFile, heldFile, "wrong", dir, dir, confirm); err == nil {
		t.Fatal("replacement content was accepted")
	}
	if _, err := moveVerifiedFile(siteFile, heldFile, hash, dir, dir, confirm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siteFile, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := moveVerifiedFile(heldFile, siteFile, hash, dir, dir, nil); err == nil {
		t.Fatal("restore overwrote a replacement file")
	}
	if err := os.Remove(siteFile); err != nil {
		t.Fatal(err)
	}
	if _, err := moveVerifiedFile(heldFile, siteFile, hash, dir, dir, nil); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(siteFile)
	if err != nil || string(restored) != string(data) {
		t.Fatalf("unexpected restored file: %q, %v", restored, err)
	}
}
