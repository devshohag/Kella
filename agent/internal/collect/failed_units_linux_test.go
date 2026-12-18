package collect

import "testing"

func TestParseFailedUnits(t *testing.T) {
	out := "nginx.service loaded failed failed A high performance web server\n" +
		"● redis.service loaded failed failed Redis\n" +
		"backup.timer loaded failed failed Backup\n" +
		"0 loaded units listed.\n"
	got := ParseFailedUnits(out)
	// The bullet-prefixed line's first field is the bullet; unit is second.
	// systemctl --plain does not print bullets, so only clean lines count.
	if len(got) != 2 || got[0] != "nginx.service" || got[1] != "backup.timer" {
		t.Fatalf("got %v", got)
	}
	if got := ParseFailedUnits(""); len(got) != 0 {
		t.Fatalf("empty: %v", got)
	}
}
