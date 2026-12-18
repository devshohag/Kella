package collect

import "testing"

func TestParseDnfCount(t *testing.T) {
	checkUpdate := "Last metadata expiration check: 0:12:34 ago on Fri 18 Dec 2026.\n" +
		"kernel.x86_64    5.14.0-427.el9    baseos\n" +
		"openssl.x86_64   3.0.7-28.el9      baseos\n" +
		"\nObsoleting Packages\noldpkg.x86_64    1.0-1.el9         baseos\n"
	if got := parseDnfCount(checkUpdate); got != 2 {
		t.Errorf("check-update count = %d, want 2", got)
	}
	security := "ALSA-2026:1234 Important/Sec. openssl-3.0.7-28.el9.x86_64\n" +
		"ALSA-2026:1235 Moderate/Sec.  kernel-5.14.0-427.el9.x86_64\n"
	if got := parseDnfCount(security); got != 2 {
		t.Errorf("security count = %d, want 2", got)
	}
	if got := parseDnfCount(""); got != 0 {
		t.Errorf("empty count = %d, want 0", got)
	}
}

func TestParseZypperCount(t *testing.T) {
	updates := "Loading repository data...\nReading installed packages...\n\nS | Repository | Name | Current Version | Available Version | Arch\n--+------------+------+-----------------+-------------------+-------\nv | Main Update Repository | openssl | 3.1.4 | 3.1.5 | x86_64\nv | Main Update Repository | curl | 8.6.0 | 8.7.1 | x86_64\n"
	if got := parseZypperCount(updates); got != 2 {
		t.Errorf("updates = %d, want 2", got)
	}
	patches := "Repository | Name | Category | Severity | Interactive | Status | Summary\n-----------+------+----------+----------+-------------+--------+--------\nMain Update Repository | openSUSE-2026-1 | security | important | --- | needed | Security update for openssl\nMain Update Repository | openSUSE-2026-2 | security | moderate | --- | needed | Security update for curl\nMain Update Repository | openSUSE-2026-3 | security | low | --- | not needed | Already applied\n"
	if got := parseZypperPatchCount(patches); got != 2 {
		t.Errorf("patches = %d, want 2", got)
	}
	if got := parseZypperCount(""); got != 0 {
		t.Errorf("empty = %d, want 0", got)
	}
}
