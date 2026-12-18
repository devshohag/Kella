package collect

import "testing"

func TestParseDpkgVersions(t *testing.T) {
	got := parseDpkgVersions("nginx 1.24.0-2ubuntu7\nopenssh-server 1:9.6p1-3ubuntu13\nlibssl3:amd64 3.0.13-0ubuntu3\nbroken-line\n")
	if got["nginx"] != "1.24.0-2ubuntu7" {
		t.Fatalf("nginx = %q", got["nginx"])
	}
	if got["openssh-server"] != "9.6p1-3ubuntu13" {
		t.Fatalf("epoch not stripped: %q", got["openssh-server"])
	}
	if got["libssl3"] != "3.0.13-0ubuntu3" {
		t.Fatalf("arch suffix not stripped: %q", got["libssl3"])
	}
}

func TestParseRpmVersions(t *testing.T) {
	got := parseRpmVersions("httpd 2.4.62-1.el9\nopenssl-libs 3.0.7-28.el9\nhttpd 9.9.9-1.el9\n")
	if got["httpd"] != "2.4.62-1.el9" {
		t.Fatalf("first wins expected, got %q", got["httpd"])
	}
	if got["openssl-libs"] != "3.0.7-28.el9" {
		t.Fatalf("openssl-libs = %q", got["openssl-libs"])
	}
}
