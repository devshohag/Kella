package parsers

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ParseWebAccess reads the common fields of Nginx and Apache combined access logs.
var accessLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]+)\] "[A-Z]+ ([^\s"\\]+) HTTP/[0-9.]+" ([1-5][0-9][0-9]) [0-9-]+(?: "[^"]*" "[^"]*")?(?: country=([A-Z]{2}|-) browser=([01]|-))?\s*$`)

type WebRequest struct {
	IP      netip.Addr
	Path    string
	Status  int
	At      time.Time
	Country string
	Browser string
}

func ParseWebAccess(line string) (WebRequest, bool) {
	match := accessLine.FindStringSubmatch(line)
	if match == nil {
		return WebRequest{}, false
	}
	ip, err := netip.ParseAddr(match[1])
	if err != nil || ip.Zone() != "" {
		return WebRequest{}, false
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", match[2])
	if err != nil {
		return WebRequest{}, false
	}
	path, _, _ := strings.Cut(match[3], "?")
	path, _, _ = strings.Cut(path, "#")
	// Keep only fixed feature buckets. Arbitrary URL segments can contain credentials or personal data.
	switch path {
	case "/wp-login.php", "/xmlrpc.php", "/login", "/cart", "/checkout":
	default:
		if strings.HasPrefix(path, "/login/") {
			path = "/login"
		} else if strings.HasPrefix(path, "/checkout/") {
			path = "/checkout"
		} else {
			path = "other"
		}
	}
	status, _ := strconv.Atoi(match[4])
	return WebRequest{IP: ip.Unmap(), Path: path, Status: status, At: at, Country: match[5], Browser: match[6]}, true
}
