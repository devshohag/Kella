package detect

import (
	"reflect"
	"strings"
	"testing"
)

func TestPostfixBindAddresses(t *testing.T) {
	const ipv4 = "ip.postfix.smtp_bind_v4"
	const ipv6 = "ip.postfix.smtp_bind_v6"
	for _, tt := range []struct {
		name, config string
		want         map[string]string
	}{
		{"literal", "smtp_bind_address = 192.0.2.2\nsmtp_bind_address6 = [2001:db8::5]\n",
			map[string]string{ipv4: "192.0.2.2", ipv6: "2001:db8::5"}},
		{"last definition", "smtp_bind_address = 192.0.2.2\nsmtp_bind_address = 192.0.2.3", map[string]string{ipv4: "192.0.2.3"}},
		{"ambiguous", "# smtp_bind_address = 192.0.2.2\nsmtp_bind_address = 192.0.2.3\n  trailing\nsmtp_bind_address6 = $other", map[string]string{}},
		{"wrong family", "smtp_bind_address = 2001:db8::1\nsmtp_bind_address6 = 192.0.2.2", map[string]string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := parsePostfixBindAddresses(strings.NewReader(tt.config)); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
