package detect

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

// Read explicit literal main.cf settings as configuration evidence only.
func postfixBindAddresses(path string, facts map[string]string) {
	file, _ := openRegularProbeFile(path)
	if file == nil {
		return
	}
	defer file.Close()
	const limit = 512 * 1024
	bounded := &io.LimitedReader{R: file, N: limit + 1}
	addresses := parsePostfixBindAddresses(bounded)
	if bounded.N == 0 {
		return
	}
	for key, value := range addresses {
		facts[key] = value
	}
}

func parsePostfixBindAddresses(input io.Reader) map[string]string {
	scanner := bufio.NewScanner(input)
	values := map[string]string{}
	var key, value string
	save := func() {
		if key == "smtp_bind_address" || key == "smtp_bind_address6" {
			values[key] = strings.TrimSpace(value)
		}
	}
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if key == "smtp_bind_address" || key == "smtp_bind_address6" {
				value = "invalid continued value"
			}
			continue
		}
		save()
		key, value, _ = strings.Cut(trimmed, "=")
		key = strings.TrimSpace(key)
	}
	if scanner.Err() != nil {
		return nil
	}
	save()
	result := map[string]string{}
	for key, raw := range values {
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			raw = raw[1 : len(raw)-1]
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.Is4In6() {
			continue
		}
		if key == "smtp_bind_address" && ip.Is4() {
			result["ip.postfix.smtp_bind_v4"] = ip.String()
		}
		if key == "smtp_bind_address6" && ip.Is6() {
			result["ip.postfix.smtp_bind_v6"] = ip.String()
		}
	}
	return result
}
