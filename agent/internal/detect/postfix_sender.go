package detect

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

func CheckPostfixSenderAccess(ctx context.Context, path string) error {
	if path != "/etc/postfix/sender_access" || !StandardPostfixActive(ctx) {
		return errors.New("sender containment requires the standard active Postfix instance")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/postconf", "-c", "/etc/postfix", "-x", "-h", "smtpd_sender_restrictions")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	output, err := cmd.Output()
	if err != nil {
		return errors.New("Postfix sender restrictions could not be verified")
	}
	fields := strings.Fields(strings.ReplaceAll(string(output), ",", " "))
	if len(fields) < 2 || fields[0] != "check_sender_access" || fields[1] != "hash:"+path {
		return errors.New("Postfix sender restrictions must start with the configured hash access map")
	}
	services := exec.CommandContext(ctx, "/usr/sbin/postconf", "-c", "/etc/postfix", "-P")
	services.Env = cmd.Env
	overrides, err := services.Output()
	if err != nil {
		return errors.New("Postfix service restrictions could not be verified")
	}
	for _, line := range strings.Split(string(overrides), "\n") {
		key, value, present := strings.Cut(line, "=")
		if !present || !strings.HasSuffix(strings.TrimSpace(key), "/smtpd_sender_restrictions") {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(value, ",", " "))
		if len(fields) < 2 || fields[0] != "check_sender_access" || fields[1] != "hash:"+path {
			return errors.New("a Postfix service overrides sender restrictions without the configured hash map")
		}
	}
	return nil
}
