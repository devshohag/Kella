package detect

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// loginMismatchRestrictions reject an authenticated client that uses an
// envelope sender its SASL login does not own. Without one, a hold keyed on the
// envelope sender is bypassed by changing MAIL FROM.
var loginMismatchRestrictions = map[string]bool{
	"reject_sender_login_mismatch":               true,
	"reject_authenticated_sender_login_mismatch": true,
}

var containmentParameters = []string{
	"smtpd_sender_restrictions",
	"smtpd_relay_restrictions",
	"smtpd_recipient_restrictions",
	"smtpd_sender_login_maps",
}

func CheckPostfixSenderAccess(ctx context.Context, path string) error {
	if path != "/etc/postfix/sender_access" || !StandardPostfixActive(ctx) {
		return errors.New("sender containment requires the standard active Postfix instance")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	args := append([]string{"-c", "/etc/postfix", "-x"}, containmentParameters...)
	cmd := exec.CommandContext(ctx, "/usr/sbin/postconf", args...)
	cmd.Env = env
	output, err := cmd.Output()
	if err != nil {
		return errors.New("Postfix sender restrictions could not be verified")
	}
	services := exec.CommandContext(ctx, "/usr/sbin/postconf", "-c", "/etc/postfix", "-P")
	services.Env = env
	overrides, err := services.Output()
	if err != nil {
		return errors.New("Postfix service restrictions could not be verified")
	}
	return verifySenderContainment(string(output), string(overrides), path)
}

// verifySenderContainment checks main.cf values (postconf -x output) and every
// master.cf override (postconf -P output) so each smtpd service both applies
// the hold map first and stops authenticated clients from forging the sender.
func verifySenderContainment(mainOutput, overrideOutput, path string) error {
	main := parsePostconf(mainOutput)
	perService := map[string]map[string]string{}
	for _, line := range strings.Split(overrideOutput, "\n") {
		key, value, present := strings.Cut(line, "=")
		if !present {
			continue
		}
		service, parameter, ok := strings.Cut(strings.TrimSpace(key), "/")
		if !ok {
			continue
		}
		// master.cf keys look like "submission/inet/smtpd_sender_restrictions".
		if i := strings.LastIndex(parameter, "/"); i >= 0 {
			service, parameter = service+"/"+parameter[:i], parameter[i+1:]
		}
		if !isContainmentParameter(parameter) {
			continue
		}
		if perService[service] == nil {
			perService[service] = map[string]string{}
		}
		perService[service][parameter] = strings.TrimSpace(value)
	}
	if err := verifyEffective(main, path); err != nil {
		return err
	}
	for service, values := range perService {
		effective := map[string]string{}
		for key, value := range main {
			effective[key] = value
		}
		for key, value := range values {
			effective[key] = value
		}
		if err := verifyEffective(effective, path); err != nil {
			return errors.New("Postfix service " + service + ": " + err.Error())
		}
	}
	return nil
}

func verifyEffective(values map[string]string, path string) error {
	sender := restrictionFields(values["smtpd_sender_restrictions"])
	if len(sender) < 2 || sender[0] != "check_sender_access" || sender[1] != "hash:"+path {
		return errors.New("smtpd_sender_restrictions must start with check_sender_access hash:" + path)
	}
	if strings.TrimSpace(values["smtpd_sender_login_maps"]) == "" {
		return errors.New("smtpd_sender_login_maps must map senders to SASL logins so a held sender cannot switch MAIL FROM")
	}
	for _, parameter := range []string{"smtpd_sender_restrictions", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"} {
		for _, field := range restrictionFields(values[parameter]) {
			if field == "permit_sasl_authenticated" || field == "permit_mynetworks" {
				// An earlier permit ends this list before a later mismatch check runs.
				break
			}
			if loginMismatchRestrictions[field] {
				return nil
			}
		}
	}
	return errors.New("add reject_authenticated_sender_login_mismatch before any permit in smtpd_sender_restrictions so a held sender cannot switch MAIL FROM")
}

func parsePostconf(output string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		key, value, present := strings.Cut(line, "=")
		if present {
			values[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return values
}

func restrictionFields(value string) []string {
	return strings.Fields(strings.ReplaceAll(value, ",", " "))
}

func isContainmentParameter(parameter string) bool {
	for _, candidate := range containmentParameters {
		if parameter == candidate {
			return true
		}
	}
	return false
}
