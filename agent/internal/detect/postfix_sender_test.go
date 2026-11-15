package detect

import (
	"strings"
	"testing"
)

const senderMap = "/etc/postfix/sender_access"

func TestVerifySenderContainment(t *testing.T) {
	secure := "smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/sender_access, reject_authenticated_sender_login_mismatch, permit_sasl_authenticated\n" +
		"smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination\n" +
		"smtpd_recipient_restrictions =\n" +
		"smtpd_sender_login_maps = hash:/etc/postfix/sender_login\n"
	cases := []struct {
		name, main, overrides, wantErr string
	}{
		{name: "secure", main: secure},
		{name: "mismatch in recipient restrictions", main: "smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/sender_access\n" +
			"smtpd_recipient_restrictions = reject_sender_login_mismatch, permit_sasl_authenticated, reject\n" +
			"smtpd_sender_login_maps = hash:/etc/postfix/sender_login\n"},
		{name: "hold map not first", main: strings.Replace(secure, "check_sender_access hash:/etc/postfix/sender_access, ", "", 1),
			wantErr: "must start with check_sender_access"},
		{name: "no login map", main: strings.Replace(secure, "hash:/etc/postfix/sender_login", "", 1),
			wantErr: "smtpd_sender_login_maps"},
		{name: "no mismatch check", main: strings.Replace(secure, "reject_authenticated_sender_login_mismatch, ", "", 1),
			wantErr: "reject_authenticated_sender_login_mismatch"},
		{name: "mismatch after permit", main: strings.Replace(secure,
			"reject_authenticated_sender_login_mismatch, permit_sasl_authenticated", "permit_sasl_authenticated, reject_authenticated_sender_login_mismatch", 1),
			wantErr: "reject_authenticated_sender_login_mismatch"},
		{name: "submission override drops mismatch", main: secure,
			overrides: "submission/inet/smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/sender_access, permit_sasl_authenticated\n" +
				"submission/inet/syslog_name = postfix/submission\n",
			wantErr: "Postfix service submission/inet"},
		{name: "submission override keeps mismatch", main: secure,
			overrides: "submission/inet/smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/sender_access, reject_sender_login_mismatch, permit_sasl_authenticated\n"},
		{name: "override clears login map", main: secure,
			overrides: "smtps/inet/smtpd_sender_login_maps =\n", wantErr: "Postfix service smtps/inet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := verifySenderContainment(tc.main, tc.overrides, senderMap)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
