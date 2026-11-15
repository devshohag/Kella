#!/bin/sh
# Supported Kella Mail Guard configuration (docs/SPEC.md §8.5): SASL through Dovecot,
# a leading sender hold map, sender ownership enforcement and long queue IDs.
set -eu
postconf -e \
  'myhostname = mail.fixture.test' \
  'mydestination = localhost' \
  'inet_interfaces = loopback-only' \
  'inet_protocols = ipv4' \
  'maillog_file = /var/log/mail.log' \
  'relayhost = [192.0.2.1]:25' \
  'smtp_connect_timeout = 1s' \
  'enable_long_queue_ids = yes' \
  'smtpd_sasl_auth_enable = yes' \
  'smtpd_sasl_type = dovecot' \
  'smtpd_sasl_path = private/auth' \
  'smtpd_tls_security_level = none' \
  'smtpd_sender_login_maps = hash:/etc/postfix/sender_login' \
  'smtpd_sender_restrictions = check_sender_access hash:/etc/postfix/sender_access, reject_authenticated_sender_login_mismatch, permit_sasl_authenticated' \
  'smtpd_relay_restrictions = permit_sasl_authenticated, reject_unauth_destination'
cat > /etc/postfix/sender_login <<'MAP'
alice@tenant-a.test alice@tenant-a.test
bob@tenant-b.test bob@tenant-b.test
MAP
: > /etc/postfix/sender_access
postmap /etc/postfix/sender_login /etc/postfix/sender_access

sed -i 's/^!include auth-system.conf.ext/#&/' /etc/dovecot/conf.d/10-auth.conf
cat > /etc/dovecot/local.conf <<'CONF'
protocols = imap
listen = 127.0.0.1
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain login
log_path = /var/log/mail.log
passdb {
  driver = passwd-file
  args = /etc/dovecot/users
}
userdb {
  driver = static
  args = uid=mail gid=mail home=/var/mail/%d/%n
}
# Dovecot only provides SASL to Postfix here; no IMAP port is opened on the host.
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 0
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
CONF
alice=$(doveadm pw -s SHA512-CRYPT -p alice-fixture-password)
bob=$(doveadm pw -s SHA512-CRYPT -p bob-fixture-password)
printf 'alice@tenant-a.test:%s::::::\nbob@tenant-b.test:%s::::::\n' "$alice" "$bob" > /etc/dovecot/users
chown root:dovecot /etc/dovecot/users
chmod 0640 /etc/dovecot/users
