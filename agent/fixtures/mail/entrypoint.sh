#!/bin/sh
set -eu
mkdir -p /etc/kella /var/lib/kella
cat > /etc/kella/agent.yaml <<YAML
cloudUrl: ${KELLA_CLOUD_URL}
enrollmentKey: ${KELLA_ENROLLMENT_KEY}
tokenPath: /var/lib/kella/token
statePath: /var/lib/kella/state
heartbeatInterval: 5s
flushInterval: 1s
logs:
  auth: ""
  mail: auto
actions:
  dryRun: false
  requireSigned: true
  commandPublicKey: ${KELLA_COMMAND_PUBLIC_KEY}
  maxBlockedIps: 100
  dovecotPasswdFile: /etc/dovecot/users
YAML
: > /var/log/mail.log
postfix start
dovecot
# Restart the agent when the test stops it, as systemd would.
while true; do
  /usr/local/bin/kella-agent --config /etc/kella/agent.yaml >> /var/log/kella-agent.log 2>&1 || true
  sleep 1
done
