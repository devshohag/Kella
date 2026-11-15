#!/bin/sh
# Run in a disposable Asterisk container with loopback networking only.
set -eu
mkdir -p /var/log/asterisk/cel-custom /var/log/asterisk/cdr-csv
cat >/etc/asterisk/logger.conf <<'EOF'
[logfiles]
security => security
EOF
cat >/etc/asterisk/pjsip.conf <<'EOF'
[fixture-transport]
type=transport
protocol=udp
bind=127.0.0.1:15060
[fixture-user]
type=endpoint
transport=fixture-transport
auth=fixture-auth
aors=fixture-user
disallow=all
allow=ulaw
[fixture-auth]
type=auth
auth_type=userpass
username=fixture-user
password=local-fixture-only
[fixture-user]
type=aor
max_contacts=1
EOF
cat >/etc/asterisk/cel.conf <<'EOF'
[general]
enable=yes
events=USER_DEFINED
dateformat=%Y-%m-%dT%H:%M:%S%z
EOF
cat >/etc/asterisk/cel_custom.conf <<'EOF'
[mappings]
kella.csv => ${CSV_QUOTE(${eventtype})},${CSV_QUOTE(${userdeftype})},${CSV_QUOTE(${eventtime})},${CSV_QUOTE(${CHANNEL(uniqueid)})},${CSV_QUOTE(${eventextra})}
EOF
cat >/etc/asterisk/extensions.conf <<'EOF'
[kella-guard-fixture]
exten => s,1,GotoIf($[${DB_EXISTS(kella_trunks/fixture)} = 1]?blocked)
 same => n,Return()
 same => n(blocked),Hangup(21)
[kella-fixture]
exten => s,1,Gosub(kella-guard-fixture,s,1)
 same => n,Answer()
 same => n,CELGenUserEvent(KELLA_START,fixture|outbound|+880)
 same => n,CELGenUserEvent(KELLA_END,fixture|outbound|answered)
 same => n,Hangup()
EOF
asterisk -f >/tmp/asterisk-fixture.log 2>&1 &
pbx=$!
trap 'kill "$pbx" 2>/dev/null || true' EXIT
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if asterisk -rx 'core waitfullybooted' >/dev/null 2>&1; then break; fi
  sleep 1
done
asterisk -rx 'dialplan show s@kella-guard-fixture'
asterisk -rx 'cel show status'
asterisk -rx 'database get kella_trunks fixture'
asterisk -rx 'database put kella_trunks fixture 00000000-0000-4000-8000-000000000001'
asterisk -rx 'database get kella_trunks fixture'
asterisk -rx 'channel originate Local/s@kella-fixture application Wait 1'
sleep 1
test ! -s /var/log/asterisk/cel-custom/kella.csv
asterisk -rx 'database del kella_trunks fixture'
asterisk -rx 'database get kella_trunks fixture'
asterisk -rx 'channel originate Local/s@kella-fixture application Wait 1'
sleep 2
test "$(wc -l </var/log/asterisk/cel-custom/kella.csv)" -eq 2
cat /var/log/asterisk/cel-custom/kella.csv || { tail -60 /tmp/asterisk-fixture.log; exit 1; }

python3 - <<'PY'
import hashlib
import re
import socket

socket_address = ('127.0.0.1', 15060)
sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sip.bind(('127.0.0.1', 0))
sip.settimeout(5)
port = sip.getsockname()[1]
uri = 'sip:127.0.0.1:15060'

def register(sequence, auth=''):
    headers = [f'REGISTER {uri} SIP/2.0',
               f'Via: SIP/2.0/UDP 127.0.0.1:{port};branch=z9hG4bK-kella-fixture-{sequence}',
               'From: <sip:fixture-user@127.0.0.1>;tag=kella-fixture',
               'To: <sip:fixture-user@127.0.0.1>',
               'Call-ID: kella-fixture@127.0.0.1', f'CSeq: {sequence} REGISTER',
               f'Contact: <sip:fixture-user@127.0.0.1:{port}>', 'Max-Forwards: 70', 'Content-Length: 0']
    if auth:
        headers.append('Authorization: ' + auth)
    sip.sendto(('\r\n'.join(headers) + '\r\n\r\n').encode(), socket_address)
    return sip.recv(8192).decode()

def digest(challenge, password, counter):
    def md5(value):
        return hashlib.md5(value.encode()).hexdigest()

    fields = dict(re.findall(r'(\w+)="([^"]+)"', challenge.split('WWW-Authenticate:', 1)[1].split('\r\n', 1)[0]))
    realm, nonce = fields['realm'], fields['nonce']
    ha1 = md5(f'fixture-user:{realm}:{password}')
    ha2 = md5(f'REGISTER:{uri}')
    nc = f'{counter:08x}'
    response = md5(f'{ha1}:{nonce}:{nc}:kella-fixture:auth:{ha2}')
    opaque = f', opaque="{fields["opaque"]}"' if 'opaque' in fields else ''
    return (f'Digest username="fixture-user", realm="{realm}", nonce="{nonce}", uri="{uri}", '
            f'response="{response}", algorithm=MD5, qop=auth, nc={nc}, cnonce="kella-fixture"{opaque}')

challenge = register(1)
assert ' 401 ' in challenge, challenge
rejected = register(2, digest(challenge, 'invalid-fixture-password', 1))
assert ' 401 ' in rejected or ' 403 ' in rejected, rejected
accepted = register(3, digest(register(4), 'local-fixture-only', 2))
assert ' 200 ' in accepted, accepted
PY
security=/var/log/asterisk/security
grep -E 'SecurityEvent="(ChallengeResponseFailed|InvalidPassword)"' "$security" | sed 's/,Challenge=.*//'
grep 'SecurityEvent="SuccessfulAuth"' "$security" | sed 's/,Challenge=.*//'
