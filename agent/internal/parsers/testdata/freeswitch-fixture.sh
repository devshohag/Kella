#!/bin/bash
# Run only in a disposable FreeSWITCH container with loopback networking.
set -eu
cat >/etc/freeswitch/autoload_configs/event_socket.conf.xml <<'EOF'
<configuration name="event_socket.conf" description="Loopback fixture">
  <settings>
    <param name="listen-ip" value="127.0.0.1"/>
    <param name="listen-port" value="8021"/>
    <param name="password" value="fixtureSocket930"/>
  </settings>
</configuration>
EOF
cat >/etc/freeswitch/autoload_configs/modules.conf.xml <<'EOF'
<configuration name="modules.conf" description="Local fixture modules">
  <modules><load module="mod_event_socket"/></modules>
</configuration>
EOF
freeswitch -nf -nonat >/tmp/kella-freeswitch.log 2>&1 &
pbx=$!
trap 'kill "$pbx" 2>/dev/null || true' EXIT
for attempt in {1..15}; do
  if (exec 3<>/dev/tcp/127.0.0.1/8021) 2>/dev/null; then break; fi
  sleep 1
done
exec 3<>/dev/tcp/127.0.0.1/8021 || { tail -35 /tmp/kella-freeswitch.log; exit 1; }
exec 4<>/dev/tcp/127.0.0.1/8021

read_frame() {
  local fd="$1" count=0 line
  headers=""
  frame=""
  while IFS= read -r -t 8 line <&"$fd"; do
    line="${line%$'\r'}"
    [[ -n "$line" ]] || break
    headers+="$line"$'\n'
    [[ "$line" != "Content-Length: "* ]] || count="${line#Content-Length: }"
  done
  if [[ "$count" -gt 0 ]]; then
    IFS= read -r -t 8 -N "$count" frame <&"$fd"
  fi
}
authenticate() {
  local fd="$1"
  read_frame "$fd"
  [[ "$headers" == *"Content-Type: auth/request"* ]]
  printf 'auth fixtureSocket930\n\n' >&"$fd"
  read_frame "$fd"
  [[ "$headers" == *"Reply-Text: +OK"* ]]
}
authenticate 3
authenticate 4
printf 'event json CHANNEL_EXECUTE CHANNEL_HANGUP_COMPLETE CUSTOM sofia::register_failure\n\n' >&3
read_frame 3
[[ "$headers" == *"Reply-Text: +OK"* ]]
echo 'FreeSWITCH accepted Kella event subscription'

# Emit synthetic local events. The subscriber is the same wire protocol used in production.
printf 'sendevent CHANNEL_EXECUTE\nApplication: bridge\nUnique-ID: fixture-call\nvariable_kella_trunk: fixture\nvariable_kella_direction: outbound\nvariable_kella_destination_prefix: +880\n\n' >&4
read_frame 4
[[ "$headers" == *"Reply-Text: +OK"* ]]
read_frame 3
compact="${frame//[[:space:]]/}"
[[ "$compact" == *'"Event-Name":"CHANNEL_EXECUTE"'* && "$compact" == *'"variable_kella_trunk":"fixture"'* ]]
echo 'FreeSWITCH delivered the synthetic bridge event'
printf 'sendevent CHANNEL_HANGUP_COMPLETE\nUnique-ID: fixture-call\nHangup-Cause: USER_BUSY\nvariable_kella_trunk: fixture\nvariable_kella_direction: outbound\n\n' >&4
read_frame 4
[[ "$headers" == *"Reply-Text: +OK"* ]]
read_frame 3
compact="${frame//[[:space:]]/}"
[[ "$compact" == *'"Event-Name":"CHANNEL_HANGUP_COMPLETE"'* && "$compact" == *'"variable_kella_trunk":"fixture"'* ]]
echo 'FreeSWITCH delivered the synthetic hangup event'
printf 'sendevent CUSTOM\nEvent-Subclass: sofia::register_failure\nnetwork-ip: 198.51.100.7\nto-user: fixture-user\n\n' >&4
read_frame 4
[[ "$headers" == *"Reply-Text: +OK"* ]]
read_frame 3
compact="${frame//[[:space:]]/}"
[[ "$compact" == *'"Event-Subclass":"sofia::register_failure"'* && "$compact" == *'"network-ip":"198.51.100.7"'* ]]
echo 'FreeSWITCH delivered the synthetic registration failure event'
