#!/bin/sh
# Run only in a disposable Linux container, with a locally signed fixture bundle.
set -eu
[ -f /.dockerenv ] && [ "${KELLA_DISPOSABLE_FIXTURE:-}" = 1 ] || exit 2
[ $# -eq 2 ] || { echo "Usage: $0 RELEASE_DIRECTORY OLD_AGENT" >&2; exit 2; }
bundle=$1
old=$2
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p /etc/kella /var/lib/kella "$scratch/bin"
cat > /etc/kella/agent.yaml <<'YAML'
cloudUrl: https://fixture.example.test
enrollmentKey: fixture-only
actions:
  dryRun: true
  requireSigned: true
YAML
cat > "$scratch/bin/systemctl" <<'SH'
#!/bin/sh
set -eu
case "$1" in
    stop)
        if [ -f "$KELLA_FIXTURE_STATE/interrupt" ]; then
            rm -f "$KELLA_FIXTURE_STATE/interrupt"
            exit 97
        fi
        rm -f "$KELLA_FIXTURE_STATE/running" ;;
    start) : >"$KELLA_FIXTURE_STATE/running" ;;
    is-active) [ -f "$KELLA_FIXTURE_STATE/running" ] ;;
    *) exit 1 ;;
esac
SH
chmod 0755 "$scratch/bin/systemctl"
export KELLA_FIXTURE_STATE=$scratch
export PATH="$scratch/bin:$PATH"

install -m 0755 "$old" /usr/local/bin/kella-agent
old_version=$(/usr/local/bin/kella-agent --version)
sh "$bundle/install.sh" --verify-only --release-public-key "$bundle/release-public.pem"

run_update() { sh "$bundle/update-agent.sh" --release-public-key "$bundle/release-public.pem" "$@"; }
run_update --disable
if run_update; then echo "A disabled update ran unexpectedly." >&2; exit 1; fi
[ "$(/usr/local/bin/kella-agent --version)" = "$old_version" ]
run_update --enable

: > "$scratch/interrupt"
if run_update; then echo "The interrupted update reported success." >&2; exit 1; fi
[ -f /var/lib/kella/update/pending ]
run_update --recover
[ ! -f /var/lib/kella/update/pending ]
[ "$(/usr/local/bin/kella-agent --version)" = "$old_version" ]

run_update
[ "$(/usr/local/bin/kella-agent --version)" != "$old_version" ]
run_update --rollback
[ "$(/usr/local/bin/kella-agent --version)" = "$old_version" ]

cp -R "$bundle" "$scratch/tampered"
printf 'tampering\n' >>"$scratch/tampered/kella-agent-linux-amd64"
if sh "$scratch/tampered/install.sh" --verify-only --release-public-key "$bundle/release-public.pem"; then
    echo "A corrupted executable passed verification." >&2; exit 1
fi
echo "Signed release, interrupted update recovery, rollback, emergency disable and tamper rejection passed."
