#!/bin/sh
set -eu
umask 077

tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$tools_dir/release-verify.sh"
release_dir=${KELLA_RELEASE_DIR:-}
release_url=${KELLA_RELEASE_URL:-}
release_key=${KELLA_RELEASE_PUBLIC_KEY:-/etc/kella/release-public.pem}
operation=update
while [ $# -gt 0 ]; do
    case "$1" in
        --release-dir|--release-url|--release-public-key)
            [ $# -ge 2 ] || exit 2
            case "$1" in --release-dir) release_dir=$2 ;; --release-url) release_url=$2 ;; --release-public-key) release_key=$2 ;; esac
            shift 2 ;;
        --rollback|--recover|--disable|--enable) operation=${1#--}; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }
binary=/usr/local/bin/kella-agent
config=/etc/kella/agent.yaml
state=/var/lib/kella/update
flag=/etc/kella/updates.disabled
for path in /etc/kella /var/lib/kella "$state" "$binary" "$config"; do
    [ ! -L "$path" ] || { echo "Unexpected symlink at $path." >&2; exit 1; }
done
[ -x "$binary" ] && [ -f "$config" ] || { echo "Install Kella before updating." >&2; exit 1; }
[ -d "$state" ] || mkdir -m 0700 "$state"
[ "$(stat -c %u "$state")" = 0 ] || { echo "Update state must be root-owned." >&2; exit 1; }
chmod 0700 "$state"
exec 9>"$state/update.lock"
flock -n 9 || { echo "Another update is running." >&2; exit 1; }

start_healthy() {
    systemctl start kella-agent &&
        sleep 3 &&
        systemctl is-active --quiet kella-agent
}

replace_binary() {
    replacement=$(mktemp /usr/local/bin/.kella-agent.XXXXXX) || return 1
    install -m 0755 "$1" "$replacement" || return 1
    mv -f -- "$replacement" "$binary" || return 1
}

restore_previous() {
    [ ! -L "$state/previous" ] && [ -s "$state/previous" ] || { echo "No rollback binary is available." >&2; return 1; }
    "$state/previous" --version >/dev/null || return 1
    systemctl stop kella-agent || return 1
    replace_binary "$state/previous" || return 1
    start_healthy || return 1
    rm -f -- "$state/pending"
}

case "$operation" in
    disable)
        [ ! -L "$flag" ] || exit 1
        : >"$flag"
        echo "Kella agent updates are paused."
        exit ;;
    enable)
        rm -f -- "$flag"
        echo "Kella agent updates are enabled."
        exit ;;
    rollback)
        restore_previous
        echo "Kella agent rolled back."
        exit ;;
    recover)
        if [ -f "$state/pending" ]; then restore_previous; fi
        exit ;;
esac

if [ -f "$state/pending" ]; then restore_previous; fi
[ ! -e "$flag" ] && [ ! -L "$flag" ] || { echo "Kella agent updates are paused." >&2; exit 1; }
if [ -z "$release_url" ] && [ -z "$release_dir" ]; then release_dir=$tools_dir; fi
release_tmp=$(mktemp -d)
trap 'rm -rf -- "$release_tmp"' EXIT
release_open
artifact=$(release_linux_binary)
release_file "$artifact"
chmod 0700 "$release_tmp/$artifact"
candidate=$release_tmp/$artifact
[ "$("$candidate" --version)" = "$release_version" ] || { echo "Release version mismatch." >&2; exit 1; }
"$candidate" --config "$config" --validate-config
current=$("$binary" --version)
if [ "$current" = "$release_version" ]; then
    start_healthy
    echo "Kella agent is already on $current."
    exit
fi
python3 - "$current" "$release_version" <<'PY'
import re, sys

def version(value):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)([.-][A-Za-z0-9.-]+)?", value)
    if not match:
        raise SystemExit("Unrecognized installed or release version.")
    return tuple(map(int, match.groups()[:3])) + (not bool(match[4]),)

if version(sys.argv[2]) <= version(sys.argv[1]):
    raise SystemExit("Update requires a newer version. Use rollback to restore the previous installation.")
PY

previous=$(mktemp "$state/previous.XXXXXX")
install -m 0700 "$binary" "$previous"
mv -f -- "$previous" "$state/previous"
printf '%s\n' "$current" >"$state/pending"
systemctl stop kella-agent
replace_binary "$candidate"
if ! start_healthy; then
    if restore_previous; then echo "The update failed health checks. The previous binary was restored." >&2; fi
    exit 1
fi
rm -f -- "$state/pending"
echo "Kella agent updated to $release_version."
