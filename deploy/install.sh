#!/bin/sh
set -eu
umask 077

tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$tools_dir/release-verify.sh"
enrollment=""
cloud=${KELLA_CLOUD_URL:-}
release_dir=${KELLA_RELEASE_DIR:-}
release_url=${KELLA_RELEASE_URL:-}
release_key=${KELLA_RELEASE_PUBLIC_KEY:-}
operation=install

while [ $# -gt 0 ]; do
    case "$1" in
        --key|--cloud|--release-dir|--release-url|--release-public-key)
            [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
            case "$1" in
                --key) enrollment=$2 ;;
                --cloud) cloud=$2 ;;
                --release-dir) release_dir=$2 ;;
                --release-url) release_url=$2 ;;
                --release-public-key) release_key=$2 ;;
            esac
            shift 2 ;;
        --verify-only|--diagnostics|--uninstall) operation=${1#--}; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

binary=/usr/local/bin/kella-agent
unit=/etc/systemd/system/kella-agent.service
config=/etc/kella/agent.yaml
if [ "$operation" = diagnostics ]; then
    [ -x "$binary" ] || { echo "Kella agent executable is missing." >&2; exit 1; }
    "$binary" --version
    "$binary" --config "$config" --validate-config
    systemctl is-active kella-agent
    exit
fi
if [ "$operation" != verify-only ]; then
    [ "$(id -u)" -eq 0 ] || { echo "Run this operation as root." >&2; exit 1; }
fi
if [ "$operation" = uninstall ]; then
    if [ -f "$unit" ]; then systemctl disable --now kella-agent; fi
    rm -f -- "$binary" "$unit"
    systemctl daemon-reload
    echo "Kella agent uninstalled. Configuration, token and queued state were preserved."
    exit
fi

if [ -z "$release_dir" ] && [ -z "$release_url" ]; then release_dir=$tools_dir; fi
release_tmp=$(mktemp -d)
trap 'rm -rf -- "$release_tmp"' EXIT
release_open
artifact=$(release_linux_binary)
release_file "$artifact"
release_file kella-agent.service
chmod 0700 "$release_tmp/$artifact"
if [ "$("$release_tmp/$artifact" --version)" != "$release_version" ]; then
    echo "The executable reports an unexpected version." >&2
    exit 1
fi
if [ "$operation" = verify-only ]; then
    printf 'Verified signed release %s for %s\n' "$release_version" "$artifact"
    exit
fi
if [ -e "$binary" ] || [ -e "$unit" ] || [ -L "$binary" ] || [ -L "$unit" ]; then
    echo "Kella is already present. Use the signed update workflow." >&2
    exit 1
fi
for directory in /etc/kella /var/lib/kella; do
    [ ! -L "$directory" ] || { echo "Unsafe symlink at $directory." >&2; exit 1; }
    if [ ! -d "$directory" ]; then mkdir -m 0700 "$directory"; fi
    [ "$(stat -c %u "$directory")" = 0 ] || { echo "Expected a root-owned directory at $directory." >&2; exit 1; }
done
if [ ! -e "$config" ]; then
    [ ! -L "$config" ] || { echo "Unsafe configuration symlink." >&2; exit 1; }
    case "$enrollment" in ''|*[!A-Za-z0-9_-]*) echo "Provide a valid enrollment key from the dashboard." >&2; exit 2 ;; esac
    case "$cloud" in https://*) ;; *) echo "Provide the HTTPS API base URL with --cloud." >&2; exit 2 ;; esac
    python3 - "$cloud" "$enrollment" "$release_tmp/agent.yaml" <<'PY'
import json, pathlib, sys
from urllib.parse import urlsplit
url = urlsplit(sys.argv[1])
if not url.hostname or url.username or url.password or url.query or url.fragment or any(c.isspace() for c in sys.argv[1]):
    raise SystemExit("Invalid HTTPS API base URL.")
pathlib.Path(sys.argv[3]).write_text(json.dumps({
    "cloudUrl": sys.argv[1], "enrollmentKey": sys.argv[2], "tokenPath": "/etc/kella/token", "statePath": "/var/lib/kella",
    "logs": {"auth": "auto", "mail": "auto"}, "actions": {"dryRun": True, "requireSigned": True}
}, indent=2) + "\n")
PY
    "$release_tmp/$artifact" --config "$release_tmp/agent.yaml" --validate-config
    install -m 0600 "$release_tmp/agent.yaml" "$config"
else
    [ ! -L "$config" ] && [ -f "$config" ] && [ "$(stat -c %u "$config")" = 0 ] ||
        { echo "Expected a regular root-owned configuration file." >&2; exit 1; }
    "$release_tmp/$artifact" --config "$config" --validate-config
fi
install -m 0755 "$release_tmp/$artifact" "$binary"
install -m 0644 "$release_tmp/kella-agent.service" "$unit"
systemctl daemon-reload
systemctl enable --now kella-agent
echo "Kella agent installed. Check the server's enrollment and capabilities in the dashboard."
