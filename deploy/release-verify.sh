#!/bin/sh
# Sourced by the installer and updater from a trusted copy of the release tools.
release_open() {
    [ -r "$release_key" ] || { echo "A trusted release public key is required." >&2; return 1; }
    case "$release_key" in /*) ;; *) release_key="$(pwd)/$release_key" ;; esac
    [ -z "$release_dir" ] || [ -z "$release_url" ] || { echo "Select one release source." >&2; return 1; }
    if [ -n "$release_url" ]; then
        case "$release_url" in https://*) ;; *) echo "Release URL must use HTTPS." >&2; return 1 ;; esac
    else
        [ -d "$release_dir" ] || { echo "Supply a release directory or HTTPS URL." >&2; return 1; }
    fi
    release_fetch release.json
    release_fetch release.sig
    openssl pkeyutl -verify -rawin -pubin -inkey "$release_key" -in "$release_tmp/release.json" -sigfile "$release_tmp/release.sig" >/dev/null
    release_version=$(python3 - "$release_tmp/release.json" <<'PY'
import json, pathlib, re, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
version = data.get("version", "")
if (data.get("schema"), data.get("commandProtocol"), data.get("configSchema")) != (1, 2, 1):
    raise SystemExit("Incompatible release or configuration protocol.")
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?", version):
    raise SystemExit("Invalid release version.")
print(version)
PY
    )
}

release_fetch() {
    if [ -n "$release_url" ]; then
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --connect-timeout 10 --max-time 120 --max-filesize 67108864 "${release_url%/}/$1" -o "$release_tmp/$1"
    else
        cp -- "$release_dir/$1" "$release_tmp/$1"
    fi
}

release_file() {
    release_fetch "$1"
    python3 - "$release_tmp/release.json" "$release_tmp/$1" "$1" <<'PY'
import hashlib, json, pathlib, re, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
expected = data["files"].get(sys.argv[3], "")
with open(sys.argv[2], "rb") as artifact:
    actual = hashlib.file_digest(artifact, "sha256").hexdigest()
if not re.fullmatch(r"[0-9a-f]{64}", expected) or actual != expected:
    raise SystemExit("Artifact checksum verification failed.")
PY
}

release_linux_binary() {
    case "$(uname -m)" in
        x86_64) echo kella-agent-linux-amd64 ;;
        aarch64|arm64) echo kella-agent-linux-arm64 ;;
        *) echo "Unsupported Linux architecture." >&2; return 1 ;;
    esac
}
