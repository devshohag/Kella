#!/bin/sh
# Kella agent one-command installer.
#
#   curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --key <enrollment-key>
#
# The copy served by the central API has the cloud URL, the signed-release URL
# and the pinned release public key baked in (the __KELLA_*__ placeholders
# below are replaced server-side; the enrollment key is never baked in, it
# only ever comes from --key). The same script also works from a downloaded
# release bundle with explicit --cloud/--release-url/--release-public-key.
# Re-running it upgrades/repairs an existing install; the signed bundle is
# verified before anything is installed, and a failed start rolls back.
set -eu
umask 077

baked_cloud='__KELLA_CLOUD_URL__'
baked_release_url='__KELLA_RELEASE_URL__'
case "$baked_cloud" in __KELLA_*) baked_cloud='' ;; esac
case "$baked_release_url" in __KELLA_*) baked_release_url='' ;; esac

enrollment=''
cloud=${KELLA_CLOUD_URL:-$baked_cloud}
release_dir=${KELLA_RELEASE_DIR:-}
release_url=${KELLA_RELEASE_URL:-$baked_release_url}
release_key=${KELLA_RELEASE_PUBLIC_KEY:-}
operation=install
allowlist=''

while [ $# -gt 0 ]; do
    case "$1" in
        --key|--cloud|--release-dir|--release-url|--release-public-key|--allow-ip)
            [ $# -ge 2 ] || { echo "Missing value for $1" >&2; exit 2; }
            case "$1" in
                --key) enrollment=$2 ;;
                --cloud) cloud=$2 ;;
                --release-dir) release_dir=$2 ;;
                --release-url) release_url=$2 ;;
                --release-public-key) release_key=$2 ;;
                --allow-ip) allowlist="$allowlist $2" ;;
            esac
            shift 2 ;;
        --verify-only|--diagnostics|--uninstall) operation=${1#--}; shift ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

# KELLA_INSTALL_PREFIX exists for installer tests in a temp root; production
# installs always use the real paths.
prefix=${KELLA_INSTALL_PREFIX:-}
binary=$prefix/usr/local/bin/kella-agent
unit=$prefix/etc/systemd/system/kella-agent.service
config=$prefix/etc/kella/agent.yaml
token=$prefix/etc/kella/token
state_dir=$prefix/var/lib/kella

step() { printf '==> %s\n' "$1"; }
fail() { echo "Error: $1" >&2; exit 1; }

if [ "$operation" = diagnostics ]; then
    [ -x "$binary" ] || fail "Kella agent executable is missing ($binary)."
    "$binary" --version
    "$binary" --config "$config" --validate-config
    systemctl is-active kella-agent
    exit 0
fi

# --- Preflight -------------------------------------------------------------
if [ "$operation" != verify-only ] && [ -z "$prefix" ] && [ "$(id -u)" -ne 0 ]; then
    fail "Run this as root: curl -fsSL <install-url> | sudo sh -s -- --key <enrollment-key>"
fi

os_id='' os_version='' os_like=''
os_release=${KELLA_OS_RELEASE_FILE:-/etc/os-release}
if [ -r "$os_release" ]; then
    os_id=$(sed -n 's/^ID=//p' "$os_release" | tr -d '"')
    os_version=$(sed -n 's/^VERSION_ID=//p' "$os_release" | tr -d '"')
    os_like=$(sed -n 's/^ID_LIKE=//p' "$os_release" | tr -d '"')
fi
os_major=${os_version%%.*}
# legacy=1: end-of-life distros still common on hosting servers (CentOS 7,
# CloudLinux 7, Amazon Linux 2). They install best-effort: if nftables is
# unavailable the agent runs monitor-only (alerts work, auto-block reports
# unavailable) instead of failing the install.
family='' legacy=0
case "$os_id" in
    debian|raspbian) case "$os_major" in 11|12|13) family=debian ;; esac ;;
    ubuntu) case "$os_version" in 20.04|22.04|24.04) family=debian ;; esac ;;
    almalinux|rocky|rhel|ol|cloudlinux) case "$os_major" in 8|9|10) family=rhel ;; esac ;;
    centos) case "$os_major" in 8|9|10) family=rhel ;; esac ;;
    fedora) case "$os_major" in 40|41|42) family=rhel ;; esac ;;
    amzn) case "$os_major" in 2023) family=rhel ;; esac ;;
    opensuse-leap) case "$os_version" in 15.6|16.0|16) family=suse ;; esac ;;
    *)
        case " $os_like " in
            *' debian '*) family=debian ;;
            *' suse '*) family=suse ;;
            *' rhel '*|*' fedora '*) family=rhel ;;
        esac ;;
esac
# Legacy EOL releases: explicit IDs only, never via ID_LIKE guessing.
case "$os_id $os_major" in
    'centos 7'|'cloudlinux 7'|'amzn 2') family=rhel legacy=1 ;;
esac
supported='Debian 11/12/13, Ubuntu 20.04/22.04/24.04, AlmaLinux/Rocky/RHEL/Oracle/CloudLinux 8/9/10, CentOS Stream 9/10, Fedora 40/41/42, Amazon Linux 2023, openSUSE Leap 15.6/16 and Raspberry Pi OS (Debian-based, arm64); best-effort monitor-only on EOL CentOS 7/CloudLinux 7/Amazon Linux 2 (amd64/arm64, systemd required)'
if [ -z "$family" ]; then
    fail "Unsupported operating system '${os_id:-unknown} ${os_version}'. Kella supports $supported. Not supported: Alpine (no systemd), Arch, FreeBSD, Windows (full Kella)."
fi
step "Detected $os_id $os_version ($family family)"
if [ "$legacy" = 1 ]; then
    echo "Warning: $os_id $os_version is end-of-life and no longer receives security updates. Kella will install best-effort; if nftables is unavailable the agent runs in monitor-only mode (alerts work, automatic IP blocking is unavailable). Please plan an OS upgrade." >&2
fi
if [ "$os_id" = cloudlinux ] && [ -d /usr/share/cagefs ]; then
    step "CloudLinux CageFS detected; the agent runs as root outside CageFS/LVE, customer cages are not modified."
fi

case "$(uname -m)" in
    x86_64) artifact=kella-agent-linux-amd64 ;;
    aarch64|arm64) artifact=kella-agent-linux-arm64 ;;
    *) fail "Unsupported CPU architecture '$(uname -m)'. Kella supports amd64 and arm64." ;;
esac

if [ "$operation" != verify-only ] && [ -z "$prefix" ] && [ "${KELLA_INSTALLER_PREFLIGHT_ONLY:-}" != 1 ]; then
    command -v systemctl >/dev/null 2>&1 || fail "systemd is required (systemctl not found)."
    [ -d /run/systemd/system ] || fail "systemd does not appear to be running on this server."
fi

if [ "$operation" = uninstall ]; then
    if [ -f "$unit" ]; then systemctl disable --now kella-agent || true; fi
    rm -f -- "$binary" "$unit"
    systemctl daemon-reload || true
    echo "Kella agent uninstalled. Configuration, token and queued state were preserved."
    exit 0
fi

# Tools the installer and agent need. Install them with the family package
# manager so a minimal image still installs in one command.
missing=''
tools='openssl python3'
[ "$operation" = verify-only ] || tools="$tools nft"
for tool in $tools; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$release_url" ] && ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    missing="$missing curl"
fi
if [ -n "$missing" ] && [ "${KELLA_INSTALLER_PREFLIGHT_ONLY:-}" != 1 ]; then
    # Map tool names to package names per family.
    packages='ca-certificates'
    for tool in $missing; do
        case "$tool" in
            nft) packages="$packages nftables" ;;
            *) packages="$packages $tool" ;;
        esac
    done
    install_failed=0
    if [ "$(id -u)" -ne 0 ] && [ -z "$prefix" ]; then
        fail "Missing required tools:$missing. Re-run as root so they can be installed."
    elif [ "$family" = debian ] && command -v apt-get >/dev/null 2>&1; then
        step "Installing required packages:$packages"
        DEBIAN_FRONTEND=noninteractive apt-get update -qq &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $packages ||
            install_failed=1
    elif [ "$family" = suse ] && command -v zypper >/dev/null 2>&1; then
        step "Installing required packages:$packages"
        zypper --non-interactive --quiet install -y $packages ||
            install_failed=1
    elif [ "$family" = rhel ] && command -v dnf >/dev/null 2>&1; then
        step "Installing required packages:$packages"
        dnf install -y -q $packages ||
            install_failed=1
    elif [ "$family" = rhel ] && command -v yum >/dev/null 2>&1; then
        step "Installing required packages:$packages"
        yum install -y -q $packages ||
            install_failed=1
    else
        install_failed=1
    fi
    if [ "$install_failed" = 1 ]; then
        # Legacy EOL repos are often gone (CentOS 7 vault etc.). If only
        # nftables is missing we can still install monitor-only; missing
        # openssl/python3 means we cannot verify the signed release.
        still_missing=''
        for tool in openssl python3; do
            command -v "$tool" >/dev/null 2>&1 || still_missing="$still_missing $tool"
        done
        if [ "$legacy" = 1 ] && [ -z "$still_missing" ]; then
            echo "Warning: could not install packages:$packages (EOL repositories?). Continuing best-effort." >&2
        else
            fail "Could not install required packages:$packages. Install them manually and re-run."
        fi
    fi
fi

# Monitor-only degradation: no nftables -> alerts/monitoring work, automatic
# IP blocking reports unavailable (agent capability executor.nft). Only
# acceptable on legacy EOL distros; modern distros must have nftables.
monitor_only=0
if [ "$operation" != verify-only ] && ! command -v nft >/dev/null 2>&1; then
    if [ "$legacy" = 1 ]; then
        monitor_only=1
        echo "Warning: nftables (nft) is not available on $os_id $os_version. Installing in monitor-only mode: monitoring and alerts will work, automatic IP blocking will be unavailable until nftables is installed." >&2
    elif [ "${KELLA_INSTALLER_PREFLIGHT_ONLY:-}" != 1 ]; then
        fail "nftables (nft) is required for automatic IP blocking and could not be installed."
    fi
fi

# Test hook: stop after preflight (used by deploy/fixtures/test-installer-os.sh).
if [ "${KELLA_INSTALLER_PREFLIGHT_ONLY:-}" = 1 ]; then
    echo "preflight ok: family=$family os=$os_id version=$os_version arch=$artifact legacy=$legacy monitor_only=$monitor_only"
    exit 0
fi

# --- Signed release verification (same checks as release-verify.sh) --------
release_tmp=$(mktemp -d)
trap 'rm -rf -- "$release_tmp"' EXIT

if [ -z "$release_key" ]; then
    # Pinned key baked in by the central API; placeholder when run from repo.
    cat > "$release_tmp/release-public.pem" <<'KELLA_PINNED_KEY'
__KELLA_RELEASE_PUBLIC_KEY_PEM__
KELLA_PINNED_KEY
    if grep -q '__KELLA_' "$release_tmp/release-public.pem"; then
        rm -f "$release_tmp/release-public.pem"
    else
        release_key=$release_tmp/release-public.pem
    fi
fi
[ -n "$release_key" ] && [ -r "$release_key" ] ||
    fail "A trusted release public key is required (--release-public-key)."
case "$release_key" in /*) ;; *) release_key="$(pwd)/$release_key" ;; esac

if [ -z "$release_dir" ] && [ -z "$release_url" ]; then
    # Bundle copy: release files sit next to this script. When piped from
    # curl there is no script file, so this only applies to bundle installs.
    case "$0" in
        */*) release_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) ;;
        *) fail "No release source configured. Use the install command from your dashboard." ;;
    esac
fi
[ -z "$release_dir" ] || [ -z "$release_url" ] || fail "Select one release source."
if [ -n "$release_url" ]; then
    case "$release_url" in https://*) ;; *) fail "Release URL must use HTTPS." ;; esac
else
    [ -d "$release_dir" ] || fail "Release directory not found: $release_dir"
fi

release_fetch() {
    if [ -n "$release_url" ]; then
        if command -v curl >/dev/null 2>&1; then
            curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
                --connect-timeout 10 --max-time 120 --max-filesize 67108864 \
                "${release_url%/}/$1" -o "$release_tmp/$1" ||
                fail "Download failed: ${release_url%/}/$1"
        else
            wget --quiet --https-only --timeout=30 --tries=2 \
                -O "$release_tmp/$1" "${release_url%/}/$1" ||
                fail "Download failed: ${release_url%/}/$1"
        fi
    else
        cp -- "$release_dir/$1" "$release_tmp/$1" || fail "Release file missing: $release_dir/$1"
    fi
}

release_file() {
    release_fetch "$1"
    python3 - "$release_tmp/release.json" "$release_tmp/$1" "$1" <<'PY' || fail "Checksum verification failed for $1. Refusing to install."
import hashlib, json, pathlib, re, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="ascii"))
expected = data["files"].get(sys.argv[3], "")
with open(sys.argv[2], "rb") as artifact:
    actual = hashlib.file_digest(artifact, "sha256").hexdigest()
if not re.fullmatch(r"[0-9a-f]{64}", expected) or actual != expected:
    raise SystemExit(1)
PY
}

step "Downloading signed Kella release"
release_fetch release.json
release_fetch release.sig
openssl pkeyutl -verify -rawin -pubin -inkey "$release_key" \
    -in "$release_tmp/release.json" -sigfile "$release_tmp/release.sig" >/dev/null 2>&1 ||
    fail "Release signature verification failed. Refusing to install."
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
) || fail "Release manifest is incompatible or invalid."
release_file "$artifact"
release_file kella-agent.service
chmod 0700 "$release_tmp/$artifact"
[ "$("$release_tmp/$artifact" --version)" = "$release_version" ] ||
    fail "The downloaded executable reports an unexpected version."
step "Verified signed release $release_version for $artifact"

if [ "$operation" = verify-only ]; then
    printf 'Verified signed release %s for %s\n' "$release_version" "$artifact"
    exit 0
fi

# --- Install / upgrade -----------------------------------------------------
upgrading=0
[ -e "$binary" ] && upgrading=1

for directory in "$prefix/etc/kella" "$state_dir" "$prefix/usr/local/bin" "$prefix/etc/systemd/system"; do
    [ ! -L "$directory" ] || fail "Unsafe symlink at $directory."
    if [ ! -d "$directory" ]; then mkdir -p -m 0700 "$directory"; fi
    if [ -z "$prefix" ]; then
        [ "$(stat -c %u "$directory")" = 0 ] || fail "Expected a root-owned directory at $directory."
    fi
done

write_config() {
    case "$enrollment" in ''|*[!A-Za-z0-9_-]*) fail "Provide a valid enrollment key: --key <key from your dashboard>." ;; esac
    case "$cloud" in https://*) ;; *) fail "Provide the HTTPS dashboard URL with --cloud." ;; esac
    python3 - "$cloud" "$enrollment" "$release_tmp/agent.yaml" "$allowlist" <<'PY' || fail "Invalid HTTPS dashboard URL."
import ipaddress, json, pathlib, sys
from urllib.parse import urlsplit
url = urlsplit(sys.argv[1])
if not url.hostname or url.username or url.password or url.query or url.fragment or any(c.isspace() for c in sys.argv[1]):
    raise SystemExit(1)
allowlist = []
for entry in sys.argv[4].split():
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        raise SystemExit(1)
    allowlist.append(str(network))
pathlib.Path(sys.argv[3]).write_text(json.dumps({
    "cloudUrl": sys.argv[1], "enrollmentKey": sys.argv[2],
    "tokenPath": "/etc/kella/token", "statePath": "/var/lib/kella",
    "logs": {"auth": "auto", "mail": "auto"},
    "actions": {"dryRun": False, "requireSigned": True, "allowlist": allowlist}
}, indent=2) + "\n")
PY
    "$release_tmp/$artifact" --config "$release_tmp/agent.yaml" --validate-config ||
        fail "Generated agent configuration did not validate."
    install -m 0600 "$release_tmp/agent.yaml" "$config"
}

if [ ! -e "$config" ]; then
    [ ! -L "$config" ] || fail "Unsafe configuration symlink."
    write_config
elif [ ! -e "$token" ] && [ -n "$enrollment" ]; then
    # Config exists but the server never enrolled (or was unenrolled):
    # refresh cloud URL + key so this command can finish the job.
    write_config
else
    [ ! -L "$config" ] && [ -f "$config" ] || fail "Expected a regular configuration file at $config."
    if [ -z "$prefix" ]; then
        [ "$(stat -c %u "$config")" = 0 ] || fail "Expected a root-owned configuration file at $config."
    fi
    "$release_tmp/$artifact" --config "$config" --validate-config ||
        fail "Existing agent configuration did not validate; fix $config and re-run."
fi

# Back up the current install so a failed start rolls back cleanly.
backup=$release_tmp/backup
mkdir -p "$backup"
[ -e "$binary" ] && cp -p -- "$binary" "$backup/kella-agent"
[ -e "$unit" ] && cp -p -- "$unit" "$backup/kella-agent.service"

install_atomic() { # source dest mode
    install -m "$3" "$1" "$2.kella-new" && mv -f -- "$2.kella-new" "$2"
}

rollback() {
    echo "Install failed; rolling back to the previous agent." >&2
    if [ -e "$backup/kella-agent" ]; then
        install_atomic "$backup/kella-agent" "$binary" 0755 || true
    else
        rm -f -- "$binary"
    fi
    if [ -e "$backup/kella-agent.service" ]; then
        install_atomic "$backup/kella-agent.service" "$unit" 0644 || true
    else
        rm -f -- "$unit"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ "$upgrading" = 1 ]; then systemctl restart kella-agent >/dev/null 2>&1 || true; fi
}

# SELinux (RHEL family, enforcing): restore default labels for the paths we
# install into. Never disable or permissive-mode SELinux.
if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "$prefix/etc/kella" "$state_dir" >/dev/null 2>&1 || true
fi

step "Installing kella-agent $release_version"
install_atomic "$release_tmp/$artifact" "$binary" 0755 || { rollback; fail "Could not install the agent binary."; }
install_atomic "$release_tmp/kella-agent.service" "$unit" 0644 || { rollback; fail "Could not install the systemd unit."; }
if command -v restorecon >/dev/null 2>&1; then
    restorecon "$binary" "$unit" >/dev/null 2>&1 || true
fi
systemctl daemon-reload || { rollback; fail "systemctl daemon-reload failed."; }
if ! systemctl enable --now kella-agent >/dev/null 2>&1 && ! systemctl restart kella-agent >/dev/null 2>&1; then
    rollback
    fail "The kella-agent service failed to start. Check: journalctl -u kella-agent -n 50"
fi
attempt=0
while [ $attempt -lt 10 ]; do
    systemctl is-active --quiet kella-agent && break
    attempt=$((attempt + 1))
    sleep 1
done
if ! systemctl is-active --quiet kella-agent; then
    rollback
    fail "The kella-agent service is not running. Check: journalctl -u kella-agent -n 50"
fi

if [ "$upgrading" = 1 ]; then
    echo "Kella agent upgraded to $release_version and running."
else
    echo "Kella agent $release_version installed and running."
fi
case "$cloud" in
    https://*) echo "Your server should appear in the dashboard within a minute: $cloud/servers" ;;
    *) echo "Your server should appear in the dashboard within a minute." ;;
esac
if [ "$monitor_only" = 1 ]; then
    echo "Note: this server is in monitor-only mode (no nftables): alerts work, automatic IP blocking is unavailable. The dashboard shows this as the executor.nft capability."
fi
