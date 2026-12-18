#!/bin/sh
# Installer OS-detection tests: every supported distro/version passes
# preflight, unsupported ones fail with the supported matrix in the message.
set -eu
installer=${1:-deploy/install.sh}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
# Stub tools preflight looks for so the test never installs packages.
mkdir -p "$scratch/bin"
for tool in openssl python3 nft curl systemctl; do
    printf '#!/bin/sh\nexit 0\n' > "$scratch/bin/$tool"
    chmod +x "$scratch/bin/$tool"
done
export PATH="$scratch/bin:$PATH" KELLA_INSTALLER_PREFLIGHT_ONLY=1

check() { # id version id_like expected_family
    printf 'ID=%s\nVERSION_ID="%s"\nID_LIKE="%s"\n' "$1" "$2" "$3" > "$scratch/os-release"
    out=$(KELLA_OS_RELEASE_FILE="$scratch/os-release" sh "$installer" --verify-only 2>&1) || {
        echo "FAIL: $1 $2 rejected: $out" >&2; exit 1; }
    case "$out" in
        *"family=$4"*) echo "ok: $1 $2 -> $4" ;;
        *) echo "FAIL: $1 $2 expected family=$4, got: $out" >&2; exit 1 ;;
    esac
}
check debian 11 '' debian
check debian 12 '' debian
check debian 13 '' debian
check ubuntu 20.04 debian debian
check ubuntu 22.04 debian debian
check ubuntu 24.04 debian debian
check almalinux 8 'rhel centos fedora' rhel
check almalinux 9 'rhel centos fedora' rhel
check almalinux 10 'rhel centos fedora' rhel
check rocky 8 'rhel centos fedora' rhel
check rocky 9 'rhel centos fedora' rhel
check rhel 8 'fedora' rhel
check rhel 9 'fedora' rhel
check rhel 10 'fedora' rhel
# Phase 2 matrix: hosting/VPS distros clients actually run.
check cloudlinux 8 'rhel centos fedora' rhel
check cloudlinux 9 'rhel centos fedora' rhel
check ol 8 'fedora' rhel
check ol 9 'fedora' rhel
check ol 10 'fedora' rhel
check centos 9 'rhel fedora' rhel
check centos 10 'rhel fedora' rhel
check amzn 2023 'fedora' rhel
check fedora 40 '' rhel
check fedora 41 '' rhel
check fedora 42 '' rhel
check opensuse-leap 15.6 'suse opensuse' suse
check opensuse-leap 16.0 'suse opensuse' suse
check raspbian 12 debian debian
check debian 12 debian debian

reject() { # id version
    printf 'ID=%s\nVERSION_ID="%s"\n' "$1" "$2" > "$scratch/os-release"
    if out=$(KELLA_OS_RELEASE_FILE="$scratch/os-release" sh "$installer" --verify-only 2>&1); then
        echo "FAIL: $1 $2 accepted: $out" >&2; exit 1
    fi
    case "$out" in
        *'Debian 11/12/13'*'CloudLinux 8/9/10'*'openSUSE Leap 15.6/16'*) echo "ok: $1 $2 rejected with matrix" ;;
        *) echo "FAIL: $1 $2 error lacks supported matrix: $out" >&2; exit 1 ;;
    esac
}
reject debian 10
reject ubuntu 18.04
reject almalinux 7
reject fedora 39
reject opensuse-leap 15.5
reject arch ''
reject alpine 3.19

# Legacy EOL distros install best-effort. With nft present: full mode.
# Without nft: monitor-only degradation, not a failed install.
legacy() { # id version expect_monitor_only with_nft(1/0)
    printf 'ID=%s\nVERSION_ID="%s"\nID_LIKE="rhel centos fedora"\n' "$1" "$2" > "$scratch/os-release"
    if [ "$4" = 1 ]; then bin="$scratch/bin"; else bin="$scratch/bin-nonft"; fi
    out=$(PATH="$bin:/usr/bin:/bin" KELLA_OS_RELEASE_FILE="$scratch/os-release" sh "$installer" 2>&1) || {
        echo "FAIL: legacy $1 $2 rejected: $out" >&2; exit 1; }
    case "$out" in
        *"legacy=1 monitor_only=$3"*) echo "ok: legacy $1 $2 monitor_only=$3" ;;
        *) echo "FAIL: legacy $1 $2 expected monitor_only=$3, got: $out" >&2; exit 1 ;;
    esac
    case "$out" in
        *'end-of-life'*) ;;
        *) echo "FAIL: legacy $1 $2 missing EOL warning: $out" >&2; exit 1 ;;
    esac
}
mkdir -p "$scratch/bin-nonft"
for tool in openssl python3 curl systemctl; do
    printf '#!/bin/sh\nexit 0\n' > "$scratch/bin-nonft/$tool"
    chmod +x "$scratch/bin-nonft/$tool"
done
# Hide any real nft from PATH for the monitor-only cases: the stub dir comes
# first and /usr/bin:/bin may still contain nft, so only assert monitor-only
# when nft is genuinely absent there.
legacy centos 7 0 1
legacy cloudlinux 7 0 1
legacy amzn 2 0 1
if ! PATH="$scratch/bin-nonft:/usr/bin:/bin" command -v nft >/dev/null 2>&1; then
    legacy centos 7 1 0
    legacy cloudlinux 7 1 0
    legacy amzn 2 1 0
else
    echo "skip: real nft on PATH, monitor-only legacy case not exercised"
fi
echo "Installer OS detection: all checks passed."
