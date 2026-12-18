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

reject() { # id version
    printf 'ID=%s\nVERSION_ID="%s"\n' "$1" "$2" > "$scratch/os-release"
    if out=$(KELLA_OS_RELEASE_FILE="$scratch/os-release" sh "$installer" --verify-only 2>&1); then
        echo "FAIL: $1 $2 accepted: $out" >&2; exit 1
    fi
    case "$out" in
        *'Debian 11/12/13'*'AlmaLinux/Rocky/RHEL 8/9/10'*) echo "ok: $1 $2 rejected with matrix" ;;
        *) echo "FAIL: $1 $2 error lacks supported matrix: $out" >&2; exit 1 ;;
    esac
}
reject debian 10
reject ubuntu 18.04
reject almalinux 7
reject arch ''
reject alpine 3.19
echo "Installer OS detection: all checks passed."
