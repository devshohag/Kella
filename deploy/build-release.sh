#!/usr/bin/env bash
# Build a signed, versioned release into a new directory. The operator supplies an Ed25519 key.
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "Usage: $0 VERSION OUTPUT_DIR [--agents-only]" >&2
    exit 2
fi
version=$1
destination=$2
mode=${3:-full}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]] || { echo "Invalid release version." >&2; exit 2; }
[[ $mode == full || $mode == --agents-only ]] || { echo "Unknown build mode." >&2; exit 2; }
: "${KELLA_RELEASE_SIGNING_KEY:?Set KELLA_RELEASE_SIGNING_KEY to an Ed25519 private PEM outside the checkout.}"
[[ -f $KELLA_RELEASE_SIGNING_KEY ]] || { echo "Signing key is unavailable." >&2; exit 2; }
for executable in go openssl python3; do command -v "$executable" >/dev/null; done
root=$(cd "$(dirname "$0")/.." && pwd)
destination=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "$destination")
key=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$KELLA_RELEASE_SIGNING_KEY")
case "$key" in
    "$root"/*) echo "Store the private key outside the checkout." >&2; exit 2;;
esac
[[ ! -e $destination ]] || { echo "Output directory already exists." >&2; exit 2; }
openssl pkey -in "$key" -text_pub -noout | grep -q 'ED25519 Public-Key'
mkdir -p "$(dirname "$destination")"
stage=$(mktemp -d "${destination}.partial.XXXXXX")
[[ $stage == "$destination".partial.* ]] || exit 1
trap 'rm -rf -- "$stage"' EXIT

build_agent() {
    local platform=$1 architecture=$2 filename=$3
    local flags="-s -w -X github.com/devshohag/kella/agent/internal/agent.Version=$version"
    (
        cd "$root/agent"
        GOOS=$platform GOARCH=$architecture CGO_ENABLED=0 go build -trimpath -ldflags "$flags" -o "$stage/$filename" ./cmd/kella-agent
    )
}
build_agent linux amd64 kella-agent-linux-amd64
build_agent linux arm64 kella-agent-linux-arm64
build_agent windows amd64 kella-agent-windows-amd64.exe
cp "$root/deploy/install.sh" "$root/deploy/install-windows.ps1" "$root/deploy/release-verify.sh" "$root/deploy/update-agent.sh" "$root/deploy/verify-bundle.sh" "$root/deploy/kella-agent.service" "$stage/"
mkdir "$stage/kubernetes"
cp "$root/deploy/kubernetes/"*.yaml "$stage/kubernetes/"
sed "s|image: kella-operator:local|image: kella-operator:$version|" "$root/deploy/kubernetes/operator.yaml" >"$stage/kubernetes/operator.yaml"
mkdir "$stage/docs"
for file in SUPPORT-MATRIX.md OPERATOR-GUIDE.md DEPLOYMENT-HANDOFF.md SPEC.md ROADMAP.md; do
    cp "$root/docs/$file" "$stage/docs/"
done
mkdir "$stage/docs/evidence"
cp "$root/docs/evidence/PHASE-10.md" "$stage/docs/evidence/"
cp "$root/deploy/windows-agent.example.yaml" "$stage/"

if [[ $mode == full ]]; then
    docker build -t "kella-api:$version" --build-arg PROJECT=Kella.Api "$root/backend"
    docker build -t "kella-worker:$version" --build-arg PROJECT=Kella.Worker "$root/backend"
    docker build -t "kella-web:$version" "$root/web"
    docker build -t "kella-operator:$version" --build-arg VERSION="$version" -f "$root/deploy/kubernetes/Dockerfile" "$root"
    docker image save --output "$stage/kella-images.tar" "kella-api:$version" "kella-worker:$version" "kella-web:$version" "kella-operator:$version"
    mkdir "$stage/central"
    for file in compose.yml Caddyfile roles.sh backup.sh restore-drill.sh retention.sh prepare-partitions.sh recover-events.sql central.env.example providers.env.example; do
        cp "$root/deploy/central/$file" "$stage/central/"
    done
    cp "$root/deploy/postgres-runtime-grants.sql" "$stage/"
fi

python3 - "$stage" "$version" "$mode" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
files = {}
for path in sorted(root.rglob("*")):
    if path.is_file():
        with path.open("rb") as source:
            files[path.relative_to(root).as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
(root / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest in files.items()), encoding="ascii")
files["SHA256SUMS"] = hashlib.sha256((root / "SHA256SUMS").read_bytes()).hexdigest()
manifest = {"schema": 1, "version": sys.argv[2], "commandProtocol": 2, "configSchema": 1,
            "imagesIncluded": sys.argv[3] == "full", "files": files}
(root / "release.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="ascii")
PY
openssl pkeyutl -sign -rawin -inkey "$key" -in "$stage/release.json" -out "$stage/release.sig"
openssl pkey -in "$key" -pubout -out "$stage/release-public.pem"
openssl pkeyutl -verify -rawin -pubin -inkey "$stage/release-public.pem" -in "$stage/release.json" -sigfile "$stage/release.sig"
mv -T -- "$stage" "$destination"
trap - EXIT
printf 'Release %s written to %s\n' "$version" "$destination"
