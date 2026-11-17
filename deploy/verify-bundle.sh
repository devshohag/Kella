#!/bin/sh
set -eu
[ $# -eq 2 ] || { echo "Usage: $0 RELEASE_DIRECTORY TRUSTED_PUBLIC_KEY" >&2; exit 2; }
bundle=$1
public_key=$2
openssl pkeyutl -verify -rawin -pubin -inkey "$public_key" -in "$bundle/release.json" -sigfile "$bundle/release.sig"
python3 - "$bundle" <<'PY'
import hashlib, json, pathlib, re, sys

root = pathlib.Path(sys.argv[1]).resolve(strict=True)
data = json.loads((root / "release.json").read_text(encoding="ascii"))
if (data.get("schema"), data.get("commandProtocol"), data.get("configSchema")) != (1, 2, 1):
    raise SystemExit("Unsupported release manifest.")
for name, sha in sorted(data["files"].items()):
    path = root / name
    if not path.resolve().is_relative_to(root) or path.is_symlink() or not re.fullmatch("[0-9a-f]{64}", sha):
        raise SystemExit("Unsafe artifact reference.")
    with path.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != sha:
            raise SystemExit(f"Checksum mismatch: {name}")
    print(f"{name}: OK")
PY
