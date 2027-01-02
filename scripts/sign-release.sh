#!/usr/bin/env bash
# Sign SHA256SUMS of the checked-out release: scripts/sign-release.sh PRIVATE_KEY.pem
# The public half must be in lib/release-keys.pem already: a release is accepted by the keys of the
# version that is installed, not by the ones it brings.
set -euo pipefail
cd "$(dirname "$0")/.."
key="${1:?usage: scripts/sign-release.sh PRIVATE_KEY.pem}"
public="$(openssl pkey -in "$key" -pubout)"
python3 - "$public" lib/release-keys.pem <<'PY' || { echo "ERROR: lib/release-keys.pem does not have the public half of this key" >&2; exit 1; }
import sys
raise SystemExit(sys.argv[1].strip() not in open(sys.argv[2], encoding="ascii").read())
PY
openssl dgst -sha256 -sign "$key" -out SHA256SUMS.sig SHA256SUMS
echo "Signed: SHA256SUMS.sig"
