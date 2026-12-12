#!/usr/bin/env bash
# macOS ships Bash 3.2. Client-side scripts must not use Bash 4+-only features.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { echo "FAIL $*" >&2; exit 1; }

# Product paths that can run under Darwin system Bash 3.2.
files=(
  "$ROOT/tools/frp-client"
  "$ROOT/tools/drlink"
  "$ROOT/tools/frpctl"
  "$ROOT/lib/frp-client-common.sh"
  "$ROOT/lib/frp-macos.sh"
  "$ROOT/lib/frp-common.sh"
  "$ROOT/lib/frp-doctor-common.sh"
  "$ROOT/install-client.sh"
  "$ROOT/uninstall-client.sh"
)

missing=0
for f in "${files[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "MISSING $f" >&2
    missing=1
  fi
done
[[ "$missing" -eq 0 ]] || fail "expected client shell files missing"

# Bash 4+/5 constructs that break on macOS /bin/bash 3.2.
# Includes nameref (local -n / declare -n), associative arrays, mapfile,
# and case-folding expansions.
hits="$(
  grep -nE \
    '[[:space:]](mapfile|readarray)[[:space:]]|declare -A |local -n |declare -n |\$\{[A-Za-z_][A-Za-z0-9_]*,,\}|\$\{[A-Za-z_][A-Za-z0-9_]*\^\^\}' \
    "${files[@]}" \
    || true
)"
if [[ -n "$hits" ]]; then
  printf '%s\n' "$hits" >&2
  fail "client-side scripts contain Bash 4+-only features (nameref/mapfile/assoc/casefold)"
fi

# Bash 4.1+ {var} descriptor allocation (exec {fd}>file) is a syntax error on
# Bash 3.2. The only permitted client-side use is the flock-guarded
# FRP_CLIENT_LOCK_FD path, which never runs on Darwin: it is gated by
# frp_client_flock_usable (checked below), so a Homebrew flock cannot enable it.
fd_hits="$(
  grep -nE 'exec[[:space:]]+\{[A-Za-z_][A-Za-z0-9_]*\}' "${files[@]}" \
    | grep -v 'FRP_CLIENT_LOCK_FD' \
    || true
)"
if [[ -n "$fd_hits" ]]; then
  printf '%s\n' "$fd_hits" >&2
  fail "client-side scripts contain Bash 4.1+ {var} descriptor allocation"
fi
grep -q '^frp_client_flock_usable() {' "$ROOT/lib/frp-client-common.sh" \
  || fail "frp_client_flock_usable (Darwin gate for flock locking) is missing"
probes="$(grep -c 'command -v flock' "$ROOT/lib/frp-client-common.sh" || true)"
[[ "$probes" == 1 ]] || fail "flock availability must only be probed via frp_client_flock_usable (found $probes probes)"
echo "MACOS_BASH32_FLOCK_DARWIN_GATE=PASS"
echo "MACOS_BASH32_NO_VAR_FD=PASS"

echo "MACOS_BASH32_CLIENT_TEST=PASS"
echo "MACOS_BASH32_STATIC_COMPAT=PASS"
