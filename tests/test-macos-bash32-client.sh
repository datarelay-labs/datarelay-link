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
  "$ROOT/tools/frp-update"
  "$ROOT/tools/frp-upstream"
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
# FRP_UPDATE_LOCK_FD of frp-update belongs to the Server role, which is Linux only.
fd_hits="$(
  grep -nE 'exec[[:space:]]+\{[A-Za-z_][A-Za-z0-9_]*\}' "${files[@]}" \
    | grep -v 'FRP_CLIENT_LOCK_FD\|FRP_UPDATE_LOCK_FD' \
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
# Behavioural proof of the Darwin gate (not just a grep): fake uname/flock on PATH.
GATE_TMP="$(mktemp -d)"
trap 'rm -rf "$GATE_TMP"' EXIT
mkdir -p "$GATE_TMP/darwin" "$GATE_TMP/linux" "$GATE_TMP/linux-noflock"
for d in darwin linux linux-noflock; do
  printf '#!/bin/sh\nprintf %%s %s\n' "$([ "$d" = darwin ] && echo Darwin || echo Linux)" >"$GATE_TMP/$d/uname"
  chmod +x "$GATE_TMP/$d/uname"
done
printf '#!/bin/sh\nexit 0\n' >"$GATE_TMP/darwin/flock"
printf '#!/bin/sh\nexit 0\n' >"$GATE_TMP/linux/flock"
chmod +x "$GATE_TMP/darwin/flock" "$GATE_TMP/linux/flock"
GATE_FN="$(sed -n '/^frp_client_flock_usable() {/,/^}/p' "$ROOT/lib/frp-client-common.sh")"
[[ -n "$GATE_FN" ]] || fail "frp_client_flock_usable body not found"
gate() {
  # $1 = fake bin dir. Only that dir plus the shell's own builtins are on PATH.
  PATH="$GATE_TMP/$1" "$BASH" -c "$GATE_FN"$'
'"frp_client_flock_usable"
}
if gate darwin; then fail "Darwin with a flock on PATH must still use the mkdir lock"; fi
gate linux || fail "Linux with flock must use flock"
if gate linux-noflock; then fail "Linux without flock must fall back to the mkdir lock"; fi
echo "MACOS_BASH32_FLOCK_GATE_BEHAVIOUR=PASS"
echo "MACOS_BASH32_FLOCK_DARWIN_GATE=PASS"
echo "MACOS_BASH32_NO_VAR_FD=PASS"

# Bash 3.2 / <=4.3 + set -u: expanding an empty array as "${a[@]}" is an unbound-variable
# error. Every array that is initialised empty (a=()) must be expanded as
# ${a[@]+"${a[@]}"} wherever it can still be empty.
python3 -B - "${files[@]}" <<'PY' || fail "unguarded empty-array expansion (Bash 3.2 set -u)"
import re
import sys

decl = re.compile(r'(?:local\s+|declare\s+(?:-[a-zA-Z]+\s+)?)?([A-Za-z_][A-Za-z0-9_]*)=\(\s*\)')
use = re.compile(r'(?<!\+)"\$\{([A-Za-z_][A-Za-z0-9_]*)\[@\]\}"')
bad = []
for path in sys.argv[1:]:
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    empties = {m.group(1) for ln in lines
               if not ln.lstrip().startswith("#") for m in [decl.search(ln)] if m}
    for no, ln in enumerate(lines, 1):
        if ln.lstrip().startswith("#"):
            continue
        for m in use.finditer(ln):
            if m.group(1) in empties:
                bad.append("%s:%d:%s" % (path, no, m.group(1)))
if bad:
    sys.stderr.write("\n".join(bad) + "\n")
    raise SystemExit(1)
PY
echo "MACOS_BASH32_EMPTY_ARRAY_GUARDS=PASS"

echo "MACOS_BASH32_CLIENT_TEST=PASS"
echo "MACOS_BASH32_STATIC_COMPAT=PASS"
