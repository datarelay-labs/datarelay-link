#!/usr/bin/env bash
# Static guards for tests/run-real-e2e.sh (no hosts contacted).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F="$ROOT/tests/run-real-e2e.sh"
fail=0
bad() { echo "FAIL $*"; fail=1; }

bash -n "$F" || bad "syntax"

# uninstall_reinstall must release the stale Managed Host record before re-enrollment.
body="$(awk '/^scenario_uninstall_reinstall\(\)/{f=1} f{print} f&&/^}/{exit}' "$F")"
rel="$(grep -n 'unset managed-host' <<<"$body" | head -1 | cut -d: -f1 || true)"
zt="$(grep -n 'create_zero_touch' <<<"$body" | head -1 | cut -d: -f1 || true)"
[[ -n "$rel" && -n "$zt" && "$rel" -lt "$zt" ]] || bad "uninstall_reinstall lacks release step before zero-touch re-enrollment"

# Profile adapters must not pin stale host identity or tunnel account for Rocky profiles.
for prof in rocky8 rocky9; do
  blk="$(awk -v p="$prof" '$0 ~ "^[[:space:]]*"p"[|)]|\\|"p"[|)]" {f=1} f{print} f&&/;;/{exit}' "$F")"
  grep -q 'localhost.localdomain' <<<"$blk" && bad "$prof pins localhost.localdomain"
  grep -q 'TUNNEL_SSH_USER:-root' <<<"$blk" && bad "$prof pins tunnel user root"
done
[[ $fail -eq 0 ]] && echo "PASS real-e2e harness static guards"
exit $fail
