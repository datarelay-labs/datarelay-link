#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/root"
cat >"$WORK/bin/drlink" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "show network-object" ]]; then
  if [[ "${MARKER_PRESENT:-0}" == 1 ]]; then echo present; exit 0; fi
  echo 'ERROR: Object not found'; exit 1
fi
if [[ "$1 $2" == "show managed-hosts" || "$1 $2" == "show managed-host" ]]; then
  [[ "${HOST_FAIL:-0}" == 0 ]] || exit 1
  echo host
  exit 0
fi
if [[ "$1 $2" == "system diagnostics" ]]; then
  [[ "${DIAG_FAIL:-0}" == 0 ]]
  exit $?
fi
exit 2
STUB
cat >"$WORK/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
cat >"$WORK/bin/ssh" <<'STUB'
#!/usr/bin/env bash
echo 'ssh is not part of the local restore predicate' >&2
exit 99
STUB
chmod +x "$WORK/bin/ssh" "$WORK/bin/systemctl" "$WORK/bin/drlink"
export PATH="$WORK/bin:$PATH" DRLINK_E2E_VERIFY_ROOT="$WORK/root"
source "$ROOT/tests/lib/e2e-restore-verification.sh"

e2e_verify_restored_state marker ''
if MARKER_PRESENT=1 e2e_verify_restored_state marker ''; then
  echo 'marker remaining was accepted' >&2
  exit 1
fi
if DIAG_FAIL=1 e2e_verify_restored_state marker ''; then
  echo 'diagnostic failure was accepted' >&2
  exit 1
fi
touch "$WORK/root/var-lib-never-used" 2>/dev/null || true
mkdir -p "$WORK/root/var/lib/drlink"
touch "$WORK/root/var/lib/drlink/client-update-pending.json"
if e2e_verify_restored_state marker ''; then
  echo 'pending update marker was accepted' >&2
  exit 1
fi
echo 'PASS restore verification positive and negative controls'
