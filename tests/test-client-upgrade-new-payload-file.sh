#!/usr/bin/env bash
# Regression: an Agent update must install files that the NEW payload adds even
# though the OLD installed payload manifest does not list them. The install list
# must come from the staged payload, never from the live (pre-update) one;
# otherwise verify (which reads the replaced manifest) fails and rolls back.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export FRP_TEST_UNAME_S=Darwin
export FRP_MACOS_STATE_ROOT="$TMP/state"
export FRP_MACOS_PREFIX="$TMP/prefix"
export FRP_CLIENT_TEST_ROOT="$TMP/root"
. "$ROOT/lib/frp-client-common.sh"

NEWFILE="drlink_agent_jobs.py"
grep -qx "$NEWFILE" < <(frp_agent_lib_payload_files "$ROOT/lib") || {
  echo "FAIL: fixture assumption broken: $NEWFILE is not in the current payload" >&2
  exit 1
}

# Live (old) install: previous payload manifest without the newly added file.
live_lib="$(frp_client_lib_dir)"
mkdir -p "$live_lib"
cp -a "$ROOT/lib/." "$live_lib/"
rm -f "$live_lib/$NEWFILE"
python3 - "$live_lib/drlink_agent_payload.py" "$NEWFILE" <<'PY'
import sys
path, name = sys.argv[1], sys.argv[2]
text = open(path).read()
needle = '"%s",' % name
if needle not in text:
    raise SystemExit("fixture: manifest entry not found")
open(path, "w").write(text.replace(needle, "", 1))
PY
# The running updater is the OLD installed code: re-source it from the live lib
# so its default payload-manifest lookup resolves to the old manifest.
unset FRP_CLIENT_COMMON_LOADED
. "$live_lib/frp-client-common.sh"
if grep -qx "$NEWFILE" < <(frp_agent_lib_payload_files); then
  echo "FAIL: fixture: old live manifest must not list $NEWFILE" >&2
  exit 1
fi

staged="$TMP/staged"
frp_client_upgrade_stage "$ROOT" "$staged"
frp_client_upgrade_install_staged "$staged"
frp_client_upgrade_verify_files_only() {
  local live rel mode src
  while IFS=: read -r rel mode src; do
    [[ -n "$rel" ]] || continue
    live="$(frp_client_path "/${rel}")"
    [[ -f "$live" ]] || { echo "FAIL: upgraded file missing: ${live}" >&2; return 1; }
  done < <(frp_client_upgrade_destinations)
}
frp_client_upgrade_verify_files_only
[[ -f "$live_lib/$NEWFILE" ]] || { echo "FAIL: new payload file not installed" >&2; exit 1; }
echo "PASS: update installs files added by the new payload"
