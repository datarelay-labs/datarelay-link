#!/usr/bin/env bash
# Run the public distro smoke against a local 2.4 server model only.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SMOKE_SCRIPT="${LIVE_DISTRO_SMOKE_SCRIPT:-$ROOT/tests/live-distro-smoke.sh}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"
mkdir -p "$BIN"

cat >"$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
set -eu
if [[ "$1" == --version ]]; then echo 'systemd 255'; exit 0; fi
if [[ "$1" == show && "$2" == -p && "$3" == LoadState ]]; then
  case "$5" in
    drlink-server|drlink-allocator) echo loaded ;;
    *) echo not-found ;;
  esac
  exit 0
fi
if [[ "$1" == is-enabled ]]; then
  case "$2" in drlink-server|drlink-allocator) echo enabled; exit 0;; esac
  exit 1
fi
if [[ "$1" == is-active ]]; then
  case "$2" in
    drlink-server) [[ "${SMOKE_SERVER_STATE:-active}" == active ]] && echo active || echo inactive ;;
    drlink-allocator) echo active ;;
    *) echo inactive ;;
  esac
  exit 0
fi
if [[ "$1" == cat ]]; then echo '[Unit]'; exit 0; fi
if [[ "$1" == show ]]; then echo 'LoadState=loaded'; exit 0; fi
echo "unexpected systemctl $*" >&2
exit 90
STUB
cat >"$BIN/drlink" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  'show status') echo 'Status: healthy'; exit 0 ;;
  'system diagnostics') echo 'Diagnostics: healthy'; exit 0 ;;
  *) echo "unexpected drlink $*" >&2; exit 91 ;;
esac
STUB
cat >"$BIN/journalctl" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
cat >"$BIN/systemd-detect-virt" <<'STUB'
#!/usr/bin/env bash
echo none
STUB
cat >"$BIN/curl" <<'STUB'
#!/usr/bin/env bash
echo "unexpected network probe $*" >&2
exit 92
STUB
chmod 700 "$BIN"/*

healthy="$WORK/healthy.out"
PATH="$BIN:$PATH" bash "$SMOKE_SCRIPT" >"$healthy" 2>&1
grep -qx 'HOST_ROLE=server' "$healthy" || { cat "$healthy"; echo 'missing 2.4 server role' >&2; exit 1; }
grep -qx 'PASS drlink-server' "$healthy" || { cat "$healthy"; echo '2.4 server unit did not pass' >&2; exit 1; }
grep -qx 'PASS drlink-allocator' "$healthy" || { cat "$healthy"; echo 'allocator unit did not pass' >&2; exit 1; }
grep -qx 'PASS drlink_status' "$healthy" || { cat "$healthy"; echo 'drlink status did not pass' >&2; exit 1; }
grep -qx 'PASS drlink_diagnostics' "$healthy" || { cat "$healthy"; echo 'diagnostics did not pass' >&2; exit 1; }
if grep -q '^FAIL ' "$healthy"; then cat "$healthy"; echo 'healthy server emitted FAIL' >&2; exit 1; fi

stopped="$WORK/stopped.out"
PATH="$BIN:$PATH" SMOKE_SERVER_STATE=inactive \
  bash "$SMOKE_SCRIPT" >"$stopped" 2>&1
grep -q '^FAIL drlink-server enabled=enabled active=inactive$' "$stopped" \
  || { cat "$stopped"; echo 'stopped server was not reported as failure' >&2; exit 1; }
# The collector only reports; the release step is what refuses. Run that very command.
if [[ "$SMOKE_SCRIPT" == "$ROOT/tests/live-distro-smoke.sh" ]]; then
  python3 - "$ROOT/.engineering/release.yaml" >"$WORK/release-step.sh" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
print(re.search(r"(?m)^public_smoke_command: (.+(?:\n  .+)*)", text).group(1).replace("\n  ", " "))
PY
  (cd "$ROOT" && PATH="$BIN:$PATH" bash "$WORK/release-step.sh") >"$WORK/step.out" 2>&1 \
    || { cat "$WORK/step.out"; echo 'release step refused a healthy server' >&2; exit 1; }
  if (cd "$ROOT" && PATH="$BIN:$PATH" SMOKE_SERVER_STATE=inactive bash "$WORK/release-step.sh") >"$WORK/step.out" 2>&1; then
    echo 'release step accepted a stopped server' >&2; exit 1
  fi
fi
echo 'LIVE_DISTRO_SMOKE_BEHAVIOR_TEST=PASS'
