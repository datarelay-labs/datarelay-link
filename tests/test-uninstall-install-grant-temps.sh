#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
TREE="$WORK/tree"
mkdir -p "$TREE/var/lib/drlink" "$TREE/etc/frp"
touch "$TREE/etc/frp/server_token"
printf '{}\n' >"$TREE/var/lib/drlink/install-grants.json"
: >"$TREE/var/lib/drlink/install-grants.json.lock"
printf partial >"$TREE/var/lib/drlink/install-grants.json.interrupted.tmp"
export FRP_UNINSTALL_TEST_ROOT="$TREE" FRP_UNINSTALL_HOOK_SKIP_SYSTEMD=1 FRP_PURGE_CONFIRM=yes
"$ROOT/uninstall-server.sh" --yes >"$WORK/uninstall.out" 2>"$WORK/uninstall.err"
[[ ! -e "$TREE/var/lib/drlink/install-grants.json.interrupted.tmp" ]] || {
  echo "FAIL uninstall left grant store temporary data" >&2
  exit 1
}
[[ ! -e "$TREE/var/lib/drlink/install-grants.json" && ! -e "$TREE/var/lib/drlink/install-grants.json.lock" ]] || {
  echo "FAIL uninstall left grant store records or lock" >&2
  exit 1
}
echo PASS_UNINSTALL_INSTALL_GRANT_TEMP_CLEANUP
