#!/usr/bin/env bash
# Fresh Server install must leave the control DB and the Internet Access
# runtime projection readable by the drlink-egress service user. Otherwise the
# Egress gateway cannot open drlink.db, reports policy_healthy=false and the
# doctor fails EGRESS_EFFECTIVE_CONFIG / EGRESS_TCP_EFFECTIVE (Internet Access
# effective policy is unhealthy) although the rules are stored in the DB.
# Isolated test root only; no live system is touched.
set -euo pipefail

unset FRP_UPDATE_ROOT FRP_DEPLOY_TEST_ROOT FRP_SERVER_TEST_ROOT \
  FRP_CLIENT_TEST_ROOT FRP_UNINSTALL_TEST_ROOT FRP_ROLE_TEST_ROOT || true

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/frp-common.sh
. "$ROOT/lib/frp-common.sh"
export FRP_SERVER_SOURCED=1
# shellcheck source=../install-server.sh
. "$ROOT/install-server.sh"

if [[ "$(id -u)" -ne 0 ]] || ! getent passwd drlink-egress >/dev/null 2>&1; then
  echo "SKIP INSTALL_EGRESS_DB_READABLE (root and drlink-egress user required)"
  exit 0
fi

WORKDIR="$(mktemp -d)"
chmod 0755 "$WORKDIR"  # as "/" is: the services without root have to come through
trap 'rm -rf "$WORKDIR"' EXIT
fail() { echo "FAIL $1" >&2; exit 1; }

cat >"$WORKDIR/frps" <<'DUMMY'
#!/usr/bin/env bash
if [[ "${1:-}" == "--version" ]]; then echo "frps version 0.71.0"; exit 0; fi
exit 0
DUMMY
chmod 0755 "$WORKDIR/frps"

SRV="$WORKDIR/server-fresh"
mkdir -p "$SRV"
export FRP_SERVER_TEST_ROOT="$SRV"
export FRP_PUBLIC_HOST='203.0.113.10'
export FRP_PUBLIC_HOSTNAME=""
export FRP_INTERNAL_IP=10.0.0.1
export FRP_CONTROL_PUBLIC_PORT=443 FRP_CONTROL_LISTEN_PORT=443
export FRP_ALLOCATOR_PUBLIC_PORT=6099 FRP_ALLOCATOR_LISTEN_PORT=6099
export FRP_PORT_START=6000 FRP_PORT_END=6098
export FRP_INSTALL_HOOK_NEW_BINARY="$WORKDIR/frps"
export FRP_INSTALL_HOOK_SKIP_SYSTEMD=1
unset FRP_SERVER_CONFIG FRP_PKI_DIR || true

if ! frp_server_main >"$WORKDIR/out" 2>"$WORKDIR/err"; then
  cat "$WORKDIR/out" "$WORKDIR/err" >&2
  fail "fresh server install"
fi

# drlink-egress must be able to read the SQLite SSOT and the Internet Access
# runtime projection. Ask the account itself, whatever grants the right.
egress_can_read() { runuser -u drlink-egress -- cat -- "$1" >/dev/null; }

DB="$SRV/var/lib/drlink/drlink.db"
[[ -f "$DB" ]] || fail "control DB missing after fresh install"
for p in "$DB" "$DB-wal" "$DB-shm" "$SRV/var/lib/drlink/runtime/internet-access.json"; do
  [[ -f "$p" ]] || continue
  egress_can_read "$p" || fail "drlink-egress cannot read $(basename "$p") after fresh install"
done
# Least privilege stays intact: other-readable bits and critical inventory.
python3 - "$DB" "$SRV/var/lib/drlink/runtime/client-inventory.json" <<'PY' || fail "permissions widened"
import os, stat, sys
db, inv = sys.argv[1:3]
assert stat.S_IMODE(os.stat(db).st_mode) & 0o007 == 0, "DB world-accessible"
if os.path.exists(inv):
    st = os.stat(inv)
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == 0, "inventory not root-only"
PY
echo "PASS INSTALL_EGRESS_DB_READABLE"
echo "INSTALL_EGRESS_DB_READABLE_TEST=PASS"
