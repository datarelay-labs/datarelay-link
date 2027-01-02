#!/usr/bin/env bash
# AP-1: frpc.toml carries FRP's native transport.proxyURL only for this Agent.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

export FRP_CLIENT_SOURCED=1
export FRP_HEALTH_CHECK_PY="$ROOT/lib/frp_health_check.py"
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

# The proxy belongs to the Agent whose frpc.toml this is, also when the file is rendered elsewhere first.
AGENT_DIR="$WORKDIR/a"
frp_client_toml_path() { printf '%s\n' "$AGENT_DIR/frpc.toml"; }

SERVICES="$WORKDIR/services.json"
cat >"$SERVICES" <<'EOF'
[{"id":"ssh","name":"SSH","protocol":"tcp","local_ip":"127.0.0.1","local_port":22,"remote_port":6002,"preset":"ssh"}]
EOF

# 1. No saved proxy: output has no proxy line (existing behavior unchanged).
D1="$WORKDIR/a"; mkdir -p "$D1"
render_frpc_toml "$D1/frpc.toml" "203.0.113.10" "443" "dummy-token" "host-a" "$SERVICES"
grep -q 'proxyURL' "$D1/frpc.toml" && fail "direct Agent must not get proxyURL"
pass "no proxy -> no proxyURL"

# 2. Saved proxy next to the config: native FRP proxy line, still 0600.
D2="$WORKDIR/b"; mkdir -p "$D2" "$WORKDIR/stage"; AGENT_DIR="$D2"
python3 - "$D2" <<'PY'
import json, os, sys
from pathlib import Path
p = Path(sys.argv[1]) / "agent-proxy.json"
p.write_text(json.dumps({"version": 1, "url": "http://alice:p%40ss@10.10.10.100:8080"}))
os.chmod(p, 0o600)
PY
render_frpc_toml "$D2/frpc.toml" "203.0.113.10" "443" "dummy-token" "host-a" "$SERVICES"
grep -qx 'transport.proxyURL = "http://alice:p%40ss@10.10.10.100:8080"' "$D2/frpc.toml" \
  || fail "proxyURL line missing"
grep -q 'transport.tls.enable = true' "$D2/frpc.toml" || fail "tls.enable lost"
[[ "$(python3 -c 'import os,stat,sys;print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$D2/frpc.toml")" == 0o600 ]] \
  || fail "frpc.toml mode"
render_frpc_toml "$WORKDIR/stage/frpc.toml" "203.0.113.10" "443" "dummy-token" "host-a" "$SERVICES"
cmp -s "$WORKDIR/stage/frpc.toml" "$D2/frpc.toml" || fail "a file rendered in a staging directory lost the proxy"
pass "saved proxy -> transport.proxyURL"

# 3. WSS transport keeps trust settings and gains the proxy line.
WSS_ROOT="$WORKDIR/wss-client"; mkdir -p "$WSS_ROOT/etc/drlink"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'MIIBdummy' '-----END CERTIFICATE-----' >"$WSS_ROOT/etc/drlink/allocator-ca.crt"
export FRP_CLIENT_TEST_ROOT="$WSS_ROOT"
render_frpc_toml "$D2/frpc-wss.toml" "203.0.113.10" "443" "dummy-token" "host-a" "$SERVICES" wss
grep -q 'transport.protocol = "wss"' "$D2/frpc-wss.toml" || fail "wss protocol"
grep -q 'transport.tls.trustedCaFile' "$D2/frpc-wss.toml" || fail "wss trust"
grep -q 'transport.proxyURL = "http://alice' "$D2/frpc-wss.toml" || fail "wss proxyURL"
unset FRP_CLIENT_TEST_ROOT
pass "wss + proxy"

# 4. Unreadable proxy file fails closed: no config is written.
D3="$WORKDIR/c"; mkdir -p "$D3"; AGENT_DIR="$D3"
echo '{broken' >"$D3/agent-proxy.json"
if render_frpc_toml "$D3/frpc.toml" "203.0.113.10" "443" "dummy-token" "host-a" "$SERVICES" 2>"$WORKDIR/err"; then
  fail "corrupt proxy store must fail"
fi
[[ ! -e "$D3/frpc.toml" ]] || fail "no config may be written on proxy error"
pass "corrupt store fails closed"
