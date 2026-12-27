#!/usr/bin/env bash
# CORE-001: Egress port must stay outside the published service pool;
# infrastructure ports are reserved from allocation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 - "$ROOT" <<'PY' || fail "infra ports unit checks"
import importlib.util
import sys
from pathlib import Path

root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "frp_infrastructure_ports", root / "lib" / "frp_infrastructure_ports.py"
)
infra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(infra)

assert infra.DEFAULT_EGRESS_LISTEN_PORT == 6102
assert not (6000 <= infra.DEFAULT_EGRESS_LISTEN_PORT <= 6098)

cfg = {
    "port_start": 6000,
    "port_end": 6098,
    "allocator_listen_port": 6099,
    "frp_control_listen_port": 443,
    "listen_port": 6099,
    "egress_listen_port": 6102,
    "access_plugin_addr": "127.0.0.1:6101",
}
protected = infra.infrastructure_ports(cfg)
assert 6102 in protected
assert 6101 in protected
assert 6099 in protected
assert 443 in protected
assert 6103 in protected, "the MCP service"
assert not infra.infrastructure_ports_in_service_range(cfg)
assert 6103 in infra.infrastructure_ports_in_service_range(dict(cfg, port_end=6199))

# Custom egress inside pool is detected as colliding.
cfg2 = dict(cfg)
cfg2["egress_listen_port"] = 6080
assert 6080 in infra.infrastructure_ports_in_service_range(cfg2)

# Upgrade fail-closed when published service owns egress port.
registry = {
    "schema_version": 2,
    "clients": {
        "m1": {
            "mgmt_status": "enrolled",
            "services": {"ssh": {"remote_port": 6102, "name": "ssh"}},
        }
    },
}
try:
    infra.assert_egress_not_owned_by_service(cfg, registry)
    raise SystemExit("expected collision")
except RuntimeError as exc:
    assert "already owned" in str(exc)

# Allocator never allocates infrastructure ports.
aspec = importlib.util.spec_from_file_location(
    "frp_port_allocator", root / "server" / "frp-port-allocator.py"
)
alloc_mod = importlib.util.module_from_spec(aspec)
aspec.loader.exec_module(alloc_mod)

allocator = object.__new__(alloc_mod.Allocator)
allocator.cfg = dict(cfg, egress_listen_port=6080)
# The host's own ports play no part here: only used and protected ports refuse one.
alloc_mod.port_is_available = lambda port: True
assert allocator.allocate_port(set(), start=6080, end=6081) == 6081
try:
    port = allocator.allocate_port({6081}, start=6080, end=6081)
except alloc_mod.PortRangeExhausted:
    pass
else:
    raise SystemExit("the Internet Access port %s was given to a Remote Service" % port)
allocator.cfg = dict(cfg)
for infrastructure in (6099, 6101, 6102):
    try:
        port = allocator.allocate_port(set(), start=infrastructure, end=infrastructure)
    except alloc_mod.PortRangeExhausted:
        continue
    raise SystemExit("infrastructure port %s was given to a Remote Service" % port)

print("EGRESS_PORT_NOT_IN_SERVICE_POOL=PASS")
print("INFRASTRUCTURE_PORTS_RESERVED=PASS")
print("UPGRADE_EGRESS_PORT_COLLISION_FAIL_CLOSED=PASS")
PY

# Installer rejects egress inside service range.
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
export FRP_SERVER_SOURCED=1
# shellcheck source=../install-server.sh
. "$ROOT/install-server.sh"
unset FRP_PUBLIC_IP FRP_PUBLIC_HOST FRP_INTERNAL_IP FRP_CONTROL_PORT \
  FRP_CONTROL_PUBLIC_PORT FRP_CONTROL_LISTEN_PORT \
  FRP_PORT_START FRP_PORT_END FRP_ALLOCATOR_PORT \
  FRP_ALLOCATOR_PUBLIC_PORT FRP_ALLOCATOR_LISTEN_PORT \
  FRP_ALLOCATOR_URL FRP_ALLOCATOR_PUBLIC_URL FRP_CLIENT_INSTALLER_URL \
  FRP_SERVER_CONFIG FRP_EGRESS_LISTEN_PORT || true
export FRP_PUBLIC_HOST=203.0.113.10
# Ensure this negative preflight reaches egress-range validation even when a
# runner's inherited controlling TTY would otherwise prompt for fresh-setup
# fields (or in a noninteractive CI shell).
export FRP_PUBLIC_HOSTNAME=""
export FRP_INTERNAL_IP="192.0.2.10"
export FRP_DEPLOYMENT_MODE="direct"
export FRP_EGRESS_LISTEN_PORT=6080
export FRP_PORT_START=6000
export FRP_PORT_END=6098
export FRP_SERVER_CONFIG="$WORKDIR/missing.json"
if (
  # CI and local developer terminals must exercise the same noninteractive
  # negative validation; never let an inherited /dev/tty steal input.
  frp_has_tty() { return 1; }
  load_existing_server_config
  resolve_server_settings
) >/dev/null 2>"$WORKDIR/egress-range.err"; then
  fail "egress listen in service range should fail"
fi
# The public product labels egress as Internet Access. Accept that canonical
# operator-facing term while still requiring the invalid range to be rejected.
grep -Eqi '(Internet Access|egress)' "$WORKDIR/egress-range.err" || { cat "$WORKDIR/egress-range.err" >&2; fail "Internet Access range message"; }
pass "installer rejects egress inside published range"

# Consistency: active defaults must not diverge across modules/docs fixtures.
python3 - "$ROOT" <<'PY'
import importlib.util, re, sys
from pathlib import Path
root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "infra", root / "lib/frp_infrastructure_ports.py"
)
infra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(infra)
canonical = infra.DEFAULT_EGRESS_LISTEN_PORT
assert canonical == 6102, canonical

# Active production defaults must match canonical (not legacy 6080).
checks = [
    (root / "lib/frp_egress_control.py", r"DEFAULT_LISTEN_PORT\s*=\s*_default_egress_listen_port\(\)"),
    (root / "install-server.sh", r"FRP_EGRESS_LISTEN_PORT:-6102"),
    (root / "lib/frp-server-upgrade.sh", r'"egress_listen_port":\s*6102'),
]
for path, pat in checks:
    text = path.read_text(encoding="utf-8")
    assert re.search(pat, text), f"missing canonical default in {path}"

# Stale default 6080 must not appear outside intentional collision/legacy fixtures.
allowed_6080 = {
    "tests/test-egress-port-architecture.sh",  # explicit collision fixtures
}
hits = []
for path in root.rglob("*"):
    # Historical, immutable user-run evidence may contain the formerly used
    # 6080. It is not an active product default and must not cause source
    # governance to fail.
    if "e2e-reports" in path.parts:
        continue
    # run-all.sh installs its pinned MCP SDK in the ignored repository-local
    # .venv tree. Third-party package text is not product source and must not
    # participate in product-default consistency checks.
    if ".venv" in path.parts:
        continue
    if not path.is_file() or ".git" in path.parts or "frp_" in path.name and path.suffix == "":
        continue
    if any(p.startswith(".") for p in path.parts if p not in (".",)):
        if ".git" in path.parts or path.parts[0].startswith(".frp"):
            continue
    if path.suffix in (".png", ".jpg", ".bin", ".tar", ".gz", ".zip"):
        continue
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        continue
    if re.search(r"\b6080\b", text):
        rel = str(path.relative_to(root))
        if rel in allowed_6080 or rel.startswith(".frp-compat-stage/"):
            continue
        # Docs may mention 6080 only as the retired/non-default port.
        if re.search(r"(?i)(not|never|retired|legacy|old|deprecated).{0,20}\b6080\b|\b6080\b.{0,20}(not|never|retired|legacy|old|deprecated)", text):
            # Allow if every 6080 occurrence is in a negation/legacy sentence context.
            bad = False
            for m in re.finditer(r".{0,40}\b6080\b.{0,40}", text):
                window = m.group(0).lower()
                if not any(tok in window for tok in ("not", "never", "retired", "legacy", "old", "deprecated", "collision", "outside")):
                    bad = True
                    break
            if not bad:
                continue
        hits.append(rel)
assert not hits, "stale 6080 defaults found: %s" % hits
print("EGRESS_DEFAULT_PORT_CONSISTENCY=PASS")
PY

echo "CORE_001_EGRESS_PORT_ARCHITECTURE=PASS"
