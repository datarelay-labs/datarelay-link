#!/usr/bin/env bash
# FULL_INSTALL_MANAGED_FILES == PROJECT_UPDATE_MANAGED_FILES == ROLLBACK_SNAPSHOT_MANAGED_PROJECT_FILES
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 - "$ROOT" <<'PY'
import ast
import sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "lib"))
import frp_project_files
import frp_install_txn

managed = set(frp_project_files.managed_dests(single443=True, source_root=root))
snapshot = set(frp_install_txn.SNAPSHOT_RELS)
generated = {e.dest for e in frp_project_files.load_entries() if e.cls == "generated"}
binary = {e.dest for e in frp_project_files.load_entries() if e.cls == "binary"}
version = {e.dest for e in frp_project_files.load_entries() if e.cls == "version"}
protected = set(frp_install_txn.PROTECTED_EXACT)
snapshot_managed = snapshot - generated - binary - version - protected
if managed != snapshot_managed:
    missing = sorted(managed - snapshot_managed)
    extra = sorted(snapshot_managed - managed)
    raise SystemExit("manifest drift managed vs snapshot: missing=%s extra=%s" % (missing, extra))

install_server = (root / "install-server.sh").read_text(encoding="utf-8")
upgrade = (root / "lib" / "frp-server-upgrade.sh").read_text(encoding="utf-8")
if "frp_server_install_manifest_files" not in install_server:
    raise SystemExit("install-server.sh does not install from the canonical manifest")
if "frp_server_upgrade_destinations" not in upgrade:
    raise SystemExit("upgrade destinations helper missing")
if "server-project-files.manifest" not in (root / "scripts" / "build-bundles.py").read_text():
    raise SystemExit("bundle builder missing canonical manifest")

builder = ast.parse((root / "scripts" / "build-bundles.py").read_text())
bundle_files = next(ast.literal_eval(node.value) for node in builder.body
                    if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "files"
                            for target in node.targets))
native_mcp = {entry.source for entry in frp_project_files.load_entries()
              if entry.cls == "project" and entry.source.startswith("lib/drlink_mcp_")}
required_mcp = {"lib/drlink_mcp_bridge.py", "lib/drlink_mcp_server_executor.py",
                "lib/drlink_mcp_full_control.py"}
if not required_mcp <= native_mcp:
    raise SystemExit("Native MCP modules missing from canonical manifest")
# Every file that the installer takes from the bundle must be in the bundle.
from_source = {entry.source for entry in frp_project_files.load_entries()
               if entry.cls in ("project", "unit", "unit-single443")}
if len(from_source) < 100:
    raise SystemExit("canonical manifest was not read: %d sources" % len(from_source))
not_bundled = sorted(from_source - set(bundle_files))
if not_bundled:
    raise SystemExit("Server bundle misses manifest files %s" % not_bundled)
print("SERVER_BUNDLE_MANIFEST_PARITY=PASS")
worker_sources = {"lib/drlink_egress_" + suffix + ".py" for suffix in ("worker", "broker", "handoff")}
worker_sources.update("lib/native/" + target + "/drlink-egress-worker"
                      for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"))
entries = {entry.source: entry for entry in frp_project_files.load_entries() if entry.cls == "project"}
if not worker_sources <= set(entries):
    raise SystemExit("Native Egress Worker missing from canonical manifest")
for name in worker_sources:
    if name.endswith("/drlink-egress-worker") and entries[name].mode != "0755":
        raise SystemExit("Native Egress Worker missing executable mode")
from drlink_agent_payload import AGENT_LIB_FILES
if any(name.endswith("/drlink-egress-worker") for name in AGENT_LIB_FILES):
    raise SystemExit("Server worker leaked into Agent payload")
print("NATIVE_EGRESS_BUNDLE_MANIFEST_PARITY=PASS")


required = {
    "usr/local/lib/drlink/frp_audit.py",
    "usr/local/lib/drlink/frp_support_bundle.py",
    "usr/local/lib/drlink/frp-enrollments",
    "usr/local/lib/drlink/frp-enrollment-revoke",
    "usr/local/lib/drlink/frp-enroll-bulk",
    "usr/local/lib/drlink/frp-backup",
    "usr/local/lib/drlink/frp-restore",
    "usr/local/lib/drlink/frp-support-bundle",
    "usr/local/lib/drlink/frp-upstream",
    "usr/local/lib/drlink/frpctl",
    "usr/local/bin/drlink",
    "usr/local/lib/drlink/data/public_suffix_list.dat",
}
missing = sorted(required - managed)
if missing:
    raise SystemExit("managed set missing %s" % missing)
# Nested lib paths must not be flattened by basename() during install.
if "basename \"$rel\"" in install_server or 'basename "$rel"' in install_server:
    raise SystemExit("install-server.sh still flattens manifest destinations with basename")
if 'dest_path="${lib_dir}/${rel#usr/local/lib/drlink/}"' not in install_server:
    raise SystemExit("install-server.sh missing nested lib destination handling")
print("PARITY_OK")
PY
pass "PROJECT_FILE_MANIFEST_PARITY"
pass "P1_MANIFEST_PARITY_GATE"
pass "NESTED_LIB_PATH_INSTALL"
echo "PROJECT_FILE_MANIFEST_TEST=PASS"
