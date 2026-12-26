#!/usr/bin/env python3
"""Server project-update restart lists must cover each service's import closure.

A long-running service keeps every module it imported in memory. If a helper
that the service (transitively, including lazy in-function imports and
`_load_module("x")` loads) imports changes on disk but the update does not
restart that service, the process silently keeps running the old code.

The expected set is derived from the code itself (AST import closure from each
service entry), so adding a new import to a service without extending the
restart list in lib/frp-server-upgrade.sh fails here.
"""
import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPGRADE_SH = Path(os.environ.get("FRP_UPGRADE_SH_UNDER_TEST", ROOT / "lib" / "frp-server-upgrade.sh"))
LIB = {p.stem: p for p in (ROOT / "lib").glob("*.py")}


@lru_cache(maxsize=None)
def _direct_imports(path):
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.add(node.module.split(".")[0])
        elif (isinstance(node, ast.Call) and node.args
              and isinstance(node.args[0], ast.Constant)
              and isinstance(node.args[0].value, str)):
            fn = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            if fn in ("_load_module", "import_module"):
                out.add(node.args[0].value)
    return frozenset(out)


def import_closure(entry):
    seen = set()
    todo = list(_direct_imports(str(entry)))
    while todo:
        name = todo.pop()
        if name in seen or name not in LIB:
            continue
        seen.add(name)
        todo.extend(_direct_imports(str(LIB[name])))
    return {name + ".py" for name in seen}


def shell_array(text, name):
    match = re.search(name + r"=\(\n(.*?)\n\)\n", text, re.S)
    if not match:
        raise AssertionError("array %s not found in frp-server-upgrade.sh" % name)
    return {line.strip() for line in match.group(1).split("\n") if line.strip()}


class RestartClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = UPGRADE_SH.read_text(encoding="utf-8")

    def _assert_covered(self, entry, array_name):
        need = import_closure(ROOT / entry)
        have = shell_array(self.text, array_name)
        self.assertEqual(
            sorted(need - have), [],
            "%s imports modules that a project update would not restart for "
            "(missing from %s)" % (entry, array_name))

    def test_allocator_restarts_for_its_whole_import_closure(self):
        self._assert_covered("server/frp-port-allocator.py", "FRP_ALLOCATOR_RUNTIME_HELPERS")

    def test_access_plugin_restarts_for_its_whole_import_closure(self):
        self._assert_covered("server/frp-access-plugin.py", "FRP_ACCESS_RUNTIME_HELPERS")

    def test_egress_gateway_restarts_for_its_whole_import_closure(self):
        self._assert_covered("server/frp-egress-gateway.py", "FRP_EGRESS_RUNTIME_HELPERS")

    def test_tcp_egress_restarts_for_its_whole_import_closure(self):
        self._assert_covered("server/drlink-tcp-egress.py", "FRP_EGRESS_RUNTIME_HELPERS")

    def test_mcp_bridge_restarts_for_its_whole_import_closure(self):
        self._assert_covered("lib/drlink_mcp_bridge.py", "FRP_MCP_BRIDGE_RUNTIME_HELPERS")

    def test_mcp_service_restarts_for_its_adapter_launcher_and_native_server(self):
        self._assert_covered("lib/drlink_mcp_control.py", "FRP_MCP_BRIDGE_RUNTIME_HELPERS")
        have = shell_array(self.text, "FRP_MCP_BRIDGE_RUNTIME_HELPERS")
        self.assertIn("drlink_mcp_control.py", have)
        manifest = (ROOT / "lib/server-project-files.manifest").read_text(encoding="utf-8")
        for rel in ["drlink-mcp-server"] + [
                "native/%s/%s" % (target, name)
                for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
                for name in ("drlink-mcp-server", "libdrlink_mcp_runtime.so")]:
            self.assertIn(" usr/local/lib/drlink/%s " % rel, manifest)
            self.assertIn(rel, have)
    def test_native_runtime_assets_trigger_service_restart(self):
        # The service launcher and native binaries are not Python imports.
        # Derive the required paths from the installed Server inventory.
        manifest = (ROOT / "lib/server-project-files.manifest").read_text()
        assets = {line.split()[1][len("usr/local/lib/drlink/"): ]
                  for line in manifest.splitlines()
                  if line.startswith("project usr/local/lib/drlink/native/")}
        self.assertTrue(assets)
        egress = {name for name in assets if name.endswith(
            ("/drlink-egress-worker", "/libdrlink_egress.so", "/runtime-build.json"))}
        mcp = {name for name in assets if name.endswith(
            ("/drlink-mcp-server", "/libdrlink_mcp_runtime.so",
             "/mcp-server-build.json", "/runtime-build.json"))}
        self.assertEqual(sum(name.endswith("/drlink-egress-worker") for name in egress), 2)
        self.assertEqual(sum(name.endswith("/drlink-mcp-server") for name in mcp), 2)
        self.assertEqual(sorted(egress - shell_array(self.text, "FRP_EGRESS_RUNTIME_HELPERS")), [])
        mcp.update(("drlink-mcp-server", "drlink_mcp_control.py"))
        self.assertEqual(sorted(mcp - shell_array(self.text, "FRP_MCP_BRIDGE_RUNTIME_HELPERS")), [])
        self._assert_covered("lib/drlink_mcp_control.py", "FRP_MCP_BRIDGE_RUNTIME_HELPERS")

    def test_named_audit_gaps_are_restart_triggers(self):
        # A-09 / IA-18: the exact gaps the independent audit named.
        access = shell_array(self.text, "FRP_ACCESS_RUNTIME_HELPERS")
        egress = shell_array(self.text, "FRP_EGRESS_RUNTIME_HELPERS")
        alloc = shell_array(self.text, "FRP_ALLOCATOR_RUNTIME_HELPERS")
        self.assertIn("drlink_rule_expiry.py", access)
        for name in ("drlink_expiry_relay.py", "drlink_rule_expiry.py", "drlink_v24.py",
                     "frp_infrastructure_ports.py", "frp_policy_fingerprint.py"):
            self.assertIn(name, egress, name)
        self.assertIn("drlink_v24_runtime.py", alloc)

    def test_update_flow_restarts_each_service_from_its_list(self):
        for array_name, flag in (
            ("FRP_ALLOCATOR_RUNTIME_HELPERS", "restart_alloc"),
            ("FRP_ACCESS_RUNTIME_HELPERS", "restart_access"),
            ("FRP_EGRESS_RUNTIME_HELPERS", "restart_egress"),
            ("FRP_EGRESS_RUNTIME_HELPERS", "restart_tcp_egress"),
            ("FRP_MCP_BRIDGE_RUNTIME_HELPERS", "restart_mcp"),
        ):
            call = r'any_helper_changed "\$staged" "\$\{%s\[@\]\}" && %s=1' % (array_name, flag)
            loop = r'for rel in "\$\{%s\[@\]\}"; do\n[^\n]*&& %s=1' % (array_name, flag)
            self.assertTrue(re.search(call, self.text) or re.search(loop, self.text),
                            "%s is not what triggers %s" % (array_name, flag))

    def test_direct_reinstall_restarts_for_changed_native_asset_and_helper(self):
        install = (ROOT / "install-server.sh").read_text()
        # Execute the actual before/after loops in a disposable library tree.
        capture = []
        compare = []
        for name, var in (("ACCESS", "access"), ("EGRESS", "egress")):
            loop = r'for ' + var + r'_helper_rel in "\$\{FRP_' + name + r'_RUNTIME_HELPERS\[@\]\}"; do\n'
            matches = list(re.finditer(loop, install))
            self.assertEqual(len(matches), 2)
            for dst, match in zip((capture, compare), matches):
                body = install[match.start():]
                finish = re.search(r"^\s*done$", body, re.M)
                self.assertIsNotNone(finish)
                dst.append(body[:finish.end()])
        with tempfile.TemporaryDirectory() as tmp:
            lib = Path(tmp)
            script = r"""
set -euo pipefail
source "$UPGRADE_SH"
lib_dir="$LIB_DIR"
frp_file_sha256() { if [[ -f "$1" ]]; then sha256sum "$1" | cut -d' ' -f1; fi; }
hash_access_helpers_before=()
hash_egress_helpers_before=()
need_access_restart=0 need_egress_restart=0 need_tcp_egress_restart=0
_access_idx=0 _egress_idx=0
"""
            script += "\n" + "\n".join(capture) + "\n"
            script += "check_changes() {\n"
            script += "need_access_restart=0 need_egress_restart=0 need_tcp_egress_restart=0\n"
            script += "_access_idx=0 _egress_idx=0\n" + "\n".join(compare) + "\n"
            script += 'printf "%s %s %s\\n" "$need_access_restart" "$need_egress_restart" "$need_tcp_egress_restart"\n}\n'
            script += r"""
check_changes
mkdir -p "$lib_dir/native/x86_64-unknown-linux-gnu"
printf 'changed worker' > "$lib_dir/native/x86_64-unknown-linux-gnu/drlink-egress-worker"
check_changes
printf 'changed access helper' > "$lib_dir/drlink_transitions.py"
check_changes
"""
            result = subprocess.run(["bash", "-c", script],
                env={**os.environ, "UPGRADE_SH": str(UPGRADE_SH), "LIB_DIR": str(lib)},
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["0 0 0", "0 1 1", "1 1 1"])

    def test_any_helper_changed_detects_a_changed_helper_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp) / "staged"
            live = Path(tmp) / "live"
            rel_dir = "usr/local/lib/drlink"
            for base in (staged, live):
                (base / rel_dir).mkdir(parents=True)
                for name in ("a.py", "b.py", "native/x86_64-unknown-linux-gnu/drlink-egress-worker"):
                    path = base / rel_dir / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text("same\n")
            script = r'''
set -u
frp_file_sha256() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
frp_server_fs() { printf '%s%s' "$LIVE" "$1"; }
source "$UPGRADE_SH"
if frp_server_upgrade_any_helper_changed "$STAGED" a.py b.py; then echo UNEXPECTED_CHANGED; else echo UNCHANGED; fi
printf 'new\n' > "$STAGED/usr/local/lib/drlink/b.py"
if frp_server_upgrade_any_helper_changed "$STAGED" a.py b.py; then echo CHANGED; else echo UNEXPECTED_UNCHANGED; fi
if frp_server_upgrade_any_helper_changed "$STAGED" a.py; then echo UNEXPECTED_CHANGED_A; else echo A_UNCHANGED; fi
rel=native/x86_64-unknown-linux-gnu/drlink-egress-worker
if frp_server_upgrade_any_helper_changed "$STAGED" "$rel"; then echo UNEXPECTED_NATIVE_CHANGED; else echo NATIVE_UNCHANGED; fi
printf 'new native\n' > "$STAGED/usr/local/lib/drlink/$rel"
if frp_server_upgrade_any_helper_changed "$STAGED" "$rel"; then echo NATIVE_CHANGED; else echo UNEXPECTED_NATIVE_UNCHANGED; fi
'''
            result = subprocess.run(
                ["bash", "-c", script],
                env={**os.environ, "STAGED": str(staged), "LIVE": str(live),
                     "UPGRADE_SH": str(UPGRADE_SH)},
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split(), ["UNCHANGED", "CHANGED", "A_UNCHANGED",
                                                     "NATIVE_UNCHANGED", "NATIVE_CHANGED"], result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
