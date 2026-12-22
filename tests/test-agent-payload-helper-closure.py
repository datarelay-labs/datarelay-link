#!/usr/bin/env python3
"""Every Python helper the Agent shell library resolves must ship in the Agent payload.

Regression: lib/drlink_install_transport.py was used by
frp_client_server_artifact_curl but was not part of AGENT_LIB_FILES, so
installed Agents failed Server-local updates with "authenticated DRLink
install transport is unavailable". Unit tests ran from the source tree and
did not notice.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_agent_payload import AGENT_LIB_FILES  # noqa: E402

# Helpers that frp-client-common.sh probes for optionally and that only exist
# on a DRLink Server. A missing file there is handled without failing.
SERVER_ONLY_OPTIONAL = {"frp_access_control.py"}

# Runs against the shipped Agent payload only: no repository checkout and no
# Server-only module on sys.path.
PAYLOAD_ONLY_PROBE = r"""
import json, pathlib, sys
lib, root = sys.argv[1], pathlib.Path(sys.argv[2])
sys.path.insert(0, lib)
root.mkdir(parents=True)
import frp_frontend
from drlink_control_plane import ControlPlane
plane = ControlPlane(str(root))
try:
    ports = frp_frontend.web_relay_protected_ports(plane)
    assert ports == set(), ports
    config = root / "etc/drlink/config.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"web_relay_port_start": 18000, "web_relay_port_end": 18009}))
    try:
        frp_frontend.web_relay_protected_ports(plane)
    except ModuleNotFoundError as exc:
        assert exc.name == "frp_server_config", exc.name
    else:
        raise AssertionError("a Server config without its module must fail closed")
finally:
    plane.close()
print("PAYLOAD_PROBE_OK")
"""


class AgentPayloadHelperClosureTest(unittest.TestCase):
    def test_shell_referenced_python_helpers_are_shipped(self):
        text = (ROOT / "lib" / "frp-client-common.sh").read_text()
        names = set(re.findall(r"/([A-Za-z0-9_]+\.py)\b", text))
        names = {n for n in names if (ROOT / "lib" / n).is_file()}
        self.assertIn("drlink_install_transport.py", names)
        missing = sorted(names - set(AGENT_LIB_FILES) - SERVER_ONLY_OPTIONAL)
        self.assertEqual(missing, [], "Agent payload lacks helpers: %s" % missing)

    def test_private_relay_runtime_import_is_in_install_and_lineage_manifest(self):
        from drlink_agent_payload import AGENT_CRITICAL_LINEAGE_FILES
        for name in ('frp_frontend.py','drlink_frpc_supervisor.py','drlink_mgmt_sync.py',
                     'drlink_ai_agent.py','drlink_mcp_full_control.py'):
            self.assertIn(name,AGENT_LIB_FILES)
            self.assertIn(name,AGENT_CRITICAL_LINEAGE_FILES)

    def test_agent_relay_port_inventory_does_not_need_server_config(self):
        """The Agent worker reaches web_relay_protected_ports through the
        published-service setters. frp_server_config.py is Server-only, so an
        Agent without a Server config must see an empty private relay pool
        instead of failing on the import, while a host that does have a Server
        config must still fail closed when the module is missing.
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            payload = tmp / "payload"
            payload.mkdir()
            for name in AGENT_LIB_FILES:
                source = ROOT / "lib" / name
                if source.is_file():
                    (payload / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source, payload / name)
            self.assertFalse(
                (payload / "frp_server_config.py").exists(),
                "frp_server_config.py now ships in the Agent payload; revisit this regression",
            )
            env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
            result = subprocess.run(
                [sys.executable, "-I", "-c", PAYLOAD_ONLY_PROBE, str(payload), str(tmp / "root")],
                cwd=str(tmp), env=env, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PAYLOAD_PROBE_OK", result.stdout)

    def test_install_transport_is_compiled_when_staged(self):
        text = (ROOT / "lib" / "frp-client-common.sh").read_text()
        self.assertIn(
            'py_compile "${staged}/usr/local/lib/drlink/drlink_install_transport.py"',
            text,
        )

    def test_execution_approval_workflow_runs_from_the_shipped_modules_only(self):
        # Regression: the shared Server/Agent workflow imported the Server's
        # frp_server_config, so `system execution` failed on every installed Agent.
        with tempfile.TemporaryDirectory(prefix="drlink-agent-payload-") as shipped:
            for name in AGENT_LIB_FILES:
                source = ROOT / "lib" / name
                if source.suffix in (".py", ".json") and "/" not in name:
                    shutil.copy(source, shipped)
            code = """
import sys
sys.path.insert(0, sys.argv[1])
import drlink_v24_runtime as runtime, drlink_v24_wizard as wizard
from types import SimpleNamespace
wizard.v24.detect_cli_role = lambda root: "agent"
runtime.load_agent_execution_record = lambda root: None
plane = SimpleNamespace(root="/nonexistent")
assert wizard._local_execution_review(plane, wizard.ScriptedIO([]), "status") == 0
for action, answers in (("withdraw", ["n"]), ("configure", ["cancel"])):
    try:
        wizard._local_execution_review(plane, wizard.ScriptedIO(answers), action)
    except wizard.WizardCancelled:
        continue
    raise AssertionError(action + " was not cancelled")
print("AGENT_WORKFLOW_OK")
"""
            result = subprocess.run([sys.executable, "-I", "-c", code, shipped],
                                    capture_output=True, text=True, timeout=120)
        self.assertIn("AGENT_WORKFLOW_OK", result.stdout, result.stderr)


if __name__ == "__main__":
    unittest.main()
