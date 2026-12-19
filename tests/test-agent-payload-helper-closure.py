#!/usr/bin/env python3
"""Every Python helper the Agent shell library resolves must ship in the Agent payload.

Regression: lib/drlink_install_transport.py was used by
frp_client_server_artifact_curl but was not part of AGENT_LIB_FILES, so
installed Agents failed Server-local updates with "authenticated DRLink
install transport is unavailable". Unit tests ran from the source tree and
did not notice.
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_agent_payload import AGENT_LIB_FILES  # noqa: E402

# Helpers that frp-client-common.sh probes for optionally and that only exist
# on a DRLink Server. A missing file there is handled without failing.
SERVER_ONLY_OPTIONAL = {"frp_access_control.py"}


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

    def test_install_transport_is_compiled_when_staged(self):
        text = (ROOT / "lib" / "frp-client-common.sh").read_text()
        self.assertIn(
            'py_compile "${staged}/usr/local/lib/drlink/drlink_install_transport.py"',
            text,
        )


if __name__ == "__main__":
    unittest.main()
