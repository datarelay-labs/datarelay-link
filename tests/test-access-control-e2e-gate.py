from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/human-ux-e2e"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "lib"))
from framework.session import CliSession  # noqa: E402
from framework.types import ExecutionContext  # noqa: E402
from framework.harness import create_server_only  # noqa: E402


class AccessControlE2EGateTests(unittest.TestCase):
    def test_public_rule_update_confirmation_and_restore_comparison(self):
        harness = create_server_only()
        try:
            import drlink_v24 as v24

            plane = harness.server_plane
            for name, value in (("source-a", "198.51.100.10"), ("source-b", "198.51.100.11"), ("target-host", "203.0.113.10")):
                v24.set_network_object(plane, name, type="ip", value=value, oneshot=True)
            v24.set_service_object(plane, "ssh", type="tcp", port=22, oneshot=True)
            v24.set_access_rule(plane, "remote", "prompted-update", mode="whitelist",
                                source="source-a", destination="target-host", service="ssh",
                                enabled=True, oneshot=True)
            cli = CliSession(root=harness.server_root, context=ExecutionContext.DRLINK_SERVER)
            def source_name():
                return plane.conn.execute(
                    "SELECT o.name FROM rule_sources r JOIN objects o ON o.id=r.ref_id "
                    "WHERE r.rule_id=(SELECT id FROM policy_rules WHERE plane='remote' AND name='prompted-update')"
                ).fetchone()[0]
            helper = ROOT / "tests/lib/access-control-e2e.sh"
            with tempfile.TemporaryDirectory() as temp:
                before_path = Path(temp) / "before.yaml"
                after_path = Path(temp) / "after.yaml"
                exported = cli.run("system", "export", "configuration", str(before_path))
                self.assertEqual(exported.rc, 0, exported.combined)
                rejected = cli.run("set", "remote-access", "prompted-update", "source", "source-b", "enabled")
                self.assertNotEqual(rejected.rc, 0)
                self.assertEqual(source_name(), "source-a")
                accepted = cli.run("set", "remote-access", "prompted-update", "source", "source-b", "enabled", confirm=True)
                self.assertEqual(accepted.rc, 0, accepted.combined)
                self.assertEqual(source_name(), "source-b")
                after_path.unlink(missing_ok=True)
                exported = cli.run("system", "export", "configuration", str(after_path))
                self.assertEqual(exported.rc, 0, exported.combined)
                result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                         "bash", str(helper), str(before_path), str(after_path)])
                self.assertNotEqual(result.returncode, 0)
                restored = cli.run("set", "remote-access", "prompted-update", "source", "source-a", "enabled", confirm=True)
                self.assertEqual(restored.rc, 0, restored.combined)
                after_path.unlink(missing_ok=True)
                exported = cli.run("system", "export", "configuration", str(after_path))
                self.assertEqual(exported.rc, 0, exported.combined)
                result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                         "bash", str(helper), str(before_path), str(after_path)])
                self.assertEqual(result.returncode, 0)
        finally:
            harness.close()

    def test_restore_comparison_requires_exact_policy_and_rule_list(self):
        with tempfile.TemporaryDirectory() as temp:
            before = Path(temp) / "before.yaml"
            after = Path(temp) / "after.yaml"
            before.write_text("configurationBundle:\n  context: server\n  remoteAccess:\n    mode: whitelist\n    rules: []\n", encoding="utf-8")
            after.write_text(before.read_text(encoding="utf-8"), encoding="utf-8")
            helper = ROOT / "tests/lib/access-control-e2e.sh"
            result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                     "bash", str(helper), str(before), str(after)])
            self.assertEqual(result.returncode, 0)
            after.write_text("configurationBundle:\n  context: server\n  remoteAccess:\n    mode: blacklist\n    rules: []\n", encoding="utf-8")
            result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                     "bash", str(helper), str(before), str(after)])
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
