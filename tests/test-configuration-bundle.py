#!/usr/bin/env python3
"""ConfigurationBundle through its public path: input, review, apply, export."""
from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ConcurrencyError
import product_fixtures  # noqa: E402,F401
from drlink_configuration_bundle import (
    BundleError,
    read_bundle_from_path_or_stdin,
)
import drlink_control_cli as cli
from drlink_v24_bundle import prepare_v24_plan, apply_v24_plan, export_configuration_v24
import drlink_v24 as v24


def _public_bundle(name, address):
    import yaml
    return yaml.safe_dump({"configurationBundle": {"context": "server", "networkObjects": [
        {"name": name, "type": "ip", "value": address}
    ]}}, sort_keys=False)


class TTYInput(io.StringIO):
    def isatty(self):
        return True


class ConfigurationBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-cfg-bundle-")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        os.environ.pop("DRLINK_CONFIRM", None)

    def test_no_secret_of_the_server_is_exported(self):
        self.plane.set_ai_principal("secret-bot", enabled=True)
        secrets = [value for value in self.plane.rotate_ai_credential("secret-bot").values()
                   if isinstance(value, str) and len(value) >= 32]
        client = "c" * 32
        self.plane.upsert_client(client, label="edge", hostname="edge-host",
                                 addresses=[{"address": "10.0.0.8", "active": True}])
        secrets.append(self.plane.issue_agent_credential(client))
        v24.set_permission_object(self.plane, "look", permissions=["command-exec"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "bot-rule", mode="whitelist", source="secret-bot",
                               destination=v24.SERVER_SELF_TARGET, permission="look", enabled=False, oneshot=True)
        stored = [str(value) for table in ("ai_principals", "client_credentials", "oauth_clients")
                  if self.plane.conn.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone()
                  for row in self.plane.conn.execute("SELECT * FROM " + table)
                  for key, value in zip(row.keys(), row) if value and re.search("hash|secret|token", key)]
        self.assertGreaterEqual(len(secrets), 2)
        out = Path(self.tmp) / "export.yaml"
        self.assertEqual(cli.dispatch(["system", "export", "configuration", str(out)], root=self.tmp, plane=self.plane), 0)
        text = out.read_text(encoding="utf-8")
        self.assertIn("secret-bot", text)
        for value in secrets + [value for value in stored if len(value) >= 32]:
            self.assertNotIn(value, text)

    def test_a_secret_in_a_bundle_is_refused(self):
        import yaml

        for section, item in (("networkObjects", {"name": "a", "type": "ip", "value": "192.0.2.1", "token": "x" * 40}),
                              ("aiIdentities", {"name": "bot", "credential": "x" * 40})):
            raw = yaml.safe_dump({"configurationBundle": {"context": "server", section: [item]}})
            with self.subTest(section=section), self.assertRaises(BundleError) as refused:
                prepare_v24_plan(self.plane, raw)
            self.assertNotIn("x" * 40, str(refused.exception))

    def test_a_file_in_another_encoding_is_refused_in_words(self):
        path = Path(self.tmp) / "bundle.yaml"
        path.write_text(_public_bundle("office", "192.0.2.1"), encoding="utf-16")
        for command in (["test", "configuration"], ["system", "diff", "configuration"], ["system", "apply", "configuration"]):
            err = io.StringIO()
            with self.subTest(command=command), redirect_stderr(err), redirect_stdout(io.StringIO()):
                self.assertNotEqual(cli.main(command + [str(path)]), 0)
            self.assertIn("Save the file as UTF-8", err.getvalue())
        path.write_text(_public_bundle("office", "192.0.2.1"), encoding="utf-8-sig")
        self.assertEqual(cli.dispatch(["test", "configuration", str(path)], root=self.tmp), 0)

    def test_a_plan_of_an_earlier_state_is_not_applied(self):
        plans = [prepare_v24_plan(self.plane, _public_bundle("race", "198.51.100.%d" % n)) for n in (7, 8)]
        self.assertEqual(apply_v24_plan(self.plane, plans[0], confirm=True)["status"], "APPLIED")
        other = ControlPlane(self.tmp)
        try:
            with self.assertRaises(ConcurrencyError):
                apply_v24_plan(other, plans[1], confirm=True)
        finally:
            other.close()
        self.assertIn("198.51.100.7", export_configuration_v24(self.plane))

    def test_export_rejects_incomplete_legacy_object_without_invalid_file(self):
        from drlink_v24_bundle import export_configuration_v24
        self.plane.set_object_type("legacy-empty", "network")
        rev = self.plane.current_revision()
        dst = Path(self.tmp) / "export.yaml"
        dst.write_text("existing file must remain unchanged", encoding="utf-8")
        err = io.StringIO()
        with redirect_stderr(err):
            rc = cli.dispatch(["system", "export", "configuration", str(dst)], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 1)
        self.assertIn("legacy-empty", err.getvalue())
        self.assertIn("exactly one value", err.getvalue())
        self.assertEqual(dst.read_text(), "existing file must remain unchanged")
        self.assertEqual(self.plane.current_revision(), rev)
        # Correct the original object, without fabricating a value or erasing
        # references in the exporter. The public export then validates.
        self.plane.set_object_value("legacy-empty", "192.0.2.0/24")
        raw = export_configuration_v24(self.plane)
        self.assertTrue(prepare_v24_plan(self.plane, raw).no_change)

    def test_stdin_and_file_cli(self):
        raw = _public_bundle("cli-obj", "198.51.100.3")
        path = Path(self.tmp) / "bundle.yaml"
        path.write_text(raw, encoding="utf-8")
        rc = cli.dispatch(["test", "configuration", str(path)], root=self.tmp)
        self.assertEqual(rc, 0)
        text, label = read_bundle_from_path_or_stdin("-", stdin_text=raw)
        self.assertEqual(label, "stdin")
        plan = prepare_v24_plan(self.plane, text)
        result = apply_v24_plan(self.plane, plan, confirm=True)
        self.assertEqual(result["status"], "APPLIED")
        self.assertIsNotNone(self.plane.get_object("cli-obj"))

    def test_declined_apply_reports_that_nothing_was_applied(self):
        raw = _public_bundle("cancelled-obj", "198.51.100.44")
        path = Path(self.tmp) / "cancelled.yaml"
        path.write_text(raw, encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdin", TTYInput("n\n")), redirect_stdout(out), redirect_stderr(err):
            rc = cli.dispatch(
                ["system", "apply", "configuration", str(path)],
                root=self.tmp,
                plane=self.plane,
            )
        self.assertEqual(rc, 1, err.getvalue() or out.getvalue())
        self.assertIn("Cancelled", out.getvalue())
        self.assertIsNone(self.plane.get_object("cancelled-obj"))


    def _seed_ai_endpoint(self, plane):
        now = "2026-01-01T00:00:00Z"
        plane.conn.execute(
            "INSERT INTO objects(id, name, type, origin, description, status, row_version, created_at, updated_at) "
            "VALUES (?, ?, 'managed_endpoint', 'managed', '', 'active', 1, ?, ?)",
            ("obj_ep1", "ep1", now, now),
        )
        plane.conn.execute(
            "INSERT INTO managed_endpoints(id, object_id, client_id) VALUES (?, ?, NULL)",
            ("mep_ep1", "obj_ep1"),
        )
        plane.conn.commit()

    def test_ai_async_job_timeout_cap_round_trips_and_inherit_clears(self):
        self.plane.set_ai_principal("job-bot", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status='active' WHERE name='job-bot'"
        )
        self.plane.commit_if_autonomous()
        v24.set_permission_object(self.plane, "job-run", permissions=["command-exec"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane, "job-timeout-rule", mode="whitelist", source="job-bot",
            destination=v24.SERVER_SELF_TARGET, permission="job-run", enabled=False,
            oneshot=True, job_timeout_seconds=120,
        )
        exported = export_configuration_v24(self.plane)
        self.assertIn("job_timeout_seconds: 120", exported)
        plan = prepare_v24_plan(self.plane, exported, role="server")
        self.assertTrue(plan.no_change)
        clear = exported.replace("job_timeout_seconds: 120", "job_timeout_seconds: null")
        clear_plan = prepare_v24_plan(self.plane, clear, role="server")
        self.assertFalse(clear_plan.no_change)
        apply_v24_plan(self.plane, clear_plan, confirm=True)
        row = self.plane.conn.execute(
            "SELECT job_timeout_seconds FROM ai_policy_rules WHERE name='job-timeout-rule'"
        ).fetchone()
        self.assertIsNone(row[0])


if __name__ == "__main__":
    unittest.main()
