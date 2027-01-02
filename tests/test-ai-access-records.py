#!/usr/bin/env python3
"""What the Server keeps about AI operations: how each one ended, found under any spelling of a name, and the Rules
that decide in the runtime file."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
import drlink_ai_readiness as readiness  # noqa: E402
from unittest import mock  # noqa: E402

HOST = "a" * 32


class Records(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-ai-records-")
        self.addCleanup(tmp.cleanup)
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(HOST, label="Web01", hostname="web01")
        self.plane.set_ai_principal("Claude", enabled=True)
        columns = {row[1] for row in self.plane.conn.execute("PRAGMA table_info(ai_activity)")}
        self.execution_columns_were_migrated = {"execution_state", "exit_code"}.issubset(columns)
        # Keep the behavior tests independent of the migration proof below.
        for name, kind in (("execution_state", "TEXT"), ("exit_code", "INTEGER")):
            if name not in columns:
                self.plane.conn.execute("ALTER TABLE ai_activity ADD COLUMN %s %s" % (name, kind))
        self.plane.conn.commit()

    def test_execution_columns_are_added_by_normal_schema_setup(self):
        self.assertTrue(self.execution_columns_were_migrated)

    def record(self, **kw):
        self.plane.record_ai_activity(**dict(
            dict(principal="Claude", endpoint="Web01", capability="exec", result="ALLOW"), **kw))

    def test_how_a_long_command_ended_is_in_both_ledgers(self):
        self.record(operand="tar czf /backup/" + "x" * 300, outcome="exit 1", execution_state="finished", exit_code=1)
        audit = self.plane.conn.execute("SELECT after_summary, result FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
        self.assertTrue(audit["after_summary"].endswith("[exit 1]"), audit["after_summary"])
        self.assertLess(len(audit["after_summary"]), 120)
        row = self.plane.list_ai_activity()[0]
        self.assertEqual((row["result"], row["execution_state"], row["exit_code"]), ("ALLOW", "finished", 1))
        self.assertTrue(row["operand_summary"].endswith("[exit 1]"))
        self.assertIn("Execution : finished, exit 1", self.plane.format_ai_activity([row]))

    def test_an_identity_that_was_used_can_be_deleted_and_its_record_stays(self):
        self.record(operand="id")
        with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
            try:
                self.plane.unset_ai_principal("Claude")
            except Exception as exc:
                self.fail("it cannot be deleted: %s" % exc)
        self.assertIsNone(self.plane.get_principal("Claude"))
        row = self.plane.list_ai_activity(principal="Claude")[0]
        self.assertEqual((row["principal_name"], row["endpoint_name"], row["result"]), ("Claude", "Web01", "ALLOW"))

    def test_nothing_is_claimed_where_nothing_is_known(self):
        self.record(result="DENY", operand="id")
        row = self.plane.list_ai_activity()[0]
        self.assertEqual((row["execution_state"], row["exit_code"]), (None, None))
        self.assertIn("Execution : -", self.plane.format_ai_activity([row]))

    def test_readiness_separates_permission_from_execution_result(self):
        self.record(operand="echo ok", execution_state="finished", exit_code=0)
        self.assertIn("exit 0", readiness._last_run(self.plane, "Claude", "Web01"))
        self.record(operand="false", execution_state="finished", exit_code=42)
        failed = readiness._last_run(self.plane, "Claude", "Web01")
        self.assertIn("exit 42", failed)
        self.assertIn("FAILED", failed)

    def test_job_start_and_nonterminal_followups_do_not_claim_completion(self):
        self.record(result="DISPATCHING", operand="job_start: uname", execution_state="running")
        self.assertIn("started, result not known yet", readiness._last_run(self.plane, "Claude", "Web01"))
        self.record(operand="job_poll: abc", execution_state="running")
        self.assertIn("started, result not known yet", readiness._last_run(self.plane, "Claude", "Web01"))

    def test_readiness_table_does_not_show_access_allowed_when_rule_is_inactive(self):
        entry = {"host": "Web01", "access": "Allowed", "run_as": "dev", "state": "READY",
                 "command": "", "detail": "", "where": ""}
        with mock.patch.object(readiness, "rule_obstacle", return_value="The Rule is disabled"), \
                mock.patch.object(readiness, "rule_readiness", return_value=[entry]):
            shown = readiness.show_rule_readiness(self.plane, {"source_identity_id": "missing", "name": "rule"})
        self.assertIn("Not in effect: The Rule is disabled", shown)
        self.assertIn("Web01  Denied", shown)
        self.assertNotIn("Web01  Allowed", shown)

    def test_the_filters_know_names_in_any_spelling(self):
        self.record(operand="id")
        self.assertEqual(len(self.plane.list_ai_activity(principal="CLAUDE", endpoint="web01")), 1)
        self.assertEqual(self.plane.list_ai_activity(principal="claud"), [])
        self.assertEqual(self.plane.unknown_ai_activity_name(principal="CLAUDE", endpoint="web01"), "")
        self.assertIn("claud", self.plane.unknown_ai_activity_name(principal="claud"))
        self.assertIn("web02", self.plane.unknown_ai_activity_name(endpoint="web02"))

    def test_the_runtime_file_holds_the_rules_that_decide(self):
        self.plane.conn.execute(
            "INSERT INTO ai_policy_rules(id, name, enabled, source_identity_id, destination_ref_kind, destination_ref_id, "
            "created_at, updated_at) VALUES ('air_1', 'reading', 1, ?, 'object', ?, 'now', 'now')",
            (self.plane.get_principal("Claude")["id"], self.plane.get_object("Web01")["id"]))
        self.plane.conn.commit()
        self.plane.compile_runtime()
        rules = json.loads(Path(self.plane.runtime, "ai-access.json").read_text())["rules"]
        self.assertEqual([(r["name"], r["enabled"], r["identity"]) for r in rules], [("reading", True, "Claude")])


if __name__ == "__main__":
    unittest.main()
