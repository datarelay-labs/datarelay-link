#!/usr/bin/env python3
"""IA-01/02/03/26: a queued AI job is re-authorized against the CURRENT AI policy when it is
claimed, and malformed expiry / deadline values fail closed.

The tests drive the real ControlPlane + v24 rules; nothing about authorization is mocked
except the wall clock used by the expiry helper.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_ai_agent as agent  # noqa: E402
import drlink_control_plane as cp  # noqa: E402
import drlink_rule_expiry as rx  # noqa: E402
import ai_rule_fixtures  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
MACHINE, HOST = "m-claim", "host-claim"


class ClaimRevalidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ai-claim-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        p = self.plane = ControlPlane(self.tmp)
        self.addCleanup(p.close)
        v24.ensure_v2_schema(p.conn)
        p.upsert_client(MACHINE, label=HOST, hostname=HOST)
        p.set_ai_principal("ops", enabled=True)
        p.conn.execute(
            "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'"
        )
        p.commit_if_autonomous()
        v24.set_permission_object(p, "run", permissions=["command-exec"], oneshot=True)
        v24.set_permission_object(p, "rd", permissions=["file-read"], oneshot=True)
        ready = mock.patch.object(ControlPlane, "client_effectively_connected", return_value=True)
        ready.start()
        self.addCleanup(ready.stop)

    # -- helpers -------------------------------------------------------------------------
    def _rule(self, name, permission="run", paths=None, expires=None):
        v24.set_ai_access_rule(self.plane, name, mode="whitelist", source="ops", destination=HOST,
                               permission=permission, paths=paths, enabled=True, oneshot=True,
                               expires=expires)

    def _enqueue(self, capability="exec", operand=None, arguments=None):
        """Enqueue exactly the way the MCP Bridge does after an ALLOW decision."""
        principal = self.plane.get_principal("ops")
        decision = v24.authorize_ai_capability_v24(
            self.plane, identity="ops", destination=HOST, capability=capability, operand=operand)
        self.assertEqual(decision["result"], "ALLOW", decision)
        ep = decision["endpoint_row"]
        args = arguments if arguments is not None else (
            {"command": operand} if capability == "exec" else {"path": operand})
        return self.plane.enqueue_ai_job(
            principal_id=principal["id"], endpoint_object_id=ep["id"], client_id=MACHINE,
            capability=capability, arguments=args, patterns=list(decision.get("patterns") or []),
            timeout=30, authz_context={
                "operand": operand,
                "references": v24.ai_authorization_references(self.plane, decision),
            },
        )

    def _status(self, job_id):
        return self.plane.conn.execute("SELECT status FROM ai_jobs WHERE id=?", (job_id,)).fetchone()[0]

    def _claim_ids(self):
        return [c["id"] for c in self.plane.claim_ai_jobs(MACHINE)]

    # -- IA-01: current grant revalidation ---------------------------------------------------
    def test_still_authorized_job_is_claimed(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        self.assertEqual(self._claim_ids(), [job])

    def test_removed_rule_stops_a_queued_job(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        v24.unset_ai_access_rule(self.plane, "allow-run", confirm=True)
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_disabled_rule_stops_a_queued_job(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        v24.set_ai_access_rule(self.plane, "allow-run", enabled=False, oneshot=True, confirm=True)
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_disabled_ai_identity_stops_a_queued_job(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        self.plane.conn.execute("UPDATE ai_principals SET enabled=0 WHERE name='ops'")
        self.plane.commit_if_autonomous()
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_changed_typed_policy_reference_expires_queued_job_even_if_policy_still_allows(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        # A harmlessly equivalent policy edit is still a new reviewed row version.
        # The queued operation must be admitted again after that edit.
        self.plane.conn.execute(
            "UPDATE ai_policy_rules SET description='reviewed update', row_version=row_version+1 "
            "WHERE name='allow-run'"
        )
        self.plane.commit_if_autonomous()
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_access_policy_row_version_is_bound_to_queued_authorization(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        self.plane.conn.execute(
            "UPDATE access_policies SET row_version=row_version+1 WHERE plane='ai'"
        )
        self.plane.commit_if_autonomous()
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_initial_access_policy_mode_advances_version(self):
        before = self.plane.conn.execute(
            "SELECT row_version FROM access_policies WHERE plane='ai'"
        ).fetchone()[0]
        v24.ensure_policy_mode(self.plane, "ai", "whitelist", oneshot=False)
        after = self.plane.conn.execute(
            "SELECT row_version FROM access_policies WHERE plane='ai'"
        ).fetchone()[0]
        self.assertGreater(after, before)

    def test_managed_host_label_rename_advances_endpoint_reference_version(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        endpoint = self.plane.conn.execute(
            "SELECT o.id,o.row_version FROM objects o "
            "JOIN managed_endpoints e ON e.object_id=o.id WHERE e.client_id=?", (MACHINE,)
        ).fetchone()
        self.plane.set_client_label(MACHINE, "renamed-claim-host")
        updated = self.plane.conn.execute(
            "SELECT row_version FROM objects WHERE id=?", (endpoint["id"],)
        ).fetchone()[0]
        self.assertGreater(updated, endpoint["row_version"])
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_rule_version_race_between_allow_and_snapshot_fails_closed(self):
        self._rule("allow-run")
        decision = v24.authorize_ai_capability_v24(
            self.plane, identity="ops", destination=HOST, capability="exec", operand="true"
        )
        self.plane.conn.execute(
            "UPDATE ai_policy_rules SET row_version=row_version+1 WHERE name='allow-run'"
        )
        self.plane.commit_if_autonomous()
        with self.assertRaises(cp.ControlPlaneError):
            v24.ai_authorization_references(self.plane, decision)

    def test_deleted_winning_rule_cannot_be_replaced_during_snapshot_capture(self):
        self._rule("winning-rule")
        decision = v24.authorize_ai_capability_v24(
            self.plane, identity="ops", destination=HOST, capability="exec", operand="true"
        )
        v24.unset_ai_access_rule(self.plane, "winning-rule", confirm=True)
        with self.assertRaises(cp.ControlPlaneError):
            v24.ai_authorization_references(self.plane, decision)

    def test_permission_group_member_permission_edit_expires_queued_job(self):
        v24.set_permission_group(self.plane, "read-group", members=["rd"], oneshot=True)
        self._rule("allow-group-read", permission="read-group", paths=["/srv/data/**"])
        job = self._enqueue(capability="read_file", operand="/srv/data/file.txt")
        v24.set_permission_object(
            self.plane, "rd", permissions=["file-read", "command-exec"], oneshot=True, confirm=True
        )
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_corrupt_current_authorization_snapshots_do_not_block_other_jobs(self):
        self._rule("allow-run")
        pairs = []
        variants = [
            "null", "[]", "{}",
            {"authz": {"operand": "true", "references": None}},
            {"authz": {"operand": "true", "references": []}},
            {"authz": {"operand": "true", "references": {}}},
            {"authz": {"operand": "true", "references": 17}},
            {"authz": {}},
        ]
        for index, bad in enumerate(variants):
            job = self._enqueue(operand="true")
            raw = bad if isinstance(bad, str) else json.dumps(bad)
            self.plane.conn.execute("UPDATE ai_jobs SET payload_json=? WHERE id=?", (raw, job))
            healthy = self._enqueue(operand="true")
            pairs.append((job, healthy))
        self.plane.commit_if_autonomous()
        claims = self.plane.claim_ai_jobs(MACHINE, limit=32)
        claimed_ids = {row["id"] for row in claims}
        for bad_id, healthy_id in pairs:
            self.assertEqual(self._status(bad_id), "expired")
            self.assertIn(healthy_id, claimed_ids)

    def test_same_name_equivalent_rule_replacement_requires_fresh_admission(self):
        self._rule("same-name")
        job = self._enqueue(operand="true")
        v24.unset_ai_access_rule(self.plane, "same-name", confirm=True)
        self._rule("same-name")
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_ai_rule_reference_edits_advance_version_and_expire_queued_job(self):
        edits = (
            ("source", lambda name: v24.set_ai_access_rule(
                self.plane, name, source="ops", oneshot=True, confirm=True)),
            ("destination", lambda name: v24.set_ai_access_rule(
                self.plane, name, destination=HOST, oneshot=True, confirm=True)),
            ("permission", lambda name: v24.set_ai_access_rule(
                self.plane, name, permission="run", oneshot=True, confirm=True)),
            ("expiry", lambda name: v24.set_ai_access_rule(
                self.plane, name, expires="1h", oneshot=True, confirm=True)),
            ("paths", lambda name: v24.set_ai_access_rule(
                self.plane, name, paths=[], oneshot=True, confirm=True)),
            ("direct paths", lambda name: ai_rule_fixtures.set_ai_policy_path_scopes(
                self.plane, name, [])),
        )
        for index, (field, edit) in enumerate(edits):
            with self.subTest(field=field):
                name = "version-edit-%d" % index
                self._rule(name)
                job = self._enqueue(operand="true")
                before = self.plane.conn.execute(
                    "SELECT row_version FROM ai_policy_rules WHERE name=?", (name,)
                ).fetchone()[0]
                edit(name)
                after = self.plane.conn.execute(
                    "SELECT row_version FROM ai_policy_rules WHERE name=?", (name,)
                ).fetchone()[0]
                self.assertGreater(after, before, field)
                self.assertEqual(self._claim_ids(), [])
                self.assertEqual(self._status(job), "expired")
                v24.unset_ai_access_rule(self.plane, name, confirm=True)

    def test_malformed_typed_reference_fails_closed(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        row = self.plane.conn.execute("SELECT payload_json FROM ai_jobs WHERE id=?", (job,)).fetchone()
        payload = json.loads(row["payload_json"])
        payload["authz"]["references"][0]["kind"] = "unregistered_table"
        self.plane.conn.execute("UPDATE ai_jobs SET payload_json=? WHERE id=?",
                                (json.dumps(payload), job))
        self.plane.commit_if_autonomous()
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_pre_snapshot_legacy_job_keeps_current_policy_compatibility(self):
        self._rule("allow-run")
        principal = self.plane.get_principal("ops")
        endpoint = self.plane.get_object(HOST)
        job = self.plane.enqueue_ai_job(
            principal_id=principal["id"], endpoint_object_id=endpoint["id"],
            client_id=MACHINE, capability="exec", arguments={"command": "true"},
            patterns=[], timeout=30, authz_context={"operand": "true"},
        )
        self.assertEqual(self._claim_ids(), [job])

    def test_internal_direct_queue_call_without_authz_context_keeps_legacy_contract(self):
        # Internal queue fixtures can model non-Bridge work without an MCP
        # principal/endpoint. The public Bridge always supplies authz context.
        job = self.plane.enqueue_ai_job(
            principal_id=None, endpoint_object_id="internal-endpoint", client_id=MACHINE,
            capability="exec", arguments={"command": "true"}, patterns=[], timeout=30,
        )
        self.assertEqual(self._claim_ids(), [job])

    def test_denial_reason_is_recorded_on_the_job(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        v24.unset_ai_access_rule(self.plane, "allow-run", confirm=True)
        self._claim_ids()
        result = json.loads(self.plane.conn.execute(
            "SELECT result_json FROM ai_jobs WHERE id=?", (job,)).fetchone()[0])
        self.assertIn("no longer authorizes", result["error"])

    def test_already_running_job_is_not_touched_by_a_later_revocation(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        self.assertEqual(self._claim_ids(), [job])
        v24.unset_ai_access_rule(self.plane, "allow-run", confirm=True)
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "running")

    # -- IA-02: operand-specific validity -------------------------------------------------
    def test_lapsed_temporary_path_rule_is_not_rescued_by_a_permanent_rule_for_another_path(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp-a", permission="rd", paths=["/srv/a/**"], expires="1h")
            self._rule("perm-b", permission="rd", paths=["/srv/b/**"])
            job = self._enqueue(capability="read_file", operand="/srv/a/data.txt")
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=2)):
            self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    def test_equivalent_replacement_rule_does_not_rescue_a_queued_job(self):
        with mock.patch.object(rx, "utcnow", return_value=T0):
            self._rule("temp-a", permission="rd", paths=["/srv/a/**"], expires="1h")
            self._rule("perm-a", permission="rd", paths=["/srv/a/**"])
            job = self._enqueue(capability="read_file", operand="/srv/a/data.txt")
        with mock.patch.object(rx, "utcnow", return_value=T0 + timedelta(hours=2)):
            self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")

    # -- IA-03: blank / malformed expiry is never "permanent" -----------------------------------
    def test_blank_stored_expiry_is_expired(self):
        self.assertTrue(rx.is_expired(""))
        self.assertTrue(rx.is_expired("   "))
        self.assertTrue(rx.is_expired("not-a-time"))

    def test_null_stored_expiry_is_permanent(self):
        self.assertFalse(rx.is_expired(None))

    def test_blank_expiry_rule_does_not_authorize(self):
        self._rule("allow-run")
        self.plane.conn.execute("UPDATE ai_policy_rules SET expires_at='' WHERE name='allow-run'")
        self.plane.commit_if_autonomous()
        decision = v24.authorize_ai_capability_v24(
            self.plane, identity="ops", destination=HOST, capability="exec", operand="true")
        self.assertEqual(decision["result"], "DENY")

    def test_blank_expiry_is_reported_as_invalid_not_permanent(self):
        self.assertNotEqual(rx.format_expiry(""), "permanent")
        self.assertIn("EXPIRED", rx.list_status(True, ""))

    # -- IA-26: an unreadable deadline is a passed deadline ---------------------------------------
    def test_control_plane_treats_unparseable_deadline_as_passed(self):
        self.assertTrue(cp._ai_job_deadline_passed("garbage"))
        self.assertFalse(cp._ai_job_deadline_passed(None))
        self.assertFalse(cp._ai_job_deadline_passed(""))

    def test_agent_treats_unparseable_deadline_as_passed(self):
        self.assertTrue(agent._deadline_passed("garbage"))
        self.assertFalse(agent._deadline_passed(None))
        self.assertFalse(agent._deadline_passed(""))

    def test_queued_job_with_unparseable_deadline_is_not_claimed(self):
        self._rule("allow-run")
        job = self._enqueue(operand="true")
        self.plane.conn.execute("UPDATE ai_jobs SET deadline_at='zzzz-not-a-time' WHERE id=?", (job,))
        self.plane.commit_if_autonomous()
        self.assertEqual(self._claim_ids(), [])
        self.assertEqual(self._status(job), "expired")


if __name__ == "__main__":
    unittest.main()
