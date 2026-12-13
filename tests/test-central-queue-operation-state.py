#!/usr/bin/env python3
"""Operation state of the central Remote Service request queue (Step 2, owner decisions O1/O6).

Written RED-first against 13325be5, where acknowledging, promoting or cancelling a request
created a Configuration Revision, a snapshot and a runtime generation, where a cancel after
delivery overwrote a request the Agent could already be applying (F-16), where the promotion
scan of 8 rows could be starved by superseded rows (F-20), and where an acknowledgement for a
request that was no longer pending was dropped without any disposition.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

MACHINE = "aabbccddeeff00112233445566778899"
HOST = "branch-gateway"
OLD_ID = "rsreq_%016x"


class CentralQueueOperationState(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.server = ControlPlane(self._tmp.name)
        self.addCleanup(self.server.close)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_service_object(self.server, "https", type="tcp", port=443, oneshot=True)
        self.server.upsert_client(MACHINE, label=HOST, hostname=HOST)

    def _queue(self, name="central-https", service="https"):
        return v24.queue_managed_remote_service(
            self.server, MACHINE, name, destination="this-host", service=service, enabled=True)

    def _config_state(self):
        c = self.server.conn
        generations = tuple(r[0] for r in c.execute(
            "SELECT db_revision FROM runtime_generations ORDER BY plane"))
        return (self.server.current_revision(),
                c.execute("SELECT COUNT(*) FROM config_revisions").fetchone()[0],
                generations)

    def _operation_audits(self):
        return self.server.conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE revision IS NULL AND entity_type='managed-remote-service-request'"
        ).fetchone()[0]

    def _row(self, request_id):
        return self.server.conn.execute(
            "SELECT status, reason FROM managed_remote_service_requests WHERE id=?", (request_id,)).fetchone()

    def _insert(self, index, name, status, reason="", operation="set"):
        self.server.conn.execute(
            "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,desired_json,"
            "expected_json,status,reason,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (OLD_ID % index, MACHINE, name, operation, "{}", "null", status, reason,
             "2026-12-03T00:00:00Z"))
        self.server.conn.commit()
        return OLD_ID % index

    # O6: an observed or operational state change is not a Configuration change.
    def test_acknowledge_is_not_a_configuration_revision(self):
        queued = self._queue()
        before, audits = self._config_state(), self._operation_audits()
        v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, [{"id": queued["id"], "status": "FAILED", "reason": "APPLY_FAILED"}])
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "APPLY_FAILED"))
        self.assertEqual(self._config_state(), before,
                         "acknowledging a request must not create a Revision, snapshot or generation")
        self.assertEqual(self._operation_audits(), audits + 1,
                         "the operation is still audited, without a Revision")

    def test_cancel_of_undelivered_request_is_not_a_configuration_revision(self):
        queued = self._queue()
        before = self._config_state()
        v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "CANCELLED"))
        self.assertEqual(self._config_state(), before)

    def test_promotion_is_not_a_configuration_revision(self):
        request_id = self._insert(1, "gone", "FAILED", "ACTIVATION_PENDING", operation="delete")
        before = self._config_state()
        self.assertEqual(v24.promote_activation_pending_requests(self.server, MACHINE), 1)
        self.assertEqual(tuple(self._row(request_id)), ("APPLIED", ""))
        self.assertEqual(self._config_state(), before)

    def test_queueing_a_request_is_not_a_configuration_revision(self):
        before, audits = self._config_state(), self._operation_audits()
        self._queue()
        self.assertEqual(self._config_state(), before)
        self.assertEqual(self._operation_audits(), audits + 1)

    def test_batched_request_operation_audit_commits_atomically(self):
        before, audits = self._config_state(), self._operation_audits()
        with self.server.batch():
            self._queue()
        self.assertEqual(self._config_state(), before)
        self.assertEqual(self._operation_audits(), audits + 1)
        with self.assertRaises(RuntimeError):
            with self.server.batch():
                self._queue("rolled-back", "ssh")
                raise RuntimeError("injected failure")
        self.assertEqual(self._operation_audits(), audits + 1)
        self.assertFalse(any(r["name"] == "rolled-back" for r in
                             v24.managed_remote_service_requests(self.server, MACHINE)))

    def test_delivery_does_not_return_request_cancelled_before_write_lock(self):
        queued = self._queue()
        v24.current_server_epoch(self.server)
        original = self.server.operate
        def interleave(command, summary, writer):
            if command == "mgmt remote-service request delivery":
                v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
            return original(command, summary, writer)
        with patch.object(self.server, "operate", side_effect=interleave):
            delivered = v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "CANCELLED"))
        self.assertEqual(delivered, [])

    # O1 / F-16: only a request confirmed NOT executed may be cancel-completed.
    def test_cancel_after_delivery_does_not_overwrite_a_request_the_agent_may_apply(self):
        queued = self._queue()
        delivered = v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        self.assertEqual([r["id"] for r in delivered], [queued["id"]])
        result = v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        self.assertEqual(result["status"], "PENDING")
        self.assertTrue(result.get("cancel_requested"))
        self.assertEqual(tuple(self._row(queued["id"])), ("PENDING", ""))
        # The Agent reports what really happened; nothing is dropped.
        v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, [{"id": queued["id"], "status": "FAILED", "reason": "APPLY_FAILED"}])
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "APPLY_FAILED"))

    def test_delivered_cancel_is_visible_to_the_agent_before_it_applies(self):
        queued = self._queue()
        v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        again = v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        self.assertEqual([(r["id"], r.get("cancel_requested")) for r in again], [(queued["id"], True)])

    def test_undelivered_request_is_not_marked_delivered_by_listing(self):
        queued = self._queue()
        v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True)
        result = v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "CANCELLED"))

    # F-20: superseded rows must not starve a promotable one.
    def test_superseded_activation_pending_rows_do_not_starve_promotion(self):
        for index in range(8):
            name = "old-%d" % index
            self._insert(index + 1, name, "FAILED", "ACTIVATION_PENDING", operation="delete")
            self._insert(100 + index, name, "APPLIED")  # a newer request for the same name
        promotable = self._insert(50, "late", "FAILED", "ACTIVATION_PENDING", operation="delete")
        self.assertEqual(v24.promote_activation_pending_requests(self.server, MACHINE), 1)
        self.assertEqual(tuple(self._row(promotable)), ("APPLIED", ""))

    def test_promotion_rechecks_supersession_under_write_lock(self):
        pending = self._insert(1, "superseded", "FAILED", "ACTIVATION_PENDING", operation="delete")
        original = self.server.operate
        def interleave(command, summary, writer):
            if command == "mgmt remote-service request promotion":
                self._queue("superseded", "ssh")
            return original(command, summary, writer)
        with patch.object(self.server, "operate", side_effect=interleave):
            self.assertEqual(v24.promote_activation_pending_requests(self.server, MACHINE), 0)
        self.assertEqual(self._row(pending)[0], "FAILED")
        self.assertEqual(self._row(pending)[1], "SUPERSEDED")

    def test_late_receipts_with_distinct_epochs_are_distinct_history(self):
        queued = self._queue()
        v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        for epoch in ("old-one", "old-two", "old-one"):
            v24.acknowledge_managed_remote_service_requests(self.server, MACHINE,
                [{"id": queued["id"], "status": "APPLIED", "reason": "", "epoch": epoch}])
        history = json.loads(self.server.conn.execute(
            "SELECT agent_history FROM managed_remote_service_requests WHERE id=?", (queued["id"],)).fetchone()[0])
        self.assertEqual([r["epoch"] for r in history], ["old-one", "old-two"])

    # Acknowledgements are never dropped silently.
    def test_receipt_for_a_request_that_is_no_longer_pending_reports_its_disposition(self):
        queued = self._queue()
        v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        outcome = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, [{"id": queued["id"], "status": "FAILED", "reason": "APPLY_FAILED"}])
        self.assertEqual([(o["id"], o["disposition"]) for o in outcome], [(queued["id"], "ALREADY_FINAL")])
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "CANCELLED"))

    def test_recorded_receipt_reports_recorded(self):
        queued = self._queue()
        outcome = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, [{"id": queued["id"], "status": "FAILED", "reason": "CONFLICT"}])
        self.assertEqual([(o["id"], o["disposition"]) for o in outcome], [(queued["id"], "RECORDED")])

    # O3: past execution history (agent_history) stays separate from the current configuration state.
    def test_restore_terminalization_rolls_back_every_request_and_audit_on_failure(self):
        first = self._queue("first", "https")
        second = self._queue("second", "ssh")
        before, audits = self._config_state(), self._operation_audits()
        import drlink_transitions as transitions
        original = transitions.transition

        def fail_second(conn, table, rid, **kwargs):
            if rid == second["id"]:
                raise RuntimeError("injected second transition failure")
            return original(conn, table, rid, **kwargs)

        with patch.object(transitions, "transition", side_effect=fail_second):
            with self.assertRaisesRegex(RuntimeError, "injected second transition failure"):
                self.server.terminalize_restored_remote_service_requests()
        self.assertEqual(tuple(self._row(first["id"])), ("PENDING", ""))
        self.assertEqual(tuple(self._row(second["id"])), ("PENDING", ""))
        self.assertEqual(self._operation_audits(), audits)
        self.assertEqual(self._config_state(), before)

    def test_restore_epoch_and_queue_retirement_share_one_transaction(self):
        first = self._queue("first", "https")
        second = self._queue("second", "ssh")
        epoch = v24.current_server_epoch(self.server)
        before, audits = self._config_state(), self._operation_audits()
        import drlink_transitions as transitions
        original = transitions.transition

        def fail_second(conn, table, rid, **kwargs):
            if rid == second["id"]:
                raise RuntimeError("injected second transition failure")
            return original(conn, table, rid, **kwargs)

        with patch.object(transitions, "transition", side_effect=fail_second):
            with self.assertRaises(RuntimeError):
                self.server.reconcile_restored_remote_service_requests()
        self.assertEqual(v24.current_server_epoch(self.server), epoch)
        self.assertEqual(tuple(self._row(first["id"])), ("PENDING", ""))
        self.assertEqual(tuple(self._row(second["id"])), ("PENDING", ""))
        self.assertEqual(self._operation_audits(), audits)
        self.assertEqual(self._config_state(), before)
        self.assertEqual(self.server.reconcile_restored_remote_service_requests(), 2)
        self.assertNotEqual(v24.current_server_epoch(self.server), epoch)
        self.assertEqual(tuple(self._row(first["id"])), ("FAILED", "RESTORED"))
        self.assertEqual(tuple(self._row(second["id"])), ("FAILED", "RESTORED"))
        self.assertEqual(self._config_state(), before)

    def test_failed_restore_rolls_back_epoch_and_request_retirement(self):
        queued = self._queue("restore-failure", "https")
        backup = self.server.backup(os.path.join(self._tmp.name, "restore-failure.tar"))
        epoch = v24.current_server_epoch(self.server)
        before = self._config_state()
        os.environ["DRLINK_FAULT_RESTORE"] = "1"
        try:
            with self.assertRaisesRegex(ControlPlaneError, "previous control-plane state was restored"):
                self.server.restore(backup)
        finally:
            os.environ.pop("DRLINK_FAULT_RESTORE", None)
        self.assertEqual(v24.current_server_epoch(self.server), epoch)
        self.assertEqual(tuple(self._row(queued["id"])), ("PENDING", ""))
        self.assertEqual(self._config_state(), before)

    def test_restore_fences_activation_pending_requests_from_later_promotion(self):
        rid = self._insert(1, "gone", "FAILED", "ACTIVATION_PENDING", operation="delete")
        backup = self.server.backup(os.path.join(self._tmp.name, "pending.tar"))
        self.server.restore(backup)
        self.assertEqual(v24.promote_activation_pending_requests(self.server, MACHINE), 0)
        self.assertEqual(tuple(self._row(rid)), ("FAILED", "RESTORED"))

    def test_restore_terminalization_is_an_operation_not_a_configuration_change(self):
        queued = self._queue()
        before = self._config_state()
        audits = self._operation_audits()
        self.assertEqual(self.server.terminalize_restored_remote_service_requests(), 1)
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "RESTORED"))
        self.assertEqual(self._config_state(), before)
        self.assertEqual(self._operation_audits(), audits + 1)

    def test_late_applied_receipt_after_restore_stays_history_and_never_flips_status(self):
        queued = self._queue()
        self.server.terminalize_restored_remote_service_requests()
        before = self._config_state()
        outcome = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, [{"id": queued["id"], "status": "APPLIED", "reason": ""}])
        self.assertEqual([(o["id"], o["disposition"]) for o in outcome], [(queued["id"], "ALREADY_FINAL")])
        self.assertEqual(tuple(self._row(queued["id"])), ("FAILED", "RESTORED"))
        history = json.loads(self.server.conn.execute(
            "SELECT agent_history FROM managed_remote_service_requests WHERE id=?",
            (queued["id"],)).fetchone()[0])
        self.assertEqual([(h["status"], h["reason"]) for h in history], [("APPLIED", "")])
        self.assertEqual(self._config_state(), before)

    def test_repeated_late_receipt_is_not_recorded_twice(self):
        queued = self._queue()
        self.server.terminalize_restored_remote_service_requests()
        receipt = [{"id": queued["id"], "status": "APPLIED", "reason": ""}]
        v24.acknowledge_managed_remote_service_requests(self.server, MACHINE, receipt)
        v24.acknowledge_managed_remote_service_requests(self.server, MACHINE, receipt)
        history = json.loads(self.server.conn.execute(
            "SELECT agent_history FROM managed_remote_service_requests WHERE id=?",
            (queued["id"],)).fetchone()[0])
        self.assertEqual(len(history), 1)

    def test_receipt_for_an_unknown_request_is_still_refused(self):
        with self.assertRaises(ControlPlaneError):
            v24.acknowledge_managed_remote_service_requests(
                self.server, MACHINE, [{"id": OLD_ID % 999, "status": "FAILED", "reason": ""}])


class TransitionWriter(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.server = ControlPlane(self._tmp.name)
        self.addCleanup(self.server.close)
        v24.ensure_v2_schema(self.server.conn)
        self.server.upsert_client(MACHINE, label=HOST, hostname=HOST)
        self.server.conn.execute(
            "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,desired_json,"
            "expected_json,status,created_at) VALUES(?,?,?,?,?,?,'PENDING',?)",
            (OLD_ID % 1, MACHINE, "n", "set", "{}", "null", "2026-12-03T00:00:00Z"))
        self.server.conn.commit()

    def test_legal_edge_updates_exactly_one_row(self):
        import drlink_transitions as t
        with self.server.batch():
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="PENDING", to="FAILED", reason="CONFLICT")
        row = self.server.conn.execute(
            "SELECT status, reason FROM managed_remote_service_requests WHERE id=?", (OLD_ID % 1,)).fetchone()
        self.assertEqual(tuple(row), ("FAILED", "CONFLICT"))

    def test_edge_that_is_not_in_the_table_is_refused_before_writing(self):
        import drlink_transitions as t
        with self.assertRaises(t.IllegalTransition):
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="APPLIED", to="PENDING")
        with self.assertRaises(t.IllegalTransition):
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="FAILED", to="APPLIED", frm_reason="APPLY_FAILED")

    def test_lost_race_is_an_error_not_a_silent_no_op(self):
        import drlink_transitions as t
        with self.server.batch():
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="PENDING", to="FAILED", reason="CANCELLED")
        with self.server.batch():
            with self.assertRaises(t.TransitionLost):
                t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                             frm="PENDING", to="APPLIED")

    def test_transition_requires_caller_owned_transaction(self):
        import drlink_transitions as t
        with self.assertRaisesRegex(t.IllegalTransition, "write transaction"):
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="PENDING", to="FAILED", reason="CANCELLED")
        self.assertEqual(tuple(self.server.conn.execute(
            "SELECT status,reason FROM managed_remote_service_requests WHERE id=?", (OLD_ID % 1,)).fetchone()),
            ("PENDING", ""))

    def test_expected_reason_is_part_of_transition_compare_and_swap(self):
        import drlink_transitions as t
        with self.server.batch():
            t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                         frm="PENDING", to="FAILED", reason="SUPERSEDED")
        with self.server.batch():
            with self.assertRaises(t.TransitionLost):
                t.transition(self.server.conn, "managed_remote_service_requests", OLD_ID % 1,
                             frm="FAILED", frm_reason="ACTIVATION_PENDING", to="APPLIED")

    def test_ai_job_transition_requires_registered_edge_and_claim_owner(self):
        import sqlite3
        import drlink_transitions as t
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE ai_jobs (id TEXT PRIMARY KEY, status TEXT, client_id TEXT, "
                     "claim_token TEXT, updated_at TEXT, result_json TEXT)")
        conn.execute("INSERT INTO ai_jobs VALUES ('j1','running','agent-a','claim-a',NULL,NULL)")
        conn.commit()
        conn.execute("BEGIN")
        with self.assertRaises(t.TransitionLost):
            t.transition(conn, "ai_jobs", "j1", frm="running", to="done",
                         owner_id="agent-b", expected_claim_token="claim-b",
                         updates={"result_json": "{}"})
        conn.rollback()
        conn.execute("BEGIN")
        with self.assertRaises(t.IllegalTransition):
            t.transition(conn, "ai_jobs", "j1", frm="running", to="queued", owner_id="agent-a")
        conn.rollback()
        conn.execute("BEGIN")
        t.transition(conn, "ai_jobs", "j1", frm="running", to="done",
                     owner_id="agent-a", expected_claim_token="claim-a",
                     updates={"result_json": "{}", "updated_at": "now"})
        conn.commit()
        self.assertEqual(conn.execute("SELECT status, result_json FROM ai_jobs WHERE id='j1'").fetchone(),
                         ("done", "{}"))

    def test_ai_job_transition_rejects_unregistered_assignment(self):
        import sqlite3
        import drlink_transitions as t
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE ai_jobs (id TEXT PRIMARY KEY, status TEXT)")
        conn.execute("INSERT INTO ai_jobs VALUES ('j1','queued')")
        conn.commit()
        conn.execute("BEGIN")
        with self.assertRaises(t.IllegalTransition):
            t.transition(conn, "ai_jobs", "j1", frm="queued", to="running",
                         updates={"client_id": "agent-a"})


if __name__ == "__main__":
    unittest.main()
