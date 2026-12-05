#!/usr/bin/env python3
"""Server epoch for the Agent<->Server Remote Service request protocol (Step 2, owner decision O9).

A restore replaces the Server database, so a request id an Agent still holds may belong to a
Server state that no longer exists. The Server therefore stamps every delivered request with
its CURRENT epoch (rotated by each restore) and checks the epoch an Agent echoes in a receipt at
the moment the receipt is accepted. A receipt from an older epoch is history only: it never
changes the request, never raises, and never blocks the other receipts of the same heartbeat.
An old Agent that echoes no epoch keeps the legacy behaviour.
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

from drlink_control_plane import ControlPlane
import drlink_v24 as v24
import drlink_mgmt_sync as mgmt

MACHINE = "aabbccddeeff00112233445566778899"
HOST = "branch-gateway"


class ServerEpochProtocol(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.server = ControlPlane(self._tmp.name)
        self.addCleanup(self.server.close)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "https", type="tcp", port=443, oneshot=True)
        self.server.upsert_client(MACHINE, label=HOST, hostname=HOST)
        self.backup = self.server.backup(os.path.join(self._tmp.name, "backup.tar"))

    def _queue(self, name="central-https"):
        return v24.queue_managed_remote_service(
            self.server, MACHINE, name, destination="this-host", service="https", enabled=True)

    def _row(self, rid):
        return self.server.conn.execute(
            "SELECT status, reason, agent_history FROM managed_remote_service_requests WHERE id=?",
            (rid,)).fetchone()

    def test_delivered_request_carries_the_current_server_epoch(self):
        self._queue()
        delivered = v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].get("epoch"), v24.current_server_epoch(self.server))
        self.assertTrue(delivered[0]["epoch"])

    def test_publication_boundary_revalidates_epoch_and_reference_versions(self):
        queued = self._queue()
        request = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]
        from drlink_upgrade_reconcile import resolve_authoritative_remote_target
        desired = request["desired"]
        target = resolve_authoritative_remote_target(
            self.server, destination=desired["destination"], owner_client_id=MACHINE,
            service_name=desired["service"])
        context = {"id": queued["id"], "epoch": request["epoch"]}
        stored_row = self.server.conn.execute(
            "SELECT ref_versions FROM managed_remote_service_requests WHERE id=?", (queued["id"],)
        ).fetchone()
        original_refs = stored_row[0]
        with self.server.batch():
            self.assertEqual(mgmt._validate_managed_publication(
                self.server, MACHINE, "central-https", "set", context,
                target=target, enabled=True), queued["id"])

        for malformed in ("{}", "[]", '{"service":{"id":"https","version":true}}'):
            with self.subTest(ref_versions=malformed):
                self.server.conn.execute(
                    "UPDATE managed_remote_service_requests SET ref_versions=? WHERE id=?",
                    (malformed, queued["id"]))
                self.server.conn.commit()
                with self.server.batch():
                    with self.assertRaisesRegex(mgmt.MgmtSyncError, "dependency changed"):
                        mgmt._validate_managed_publication(
                            self.server, MACHINE, "central-https", "set", context,
                            target=target, enabled=True)
        self.server.conn.execute(
            "UPDATE managed_remote_service_requests SET ref_versions=? WHERE id=?",
            (original_refs, queued["id"]))
        self.server.conn.commit()

        self.server.conn.execute(
            "UPDATE service_objects SET row_version=row_version+1 WHERE name='https'")
        self.server.conn.commit()
        with self.server.batch():
            with self.assertRaisesRegex(mgmt.MgmtSyncError, "dependency changed"):
                mgmt._validate_managed_publication(
                    self.server, MACHINE, "central-https", "set", context,
                    target=target, enabled=True)

        v24.rotate_server_epoch(self.server)
        with self.server.batch():
            with self.assertRaisesRegex(mgmt.MgmtSyncError, "old Server epoch"):
                mgmt._validate_managed_publication(
                    self.server, MACHINE, "central-https", "set", context,
                    target=target, enabled=True)

    def test_epoch_is_stable_until_a_restore_rotates_it(self):
        first = v24.current_server_epoch(self.server)
        self.assertEqual(v24.current_server_epoch(self.server), first)
        self.server.restore(self.backup)
        self.assertNotEqual(v24.current_server_epoch(self.server), first)

    def test_receipt_for_a_request_that_the_restore_removed_is_stale_not_an_error(self):
        queued = self._queue()
        epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        self.server.restore(self.backup)  # the backup predates the request
        self.assertIsNone(self._row(queued["id"]))
        outcomes = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE,
            [{"id": queued["id"], "status": "APPLIED", "reason": "", "epoch": epoch}])
        self.assertEqual([o["disposition"] for o in outcomes], ["STALE_EPOCH"])

    def test_stale_receipt_never_changes_a_request_and_is_kept_as_history(self):
        queued = self._queue()
        backup = self.server.backup(os.path.join(self._tmp.name, "with-request.tar"))
        epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        self.server.restore(backup)  # PENDING requests end FAILED/RESTORED
        self.assertEqual(tuple(self._row(queued["id"])[:2]), ("FAILED", "RESTORED"))
        outcomes = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE,
            [{"id": queued["id"], "status": "APPLIED", "reason": "", "epoch": epoch}])
        self.assertEqual([o["disposition"] for o in outcomes], ["STALE_EPOCH"])
        row = self._row(queued["id"])
        self.assertEqual(tuple(row[:2]), ("FAILED", "RESTORED"))
        history = json.loads(row[2] or "[]")
        self.assertEqual([h["status"] for h in history], ["APPLIED"])
        self.assertEqual(history[0].get("stale_epoch"), True)

    def test_stale_receipt_does_not_block_the_other_receipts_of_the_heartbeat(self):
        stale = self._queue("stale-one")
        old_epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        self.server.restore(self.backup)
        fresh = self._queue("fresh-one")
        new_epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        outcomes = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE,
            [{"id": stale["id"], "status": "APPLIED", "reason": "", "epoch": old_epoch},
             {"id": fresh["id"], "status": "FAILED", "reason": "APPLY_FAILED", "epoch": new_epoch}])
        self.assertEqual([o["disposition"] for o in outcomes], ["STALE_EPOCH", "RECORDED"])
        self.assertEqual(tuple(self._row(fresh["id"])[:2]), ("FAILED", "APPLY_FAILED"))

    def test_receipt_with_the_current_epoch_is_recorded_normally(self):
        queued = self._queue()
        epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        outcomes = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE,
            [{"id": queued["id"], "status": "FAILED", "reason": "APPLY_FAILED", "epoch": epoch}])
        self.assertEqual([o["disposition"] for o in outcomes], ["RECORDED"])
        self.assertEqual(tuple(self._row(queued["id"])[:2]), ("FAILED", "APPLY_FAILED"))

    def test_epoch_rotation_at_ack_write_boundary_does_not_accept_old_receipt(self):
        queued = self._queue()
        epoch = v24.deliver_pending_remote_service_requests(self.server, MACHINE)[0]["epoch"]
        original = self.server.operate
        def interleave(command, summary, writer):
            if command == "mgmt remote-service request acknowledgement":
                v24.rotate_server_epoch(self.server)
            return original(command, summary, writer)
        with patch.object(self.server, "operate", side_effect=interleave):
            outcome = v24.acknowledge_managed_remote_service_requests(
                self.server, MACHINE, [{"id": queued["id"], "status": "FAILED",
                    "reason": "APPLY_FAILED", "epoch": epoch}])
        self.assertEqual(outcome[0]["disposition"], "STALE_EPOCH")
        self.assertEqual(tuple(self._row(queued["id"])[:2]), ("PENDING", ""))
        self.assertEqual(json.loads(self._row(queued["id"])[2])[0]["epoch"], epoch)

    def test_dependency_edit_before_first_delivery_rejects_unexecuted_request(self):
        queued = self._queue()
        v24.set_service_object(self.server, "https", type="tcp", port=8443, oneshot=True)
        before = self.server.current_revision()
        self.assertEqual(v24.deliver_pending_remote_service_requests(self.server, MACHINE), [])
        self.assertEqual(tuple(self._row(queued["id"])[:2]), ("FAILED", "CONFLICT"))
        self.assertEqual(self.server.current_revision(), before)

    def test_unrelated_configuration_edit_does_not_invalidate_delivery(self):
        queued = self._queue()
        v24.set_service_object(self.server, "unrelated", type="tcp", port=8443, oneshot=True)
        self.assertEqual([r["id"] for r in
            v24.deliver_pending_remote_service_requests(self.server, MACHINE)], [queued["id"]])

    def test_an_old_agent_without_an_epoch_keeps_the_legacy_behaviour(self):
        queued = self._queue()
        v24.deliver_pending_remote_service_requests(self.server, MACHINE)
        outcomes = v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE,
            [{"id": queued["id"], "status": "FAILED", "reason": "APPLY_FAILED"}])
        self.assertEqual([o["disposition"] for o in outcomes], ["RECORDED"])


if __name__ == "__main__":
    unittest.main()
