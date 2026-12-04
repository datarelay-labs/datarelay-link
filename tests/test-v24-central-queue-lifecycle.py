#!/usr/bin/env python3
"""Central Remote Service request queue lifecycle (IA-04/08/09/12, integrated audit 20261203).

Regression tests are written RED-first against the product source at caed4587.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

MACHINE = "aabbccddeeff00112233445566778899"
HOST = "branch-gateway"


class CentralQueueLifecycle(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        self.server = ControlPlane(self.root)
        self.addCleanup(self.server.close)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_service_object(self.server, "https", type="tcp", port=443, oneshot=True)
        self.server.upsert_client(MACHINE, label=HOST, hostname=HOST)

    def _queue(self, name="central-https", service="https", enabled=True):
        return v24.queue_managed_remote_service(
            self.server, MACHINE, name, destination="this-host",
            service=service, enabled=enabled)

    def _insert_terminal_rows(self, count):
        for index in range(count):
            self.server.conn.execute(
                "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,"
                "desired_json,expected_json,status,reason,created_at,completed_at) "
                "VALUES(?,?,?,?,?,?,'APPLIED','',?,?)",
                ("rsreq_%016x" % (0x1000 + index), MACHINE, "hist-%d" % index, "set",
                 "{}", "null", "2026-12-03T00:00:00Z", "2026-12-03T00:00:01Z"))
        self.server.conn.commit()

    # IA-04: a Service Object named by an unapplied request is a reference.
    def test_pending_request_blocks_service_object_delete_and_recreate(self):
        self._queue()
        refs = v24.service_object_references(self.server, "https")
        self.assertTrue(
            any(r["kind"] == "remote-service-request" for r in refs),
            "pending request must be reported as a Service Object reference: %r" % refs)
        with self.assertRaises(ControlPlaneError):
            v24.unset_service_object(self.server, "https", confirm=True)
        self.assertIsNotNone(v24.get_service_object(self.server, "https"))

    def test_pending_request_protects_network_destination(self):
        v24.set_network_object(self.server, 'fixture-target', type='ip', value='192.0.2.45', oneshot=True)
        queued = v24.queue_managed_remote_service(self.server, MACHINE, 'network-ref',
            destination='fixture-target', service='https', enabled=True)
        self.assertTrue(any(r['kind'] == 'remote-service-request'
                            for r in self.server.object_references('fixture-target')))
        with self.assertRaises(ControlPlaneError):
            v24.unset_network_object(self.server, 'fixture-target', confirm=True)
        v24.cancel_managed_remote_service_request(self.server, MACHINE, 'network-ref')
        self.assertIsNotNone(self.server.get_object('fixture-target'))
        v24.unset_network_object(self.server, 'fixture-target', confirm=True)
        self.assertIsNone(self.server.get_object('fixture-target'))

    def test_pending_request_protects_cross_host_destination(self):
        target = '11223344556677889900aabbccddeeff'
        self.server.upsert_client(target, label='fixture-target', hostname='fixture-target',
            addresses=[{'address': '192.0.2.46', 'active': True}])
        v24.queue_managed_remote_service(self.server, MACHINE, 'host-ref',
            destination='fixture-target', service='https', enabled=True)
        self.assertTrue(any(r['kind'] == 'remote-service-request'
                            for r in self.server.object_references('fixture-target')))
        with self.assertRaises(ControlPlaneError):
            self.server.unset_managed_host(target, confirm=True)
        self.assertIsNotNone(self.server.get_client(target))

    def test_terminal_request_does_not_block_service_object_delete(self):
        self._queue(name="gone", service="ssh")
        self.server.conn.execute(
            "UPDATE managed_remote_service_requests SET status='FAILED', reason='APPLY_FAILED'")
        self.server.conn.commit()
        refs = v24.service_object_references(self.server, "ssh")
        self.assertFalse([r for r in refs if r["kind"] == "remote-service-request"])

    # IA-12: PENDING requests must stay visible however much history exists.
    def test_pending_request_visible_after_more_than_100_newer_terminal_rows(self):
        queued = self._queue()
        self._insert_terminal_rows(120)
        listed = v24.managed_remote_service_requests(self.server, MACHINE)
        self.assertIn(queued["id"], [r["id"] for r in listed])

    # IA-08: an unapplied request can be cancelled; applied ones cannot.
    def test_cancel_pending_request(self):
        queued = self._queue()
        result = v24.cancel_managed_remote_service_request(self.server, MACHINE, "central-https")
        self.assertEqual(result["id"], queued["id"])
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True), [])
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row["status"], row["reason"]), ("FAILED", "CANCELLED"))
        # The slot is free again and the Service Object reference is released.
        self.assertFalse([r for r in v24.service_object_references(self.server, "https")
                          if r["kind"] == "remote-service-request"])
        self._queue()

    def test_cancel_without_pending_request_is_refused(self):
        with self.assertRaises(ControlPlaneError):
            v24.cancel_managed_remote_service_request(self.server, MACHINE, "nothing")

    # IA-09: destination+service already claimed by another pending request.
    def test_duplicate_destination_service_in_pending_request_is_refused(self):
        self._queue(name="first")
        with self.assertRaises(ControlPlaneError) as caught:
            self._queue(name="second")
        self.assertIn("first", str(caught.exception))
        self.assertEqual(len(v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True)), 1)

    def test_cli_cancels_pending_request(self):
        import contextlib
        import io
        import drlink_control_cli as cli
        self._queue()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.dispatch(["unset", "managed-host", MACHINE, "remote-service-request",
                                 "central-https"], plane=self.server)
        self.assertEqual(code, 0)
        self.assertIn("cancelled", out.getvalue().lower())
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True), [])

    # IA-05: a restored backup must not resurrect an unapplied request.
    def test_restore_terminalizes_pending_requests(self):
        queued = self._queue()
        backup = self.server.backup(os.path.join(self.root, "backup.tar"))
        self.server.restore(backup)
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True), [])
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row["id"], row["status"], row["reason"]), (queued["id"], "FAILED", "RESTORED"))
        self.assertIn("restor", v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, row).lower())
        self._queue()

    def test_restore_tool_post_reconcile_terminalizes_pending_requests(self):
        import runpy
        queued = self._queue()
        restore = runpy.run_path(str(ROOT / "tools" / "frp-restore"))
        self.server.conn.commit()
        try:
            restore["post_restore_reconcile"](Path(self.root), previous_revision=self.server.current_revision())
        except restore["RestoreError"]:
            pass  # No forensic client inventory in this fixture; the DB reconciliation already ran.
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row["id"], row["status"], row["reason"]), (queued["id"], "FAILED", "RESTORED"))

    # IA-07: a configuration-only rollback must account for unapplied requests.
    def test_rollback_no_change_reports_pending_requests(self):
        import contextlib
        import io
        import drlink_control_cli as cli
        before = self.server.current_revision()
        queued = self._queue()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.dispatch(["system", "rollback", str(before)], plane=self.server)
        text = out.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn(queued["id"], text)
        self.assertIn("remote-service-request", text)
        self.assertEqual(len(v24.managed_remote_service_requests(self.server, MACHINE, pending_only=True)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
