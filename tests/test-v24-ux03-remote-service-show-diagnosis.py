#!/usr/bin/env python3
"""UX-03: Agent `show remote-service <NAME>` carries the service diagnosis.

Integration through the real public handler (`handle_show`) and the real
`_agent_service_status` projection; only the external evidence sources
(runtime level, Server management catalog, per-proxy runtime proof, lifecycle
intent) are substituted. No new command, no write, no outbound probe.
"""
from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_v24_cli as cli  # noqa: E402
from drlink_control_plane import ControlPlaneError  # noqa: E402


def _row(**kw):
    base = {
        "name": "web", "destination": "lan-web", "service_object": "https",
        "enabled": 1, "delete_pending": 0, "pending_allocation": 0,
        "endpoint_host": "203.0.113.9", "endpoint_port": 6001,
        "status": "HEALTHY", "runtime_verified": 1, "reason": "",
    }
    base.update(kw)
    return base


class _EmptyCursor:
    def __iter__(self):
        return iter(())

    def fetchone(self):
        return None


class _Conn:
    """Read-only fake: returns one row and records every statement."""

    def __init__(self, row):
        self.row = row
        self.statements = []

    def execute(self, sql, params=()):
        self.statements.append(sql)
        if "FROM agent_object_catalog" in sql or "request_receipts" in sql:
            # No catalog row, no failed request and no pending web reservation in this legacy-service
            # fixture. The result is both iterated (pending-web scan) and fetchone()d
            # (connection display), like a real empty cursor.
            return _EmptyCursor()
        return SimpleNamespace(fetchone=lambda: self.row)


class RemoteServiceShowDiagnosisTests(unittest.TestCase):
    def _show(self, row, *, runtime="Healthy", mgmt=True, proof=("HEALTHY", ""),
              intent="active", name=None):
        # An isolated, empty root: the show path resolves the Server endpoint under
        # <root>/etc/frp and must never depend on (or be denied by) the host's own /etc/frp.
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        plane = SimpleNamespace(root=root.name, conn=_Conn(row))
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value=runtime),
            mock.patch.object(cli, "_agent_authenticated_management", return_value=mgmt),
            mock.patch.object(cli, "_public_endpoint_host", side_effect=lambda _p, h: h),
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value=intent),
            mock.patch("drlink_v24_runtime.verified_remote_service_status",
                       return_value=proof),
            redirect_stdout(io.StringIO()) as out,
        ):
            rc = cli.handle_show(plane, ["remote-service", name or (row or {}).get("name", "web")])
        return rc, out.getvalue(), plane

    def test_healthy_service_keeps_status_and_never_claims_target_reachable(self):
        rc, text, _ = self._show(_row())
        self.assertEqual(rc, 0)
        # Existing view is preserved.
        self.assertIn("Remote Service: web", text)
        self.assertIn("Status: HEALTHY", text)
        self.assertIn("Verification: Current Agent connection verified.", text)
        # New diagnosis block on the same view.
        self.assertIn("Diagnosis:", text)
        self.assertIn("No failing stage was observed.", text)
        self.assertIn("Target reachability=NOT TESTED (externally unverified)", text)
        self.assertIn("Policy for source=NOT TESTED (configured)", text)
        self.assertIn("Tunnel/Agent=OK (observed)", text)
        self.assertIn("not evidence of external connectivity", text)
        self.assertNotIn("First failing stage", text)

    def test_pending_allocation_names_reservation_and_synchronize(self):
        rc, text, _ = self._show(
            _row(pending_allocation=1, endpoint_port=None, status="PENDING",
                 reason="Waiting for Server synchronization.")
        )
        self.assertEqual(rc, 0)
        self.assertIn("Endpoint: Pending allocation", text)
        self.assertIn("First failing stage: Reservation", text)
        self.assertIn("Next action: system synchronize", text)

    def test_paused_runtime_is_the_failing_stage_with_resume_action(self):
        rc, text, _ = self._show(_row(), intent="paused", proof=("DEGRADED", "paused"))
        self.assertEqual(rc, 0)
        self.assertIn("Reason: Agent runtime is intentionally paused.", text)
        self.assertIn("First failing stage: Tunnel/Agent - Agent runtime is intentionally paused", text)
        self.assertIn("Next action: resume the Agent runtime, then show remote-service web", text)

    def test_unverified_management_identity_is_localised_not_healthy(self):
        rc, text, _ = self._show(_row(), mgmt=False)
        self.assertEqual(rc, 0)
        self.assertIn("Status: DEGRADED", text)
        self.assertIn("First failing stage: Tunnel/Agent - Server management identity could not be verified", text)
        self.assertIn("system diagnostics; on the Server: show managed-hosts", text)
        self.assertNotIn("Verification: Current Agent connection verified.", text)

    def test_unconfirmed_proxy_generation_points_to_synchronize(self):
        rc, text, _ = self._show(
            _row(), proof=("DEGRADED", "Runtime proxy is not ready in the active generation.")
        )
        self.assertEqual(rc, 0)
        self.assertIn("Status: DEGRADED", text)
        self.assertIn("First failing stage: Tunnel/Agent - current proxy generation could not be confirmed", text)
        self.assertIn("Next action: system synchronize", text)

    def test_unhealthy_agent_runtime_points_to_system_diagnostics(self):
        rc, text, _ = self._show(_row(), runtime="Critical")
        self.assertEqual(rc, 0)
        self.assertIn("First failing stage: Tunnel/Agent - Agent runtime is Critical", text)
        self.assertIn("Next action: system diagnostics", text)

    def test_disabled_service_is_not_tested_never_failed_or_healthy(self):
        rc, text, _ = self._show(_row(enabled=0, status="DISABLED"))
        self.assertEqual(rc, 0)
        self.assertIn("Enabled: NO", text)
        self.assertIn("Remote Service=NOT TESTED (configured)", text)
        self.assertNotIn("First failing stage", text)
        self.assertNotIn("Verification: Current Agent connection verified.", text)

    def test_unknown_service_keeps_original_error_and_adds_no_diagnosis(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        plane = SimpleNamespace(root=root.name, conn=_Conn(None))
        with (
            mock.patch.object(cli, "_require_agent"),
            redirect_stdout(io.StringIO()) as out,
        ):
            with self.assertRaises(ControlPlaneError) as ctx:
                cli.handle_show(plane, ["remote-service", "missing"])
        self.assertIn("Remote Service 'missing' was not found.", str(ctx.exception))
        self.assertNotIn("Diagnosis:", out.getvalue())

    def test_show_is_read_only(self):
        _, _, plane = self._show(_row())
        for sql in plane.conn.statements:
            self.assertTrue(sql.lstrip().upper().startswith("SELECT"), sql)


if __name__ == "__main__":
    unittest.main()
