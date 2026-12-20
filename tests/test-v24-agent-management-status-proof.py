#!/usr/bin/env python3
"""S-023: local FRP success cannot establish an enrolled Server management identity."""
from __future__ import annotations

from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_v24_cli as cli
import drlink_mgmt_sync as mgmt


class _Result:
    """Cursor stand-in: iterable and fetchone(), like sqlite3.Cursor."""
    def __init__(self, rows):
        self._rows = list(rows)

    def __iter__(self):
        return iter(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


def _conn(*, rows=None, row=None):
    """MagicMock connection answering the service query with the given rows and the
    Agent object-catalog query (a separate table) with an empty result."""
    conn = mock.MagicMock()
    answer = list(rows) if rows is not None else ([row] if row is not None else [])

    def execute(sql, *args, **kwargs):
        if "agent_object_catalog" in sql:
            return _Result([])
        return _Result(answer)

    conn.execute.side_effect = execute
    return conn


class CatalogProofTests(unittest.TestCase):
    def setUp(self):
        self.plane = SimpleNamespace(root="/")
        self.healthy_row = {
            "name": "ssh", "destination": "localhost", "service_object": "ssh",
            "enabled": 1, "delete_pending": 0, "pending_allocation": 0,
            "endpoint_host": "203.0.113.9", "endpoint_port": 6006,
            "status": "HEALTHY", "runtime_verified": 1, "reason": "",
        }

    def test_S023_unknown_enrollment_fails_closed_despite_live_frpc(self):
        """Rocky9 reproduction: live FRP alone cannot promote management-denied service."""
        with (
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "fetch_server_catalog",
                              side_effect=mgmt.MgmtSyncError("management identity rejected")) as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
        ):
            state = cli._agent_authenticated_management(self.plane, "Healthy")
            self.assertIs(state, False)
            self.assertEqual(
                cli._agent_service_status(
                    self.plane, self.healthy_row, "Healthy", management_verified=state
                ), "DEGRADED"
            )
            read.assert_called_once_with("/")

    def test_S008_one_missing_proxy_cannot_reuse_global_healthy_runtime(self):
        # FRP's aggregate service may be active while one proxy never bound.
        # A configured target health check is not required for this runtime proof.
        with (
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status",
                       return_value=("DEGRADED", "Runtime proxy is not ready in the active generation.")) as proof,
        ):
            state = cli._agent_service_status(
                self.plane, self.healthy_row, "Healthy", management_verified=True
            )
        self.assertEqual(state, "DEGRADED")
        proof.assert_called_once_with(self.plane, "ssh", root="/")

    def test_auth_success_can_remain_healthy_and_reuses_one_read(self):
        services = [dict(self.healthy_row, name="ssh"), dict(self.healthy_row, name="web")]
        self.plane.conn = _conn(rows=services)
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "fetch_server_catalog", return_value={"managedHosts": [{"id": "registered-host"}]}) as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status", return_value=("HEALTHY", "")),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.handle_show(self.plane, ["remote-services"]), 0)
        self.assertEqual(output.getvalue().count("HEALTHY"), 2)
        read.assert_called_once_with("/")

    def test_S008_list_checks_each_proxy_without_hiding_healthy_sibling(self):
        services = [dict(self.healthy_row, name="ssh"), dict(self.healthy_row, name="web")]
        self.plane.conn = _conn(rows=services)
        def verify(_plane, name, *, root):
            self.assertEqual(root, "/")
            return ("DEGRADED", "Runtime proxy absent") if name == "ssh" else ("HEALTHY", "")
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(cli, "_agent_authenticated_management", return_value=True),
            # offline fixture: never consult the real /var/lib/drlink/server-endpoint.json
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=False),
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status", side_effect=verify) as proof,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.handle_show(self.plane, ["remote-services"]), 0)
        lines = output.getvalue().splitlines()
        ssh = next(line for line in lines if line.startswith("ssh "))
        web = next(line for line in lines if line.startswith("web "))
        self.assertTrue(ssh.endswith("DEGRADED"))
        self.assertTrue(web.endswith("HEALTHY"))
        self.assertEqual(proof.call_count, 2)
        self.assertIn("not application availability at the target", output.getvalue())

    def test_S008_per_service_proof_exception_is_never_healthy(self):
        with (
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status",
                       side_effect=OSError("private runtime details")),
        ):
            self.assertEqual(
                cli._agent_service_status(self.plane, self.healthy_row, "Healthy", True),
                "DEGRADED",
            )

    def test_S008_single_service_does_not_claim_target_listener_verified(self):
        self.plane.conn = _conn(row=self.healthy_row)
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(cli, "_agent_authenticated_management", return_value=True),
            # offline fixture: never consult the real /var/lib/drlink/server-endpoint.json
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=False),
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status",
                       return_value=("HEALTHY", "")),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.handle_show(self.plane, ["remote-service", "ssh"]), 0)
        text = output.getvalue()
        self.assertIn("Status: HEALTHY", text)
        self.assertIn("Target application availability is not established", text)
        self.assertIn("test the public endpoint", text)

    def test_catalog_denied_projects_all_healthy_rows_degraded_once(self):
        services = [dict(self.healthy_row, name="ssh"), dict(self.healthy_row, name="web")]
        self.plane.conn = _conn(rows=services)
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "fetch_server_catalog",
                              side_effect=mgmt.MgmtSyncError("unknown identity")) as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.handle_show(self.plane, ["remote-services"]), 0)
        self.assertEqual(output.getvalue().count("DEGRADED"), 2)
        read.assert_called_once_with("/")

    def test_local_runtime_degraded_does_not_contact_management_server(self):
        with (
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "fetch_server_catalog") as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
        ):
            self.assertIsNone(cli._agent_authenticated_management(self.plane, "Warning"))
            self.assertEqual(cli._agent_service_status(
                self.plane, self.healthy_row, "Warning", management_verified=None
            ), "DEGRADED")
            read.assert_not_called()

    def test_explicit_offline_fixture_keeps_existing_local_semantics(self):
        with (
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=False),
            mock.patch.object(mgmt, "fetch_server_catalog") as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_v24_runtime.verified_remote_service_status", return_value=("HEALTHY", "")),
        ):
            state = cli._agent_authenticated_management(self.plane, "Healthy")
            self.assertIsNone(state)
            self.assertEqual(cli._agent_service_status(
                self.plane, self.healthy_row, "Healthy", management_verified=state
            ), "HEALTHY")
            read.assert_not_called()

    def test_single_service_guidance_is_actionable_without_exposing_auth_error(self):
        self.plane.conn = _conn(row=self.healthy_row)
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "fetch_server_catalog",
                              side_effect=mgmt.MgmtSyncError("sensitive internal denied secret")),
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.handle_show(self.plane, ["remote-service", "ssh"]), 0)
        txt = output.getvalue()
        self.assertIn("Status: DEGRADED", txt)
        self.assertIn("management", txt.lower())
        self.assertIn("system diagnostics", txt)
        self.assertNotIn("sensitive internal", txt)


class PendingReservationAuthVersusOfflineTests(unittest.TestCase):
    """Authentication/TLS/malformed refusals stay refusals; only an unavailable
    Server may fall back to the cached reservations (CLI_REFERENCE: last-observed
    PENDING_INGRESS; drlink_v24.observe_pending_web_agent_records)."""

    CACHED = {
        "id": "pub-1", "name": "portal", "generation": 1, "server_epoch": 1,
        "public_hostname": "portal.example.invalid", "public_scheme": "https",
        "tls_mode": "server", "desired_enabled": True,
    }

    def setUp(self):
        self.plane = SimpleNamespace(root="/")
        self.row = {
            "name": "ssh", "destination": "localhost", "service_object": "ssh",
            "enabled": 1, "delete_pending": 0, "pending_allocation": 0,
            "endpoint_host": "203.0.113.9", "endpoint_port": 6006,
            "status": "HEALTHY", "runtime_verified": 1, "reason": "",
        }
        self.plane.conn = _conn(rows=[self.row], row=None)

    def _show(self, error, args=("remote-services",)):
        with (
            mock.patch.object(cli, "_require_agent"),
            mock.patch.object(cli, "_agent_runtime_level", return_value="Healthy"),
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "cached_pending_web_publications", return_value=[dict(self.CACHED)]),
            mock.patch.object(mgmt, "fetch_server_catalog", side_effect=error) as read,
            mock.patch("drlink_agent_lifecycle.load_lifecycle_intent", return_value="active"),
            mock.patch("drlink_agent_lifecycle.observe_installed_managed_ingress", return_value=None),
            redirect_stdout(io.StringIO()) as output,
        ):
            try:
                rc = cli.handle_show(self.plane, list(args))
                err = None
            except Exception as exc:  # noqa: BLE001 - asserted by callers
                rc, err = None, exc
        return rc, err, output.getvalue(), read

    def test_auth_denial_is_not_an_offline_fallback(self):
        for error in (mgmt.MgmtAuthError("sensitive identity detail"),
                      mgmt.MgmtSyncError("sensitive tls detail")):
            with self.subTest(error=type(error).__name__):
                rc, err, text, read = self._show(error)
                self.assertIsNone(err)
                self.assertEqual(rc, 0)
                self.assertNotIn("portal.example.invalid", text)      # cache not shown as current
                self.assertNotIn("last observed reservation", text)
                self.assertIn("Server management access was refused", text)
                self.assertEqual(text.count("DEGRADED"), 1)           # fail closed, never HEALTHY
                self.assertNotIn("HEALTHY", text)
                self.assertNotIn("sensitive", text)
                read.assert_called_once_with("/")

    def test_unreachable_server_may_show_last_observed_reservations(self):
        rc, err, text, read = self._show(mgmt.MgmtUnavailableError("connection refused"))
        self.assertIsNone(err)
        self.assertEqual(rc, 0)
        self.assertIn("portal.example.invalid", text)
        self.assertIn("PENDING_INGRESS (last observed reservation; live ingress unverified)", text)
        self.assertNotIn("refused", text.replace("connection refused", ""))   # no denial note
        self.assertIn("DEGRADED", text)        # an unreachable Server still cannot project HEALTHY
        self.assertNotIn("HEALTHY", text)
        read.assert_called_once_with("/")

    def test_single_service_denial_does_not_report_not_found_or_leak(self):
        self.plane.conn = _conn(rows=[], row=None)
        rc, err, text, read = self._show(mgmt.MgmtAuthError("sensitive identity detail"),
                                         ("remote-service", "portal"))
        self.assertIsNotNone(err)
        message = str(err)
        self.assertIn("Server management access was refused", message)
        self.assertNotIn("not found", message)
        self.assertNotIn("sensitive", message)

    def test_single_service_unreachable_server_shows_cached_reservation(self):
        self.plane.conn = _conn(rows=[], row=None)
        rc, err, text, read = self._show(mgmt.MgmtUnavailableError("down"), ("remote-service", "portal"))
        self.assertIsNone(err)
        self.assertEqual(rc, 0)
        self.assertIn("portal.example.invalid", text)

    def test_observe_pending_classification(self):
        plane = SimpleNamespace(root="/")
        import drlink_v24 as v24
        with (
            mock.patch.object(mgmt, "use_live_mgmt_path", return_value=True),
            mock.patch.object(mgmt, "cached_pending_web_publications", return_value=["cached"]),
        ):
            with mock.patch.object(mgmt, "fetch_server_catalog",
                                   side_effect=mgmt.MgmtUnavailableError("down")):
                self.assertEqual(v24.observe_pending_web_agent_records(plane), ["cached"])
            for error in (mgmt.MgmtAuthError("denied"), mgmt.MgmtSyncError("tls"),
                          mgmt.MgmtAmbiguousWriteError("ambiguous")):
                with self.subTest(error=type(error).__name__), \
                        mock.patch.object(mgmt, "fetch_server_catalog", side_effect=error):
                    with self.assertRaises(mgmt.MgmtSyncError):
                        v24.observe_pending_web_agent_records(plane)


if __name__ == "__main__":
    unittest.main(verbosity=2)
