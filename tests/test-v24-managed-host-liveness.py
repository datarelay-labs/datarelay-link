#!/usr/bin/env python3
"""Time-bounded Managed Host liveness for public CLI and MCP."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import utc_now_iso  # noqa: E402
from drlink_ai_agent import (  # noqa: E402
    AI_AGENT_BUSY_POLL_SECONDS,
    AI_AGENT_IDLE_POLL_SECONDS,
)
from drlink_control_plane import (  # noqa: E402
    MANAGED_HOST_LIVENESS_REFRESH_SECONDS,
    MANAGED_HOST_LIVENESS_SECONDS,
    ControlPlane,
    ControlPlaneError,
)
import product_fixtures  # noqa: E402,F401
from drlink_mcp_bridge import MCPBridge  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402

STALE_SEEN = "2026-09-19T08:29:50Z"
HOST = "Expernet"
MACHINE = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OTHER = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _verify(plane: ControlPlane, name: str) -> None:
    plane.conn.execute(
        "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = ?",
        (name,),
    )
    plane.commit_if_autonomous()


class ManagedHostLivenessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-liveness-")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ.pop("DRLINK_AI_TEST_LOCAL_EXEC", None)
        os.environ.pop("DRLINK_AI_TEST_LOCAL_AGENTS", None)
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE, label=HOST, hostname="expernet-dp1", connected=True)
        self.plane.upsert_client(OTHER, label="other-host", hostname="other", connected=True)
        self._age(MACHINE, STALE_SEEN, connected=1, status="connected", trust="trusted")
        self.plane.set_ai_principal("bot", enabled=True)
        _verify(self.plane, "bot")
        self.principal = self.plane.get_principal("bot")
        v24.set_permission_object(
            self.plane, "read-only", permissions=["host-info"], oneshot=True
        )
        v24.set_ai_access_rule(
            self.plane,
            "allow-info",
            mode="whitelist",
            source="bot",
            destination=HOST,
            permission="read-only",
            enabled=True,
            oneshot=True,
        )
        self.bridge = MCPBridge(root=self.tmp, plane=self.plane, auto_agents=False)

    def tearDown(self):
        self.bridge.close()
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_TEST_ROOT", "DRLINK_CONFIRM"):
            os.environ.pop(key, None)

    def _age(self, client_id, last_seen, *, connected, status, trust):
        self.plane.conn.execute(
            "UPDATE clients SET last_seen = ?, connected = ?, status = ?, trust_status = ? WHERE id = ?",
            (last_seen, connected, status, trust, client_id),
        )
        self.plane.commit_if_autonomous()

    def _client(self, client_id):
        return self.plane.conn.execute(
            "SELECT * FROM clients WHERE id = ?", (client_id,)
        ).fetchone()

    def _show(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.handle_show(self.plane, list(args))
        return buf.getvalue()

    def test_managed_host_selector_matches_id_label_and_hostname(self):
        self.assertEqual(self.plane.get_client(MACHINE)["id"], MACHINE)
        self.assertEqual(self.plane.get_client(MACHINE[:8])["id"], MACHINE)
        self.assertEqual(self.plane.get_client(HOST)["id"], MACHINE)
        self.assertEqual(self.plane.get_client("expernet-dp1")["id"], MACHINE)

        # The label of one Host is the hostname of another: neither may be taken for the other.
        self.plane.conn.execute(
            "UPDATE clients SET hostname = ? WHERE id = ?",
            (HOST, OTHER),
        )
        self.plane.commit_if_autonomous()
        with self.assertRaises(ControlPlaneError):
            self.plane.get_client(HOST)

        # Duplicate hostnames are ambiguous and fail closed.
        self.plane.conn.execute(
            "UPDATE clients SET label = ?, hostname = ? WHERE id = ?",
            ("other-host", "expernet-dp1", OTHER),
        )
        self.plane.commit_if_autonomous()
        with self.assertRaises(ControlPlaneError):
            self.plane.get_client("expernet-dp1")

    def test_discovery_output_completes_host_detail_journey(self):
        """Only CLI list output must be sufficient to select the immutable host."""
        self.plane.conn.execute(
            "UPDATE clients SET label = ? WHERE id = ?",
            ("ATSecu JumpHost", MACHINE),
        )
        self.plane.commit_if_autonomous()
        listing = self._show("managed-hosts")
        row = next(line for line in listing.splitlines() if line.startswith(MACHINE))
        selector = row.split()[0]
        self.assertEqual(selector, MACHINE)
        detail = self._show("managed-host", selector)
        self.assertIn("Host ID: " + selector, detail)
        self.assertIn("Managed Host: ATSecu JumpHost", detail)
        self.assertIn("show managed-host " + selector + " remote-services", detail)
        self.assertIn("No Remote Services reported", self._show(
            "managed-host", selector, "remote-services"))
        with self.assertRaisesRegex(ControlPlaneError, "show managed-hosts"):
            cli.handle_show(self.plane, ["managed-host"])

    def test_enrollment_alone_is_not_a_connection(self):
        row = self._client(MACHINE)
        self.assertEqual(int(row["connected"]), 1)
        self.assertIsNone(row["agent_heartbeat_at"])
        self.assertEqual(self.plane.managed_host_connectivity(row), "registered")
        listed = self._show("managed-hosts")
        self.assertIn("registered", listed)
        self.assertNotIn("connected", listed)
        self.assertIn("Registered, waiting for the first heartbeat", self._show("managed-host", MACHINE))
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE))
        self.assertEqual(self.plane.managed_host_connectivity(self._client(MACHINE)), "connected")

    def test_a_host_that_is_not_trusted_is_shown_as_revoked(self):
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE))
        self._age(MACHINE, utc_now_iso(), connected=1, status="connected", trust="revoked")
        self.assertEqual(self.plane.managed_host_connectivity(self._client(MACHINE)), "revoked")

    def test_connected_host_without_ai_worker_stays_online(self):
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE))
        self.assertTrue(self.plane.refresh_agent_lifecycle(OTHER))
        row = self._client(MACHINE)
        self.assertEqual(int(row["connected"]), 1)
        self.assertEqual(row["status"], "connected")
        self.assertEqual(row["last_seen"], STALE_SEEN)
        self.assertFalse(self.plane.ai_executor_ready(row))
        self.assertEqual(self.plane.ai_executor_status(row), "not_ready")
        self.assertEqual(self.plane.managed_host_connectivity(row), "connected")
        listed = self._show("managed-hosts")
        self.assertIn("HOST ID", listed)
        self.assertIn("NAME", listed)
        self.assertIn(MACHINE, listed)
        self.assertIn("%s  %-24s  %-24s  connected" % (MACHINE, HOST, "expernet-dp1"), listed)
        self.assertIn("Next: show managed-host <HOST-ID>", listed)
        self.assertNotIn("%s  %-24s  %-24s  disconnected" % (MACHINE, HOST, "expernet-dp1"), listed)
        overview = self._show("managed-host", HOST)
        self.assertIn("Status: connected", overview)
        self.assertIn("Agent: Connected", overview)
        self.assertIn("AI executor: not_ready", overview)
        agent = self._show("managed-host", HOST, "agent")
        self.assertIn("Connection   : Connected", agent)
        self.assertIn("Host status  : connected", agent)
        self.assertIn("AI executor  : not_ready", agent)
        listed_hosts = self.bridge.call_tool(self.principal, "list_hosts", {})
        text = listed_hosts["content"][0]["text"]
        self.assertIn(HOST, text)
        self.assertIn('"connectivity": "connected"', text)
        self.assertIn('"ai_executor": "not_ready"', text)
        self.assertNotIn('"connectivity": "disconnected"', text)
        fresh = self._client(OTHER)
        self.assertTrue(self.plane.client_effectively_connected(fresh))
        self.assertIn(OTHER, listed)
        self.assertIn("%s  %-24s  %-24s  connected" % (OTHER, "other-host", "other"), listed)

    def test_account_bound_executor_is_shown_ready_without_opening_legacy_dispatch(self):
        """An approved Agent ran commands while list_hosts kept saying not_ready."""
        def bind(**changes):
            values = dict(ai_execution_version=1, ai_execution_worker="native-job-v1",
                          ai_execution_profile_json="{}", ai_execution_enrollment="e" * 64)
            values.update(changes)
            self.plane.conn.execute(
                "UPDATE clients SET %s WHERE id=?" % ",".join("%s=?" % key for key in values),
                (*values.values(), OTHER))
            self.plane.commit_if_autonomous()
            return self._client(OTHER)

        row = bind()
        self.assertEqual(self.plane.ai_executor_status(row), "ready")
        self.assertFalse(self.plane.ai_executor_ready(row))
        self.assertFalse(self.plane.client_effectively_connected(row))
        for changes in ({"ai_execution_profile_json": None}, {"ai_execution_worker": None},
                        {"last_seen": STALE_SEEN}, {"connected": 0}):
            with self.subTest(changes=changes):
                self.assertEqual(self.plane.ai_executor_status(bind(**changes)), "not_ready")
                self.plane.conn.execute("UPDATE clients SET connected=1,last_seen=? WHERE id=?",
                                        (row["last_seen"], OTHER))
                self.plane.commit_if_autonomous()

    def test_agent_heartbeat_is_separate_from_ai_liveness_and_expires(self):
        self.plane.conn.execute(
            "UPDATE clients SET agent_lifecycle_state = 'connected', agent_heartbeat_at = ? "
            "WHERE id = ?",
            (STALE_SEEN, MACHINE),
        )
        self.plane.commit_if_autonomous()
        stale = self._client(MACHINE)
        self.assertEqual(self.plane.managed_host_connectivity(stale), "stale")
        self.assertFalse(self.plane.ai_executor_ready(stale))
        listed = self._show("managed-hosts")
        self.assertIn("%s  %-24s  %-24s  stale" % (MACHINE, HOST, "expernet-dp1"), listed)

        old_ai_seen = stale["last_seen"]
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE, "connected"))
        fresh = self._client(MACHINE)
        self.assertEqual(self.plane.managed_host_connectivity(fresh), "connected")
        self.assertEqual(fresh["last_seen"], old_ai_seen)
        self.assertFalse(self.plane.ai_executor_ready(fresh))

        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE, "disconnected"))
        disconnected = self._client(MACHINE)
        self.assertEqual(self.plane.managed_host_connectivity(disconnected), "disconnected")
        self.assertEqual(int(disconnected["connected"]), 0)

        # A contradictory legacy connected flag must not suppress recovery.
        self.plane.conn.execute(
            "UPDATE clients SET agent_lifecycle_state = 'connected', agent_heartbeat_at = ?, connected = 0 WHERE id = ?",
            (utc_now_iso(), MACHINE),
        )
        self.plane.commit_if_autonomous()
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE, "connected"))
        repaired = self._client(MACHINE)
        self.assertEqual(int(repaired["connected"]), 1)
        self.assertEqual(self.plane.managed_host_connectivity(repaired), "connected")

    def test_stale_dispatch_fails_closed_without_job_timeout(self):
        started = time.monotonic()
        result = self.bridge.call_tool(
            self.principal, "get_system_info", {"endpoint": HOST}
        )
        elapsed = time.monotonic() - started
        text = result["content"][0]["text"]
        self.assertLess(elapsed, 2.0)
        self.assertIn("Authorization: ALLOW", text)
        self.assertIn("endpoint unavailable", text)
        self.assertNotIn("TIMEOUT", text)
        queued = self.plane.conn.execute("SELECT COUNT(*) FROM ai_jobs").fetchone()[0]
        self.assertEqual(int(queued), 0)

    def test_claim_and_complete_refresh_liveness_without_reviving_revoked(self):
        self.assertFalse(self.plane.client_effectively_connected(self._client(MACHINE)))
        self.plane.claim_ai_jobs(MACHINE, limit=1)
        self.assertTrue(self.plane.client_effectively_connected(self._client(MACHINE)))
        self.assertLessEqual(
            MANAGED_HOST_LIVENESS_SECONDS,
            120,
        )
        self._age(MACHINE, STALE_SEEN, connected=1, status="connected", trust="trusted")
        job_id = self.plane.enqueue_ai_job(
            principal_id=self.principal["id"],
            endpoint_object_id=self.plane.get_object(HOST)["id"],
            client_id=MACHINE,
            capability="get_system_info",
            arguments={},
            patterns=[],
            timeout=5,
        )
        claimed = self.plane.claim_ai_jobs(MACHINE, limit=4)
        match = next(item for item in claimed if item["id"] == job_id)
        self._age(MACHINE, STALE_SEEN, connected=1, status="connected", trust="trusted")
        self.plane.complete_ai_job(
            job_id,
            MACHINE,
            {"result": "ALLOW"},
            claim_token=match["claim_token"],
            attempt_id=match["attempt_id"],
        )
        refreshed = self._client(MACHINE)
        self.assertNotEqual(refreshed["last_seen"], STALE_SEEN)
        self.assertTrue(self.plane.client_effectively_connected(refreshed))
        self.assertEqual(
            self.plane.get_ai_job(job_id)["status"],
            "done",
        )
        self._age(OTHER, STALE_SEEN, connected=1, status="connected", trust="revoked")
        with self.assertRaises(ControlPlaneError):
            self.plane.claim_ai_jobs(OTHER, limit=1)
        revoked = self._client(OTHER)
        self.assertEqual(revoked["last_seen"], STALE_SEEN)
        self.assertEqual(revoked["trust_status"], "revoked")
        self.assertFalse(self.plane.client_effectively_connected(revoked))
        with self.assertRaises(ControlPlaneError):
            self.plane.complete_ai_job(
                job_id,
                OTHER,
                {"result": "ALLOW"},
                claim_token=match["claim_token"],
                attempt_id=match["attempt_id"],
            )

    def test_metadata_upsert_does_not_revive_stale_liveness(self):
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE))
        before = self._client(MACHINE)
        self.plane.upsert_client(
            MACHINE, label=HOST, hostname="expernet-dp1", connected=True
        )
        after = self._client(MACHINE)
        self.assertEqual(after["last_seen"], STALE_SEEN)
        self.assertEqual(after["last_seen"], before["last_seen"])
        self.assertFalse(self.plane.ai_executor_ready(after))
        self.assertEqual(int(after["connected"]), 1)
        self.assertEqual(self.plane.managed_host_connectivity(after), "connected")

    def test_upsert_rereads_metadata_after_concurrent_connection_update(self):
        other = ControlPlane(self.tmp)
        self.addCleanup(other.close)
        before = int(self._client(MACHINE)["row_version"])
        original_mutate = self.plane._mutate
        changed = False

        def interleave(*args, **kwargs):
            nonlocal changed
            if not changed and str(args[0]).startswith("upsert managed-host"):
                changed = True
                other.upsert_client(MACHINE, label="concurrent-label", connected=True)
            return original_mutate(*args, **kwargs)

        with mock.patch.object(self.plane, "_mutate", side_effect=interleave):
            self.plane.upsert_client(MACHINE, connected=True)
        after = self._client(MACHINE)
        self.assertTrue(changed)
        self.assertEqual(after["label"], "concurrent-label")
        self.assertEqual(int(after["row_version"]), before + 2)

    def test_upsert_converges_status_flap_from_current_state(self):
        other = ControlPlane(self.tmp)
        self.addCleanup(other.close)
        original_mutate = self.plane._mutate
        changed = False

        def interleave(*args, **kwargs):
            nonlocal changed
            if not changed and str(args[0]).startswith("upsert managed-host"):
                changed = True
                other.upsert_client(MACHINE, connected=False)
            return original_mutate(*args, **kwargs)

        with mock.patch.object(self.plane, "_mutate", side_effect=interleave):
            self.plane.upsert_client(MACHINE, connected=True)
        current = self._client(MACHINE)
        self.assertTrue(changed)
        self.assertEqual((current["status"], int(current["connected"])), ("connected", 1))

    def test_repeated_claim_polls_do_not_rewrite_liveness(self):
        before_flag = int(self._client(MACHINE)["connected"])
        self.plane.claim_ai_jobs(MACHINE, limit=1)
        first = self._client(MACHINE)
        self.assertEqual(int(first["connected"]), before_flag)
        self.plane.claim_ai_jobs(MACHINE, limit=1)
        self.plane.refresh_managed_host_liveness(MACHINE)
        second = self._client(MACHINE)
        self.assertEqual(second["last_seen"], first["last_seen"])
        self.assertEqual(int(second["row_version"]), int(first["row_version"]))
        self.assertLess(MANAGED_HOST_LIVENESS_REFRESH_SECONDS, MANAGED_HOST_LIVENESS_SECONDS)
        self.assertGreaterEqual(AI_AGENT_IDLE_POLL_SECONDS, 1.0)
        self.assertLess(AI_AGENT_IDLE_POLL_SECONDS, MANAGED_HOST_LIVENESS_SECONDS)
        self.assertLessEqual(AI_AGENT_BUSY_POLL_SECONDS, 0.2)

    def test_explicit_disconnect_is_not_reported_as_stale(self):
        self.assertTrue(self.plane.refresh_agent_lifecycle(MACHINE))
        self._age(MACHINE, utc_now_iso(), connected=0, status="disconnected", trust="trusted")
        row = self._client(MACHINE)
        self.assertEqual(self.plane.managed_host_connectivity(row), "disconnected")
        self.assertFalse(self.plane.ai_executor_ready(row))

    def test_fresh_upsert_stays_inside_liveness_bound(self):
        seen = self._client(OTHER)["last_seen"]
        self.assertTrue(seen)
        self.assertNotEqual(seen, STALE_SEEN)
        self.assertTrue(seen <= utc_now_iso())
        self.assertTrue(self.plane.client_effectively_connected(self._client(OTHER)))


class RequestIdleClaimTests(unittest.TestCase):
    def setUp(self):
        from drlink_control_plane import RequestSpoolMaintenance
        tmp = tempfile.TemporaryDirectory(prefix="drlink-idle-claim-")
        self.addCleanup(tmp.cleanup)
        self.seed = ControlPlane(tmp.name)
        self.addCleanup(self.seed.close)
        self.seed.upsert_client(MACHINE, label=HOST, hostname=HOST, connected=True)
        self.request = ControlPlane(tmp.name, spool_maintenance=RequestSpoolMaintenance())
        self.addCleanup(self.request.close)
        self.request.claim_ai_jobs(MACHINE)
        self.request.conn.execute("PRAGMA busy_timeout=50")

    def enqueue(self, capability="read_file"):
        return self.seed.enqueue_ai_job(principal_id=None, endpoint_object_id=None,
            client_id=MACHINE, capability=capability, arguments={"path":"/fixture"},
            patterns=["/fixture"], timeout=30)

    def test_fresh_empty_claim_does_not_admit_writer(self):
        trace = []
        self.request.conn.set_trace_callback(trace.append)
        self.seed.conn.execute("BEGIN IMMEDIATE")
        try:
            self.assertEqual(self.request.claim_ai_jobs(MACHINE), [])
            self.assertTrue(self.seed.conn.in_transaction)
            self.assertFalse(self.request.conn.in_transaction)
            self.assertNotIn("BEGIN IMMEDIATE", trace)
        finally:
            self.seed.conn.execute("ROLLBACK")

    def test_queued_and_stale_running_are_not_treated_as_idle(self):
        job_id = self.enqueue()
        jobs = self.request.claim_ai_jobs(MACHINE)
        self.assertEqual([j["id"] for j in jobs], [job_id])
        self.seed.conn.execute("UPDATE ai_jobs SET deadline_at=? WHERE id=?", (STALE_SEEN,job_id))
        self.assertEqual(self.request.claim_ai_jobs(MACHINE), [])
        self.assertEqual(self.seed.get_ai_job(job_id)["status"], "expired")

    def test_stale_liveness_is_refreshed_and_revocation_denied(self):
        self.seed.conn.execute("UPDATE clients SET last_seen=? WHERE id=?", (STALE_SEEN,MACHINE))
        self.assertEqual(self.request.claim_ai_jobs(MACHINE), [])
        self.assertNotEqual(self.seed.get_client(MACHINE)["last_seen"], STALE_SEEN)
        self.seed.conn.execute("UPDATE clients SET trust_status='revoked' WHERE id=?", (MACHINE,))
        with self.assertRaisesRegex(ControlPlaneError,"not trusted"):
            self.request.claim_ai_jobs(MACHINE)

    def test_expired_mutating_running_job_requires_recovery(self):
        job_id = self.enqueue("write_file")
        self.assertEqual([j["id"] for j in self.request.claim_ai_jobs(MACHINE)], [job_id])
        self.seed.conn.execute("UPDATE ai_jobs SET deadline_at=? WHERE id=?", (STALE_SEEN,job_id))
        self.assertEqual(self.request.claim_ai_jobs(MACHINE), [])
        self.assertEqual(self.seed.get_ai_job(job_id)["status"], "recovery_required")

    def test_known_replacement_before_snapshot_never_claims_on_old_connection(self):
        job_id = self.enqueue()
        ident = self.request._db_ident
        with mock.patch.object(self.request, "_db_file_ident",
                               return_value=(ident[0], ident[1]+1)):
            with self.assertRaisesRegex(ControlPlaneError, "Control DB changed"):
                self.request.claim_ai_jobs(MACHINE)
        self.assertEqual(self.seed.get_ai_job(job_id)["status"], "queued")
        self.assertFalse(self.request.conn.in_transaction)

    def test_identity_change_during_writer_admission_never_claims(self):
        job_id = self.enqueue()
        ident = self.request._db_ident
        with mock.patch.object(self.request, "_db_file_ident",
                               side_effect=[ident, ident, ident, (ident[0], ident[1]+1)]):
            with self.assertRaisesRegex(ControlPlaneError, "Control DB changed"):
                self.request.claim_ai_jobs(MACHINE)
        self.assertEqual(self.seed.get_ai_job(job_id)["status"], "queued")
        self.assertFalse(self.request.conn.in_transaction)

    def test_known_replacement_before_completion_preserves_running_attempt(self):
        job_id = self.enqueue()
        job = self.request.claim_ai_jobs(MACHINE)[0]
        ident = self.request._db_ident
        with mock.patch.object(self.request, "_db_file_ident",
                               return_value=(ident[0], ident[1]+1)):
            with self.assertRaisesRegex(ControlPlaneError, "Control DB changed"):
                self.request.complete_ai_job(job_id, MACHINE, {"stdout":"fixture"},
                    claim_token=job["claim_token"], attempt_id=job["attempt_id"])
        self.assertEqual(self.seed.get_ai_job(job_id)["status"], "running")
        self.assertFalse(self.request._ai_job_spool_path(job_id).exists())
        self.assertFalse(self.request.conn.in_transaction)

    def test_identity_change_during_snapshot_fails_closed(self):
        ident = self.request._db_ident
        with mock.patch.object(self.request, "_db_file_ident",
                               side_effect=[ident, (ident[0], ident[1]+1)]):
            with self.assertRaisesRegex(ControlPlaneError,"Control DB changed"):
                self.request._claim_snapshot_is_idle(MACHINE,4)
        self.assertFalse(self.request.conn.in_transaction)

    def test_work_committed_after_idle_snapshot_is_seen_on_next_claim(self):
        self.assertTrue(self.request._claim_snapshot_is_idle(MACHINE,4))
        job_id = self.enqueue()
        self.assertEqual([j["id"] for j in self.request.claim_ai_jobs(MACHINE)], [job_id])

    def test_caller_transaction_retains_writer_path(self):
        self.request.conn.execute("BEGIN IMMEDIATE")
        try:
            with mock.patch.object(self.request, "_claim_ai_jobs_in_batch",
                                   wraps=self.request._claim_ai_jobs_in_batch) as claim:
                self.assertEqual(self.request.claim_ai_jobs(MACHINE), [])
                claim.assert_called_once_with(MACHINE,4)
            self.assertTrue(self.request.conn.in_transaction)
        finally:
            self.request.conn.execute("ROLLBACK")


if __name__ == "__main__":
    unittest.main()
