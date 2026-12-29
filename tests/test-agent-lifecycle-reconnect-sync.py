#!/usr/bin/env python3
"""A lost-then-restored Server heartbeat is a reconnect: the Agent must fully synchronize.

The Server only asks for reconciliation when the Agent heartbeat was stale for
more than AGENT_HEARTBEAT_SECONDS. A shorter outage during which an operator
changed the Server catalog (for example a Service Object port) therefore never
reached the Agent until a manual `drlink system synchronize`. The Agent itself
knows its heartbeat failed, so the first successful heartbeat afterwards must
run the normal full reconciliation (docs: DRLink synchronizes after reconnect).
"""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_agent_lifecycle as lifecycle  # noqa: E402
import drlink_control_plane as cp  # noqa: E402
import drlink_v24 as v24  # noqa: E402


class AgentLifecycleReconnectSync(unittest.TestCase):
    def setUp(self):
        importlib.reload(lifecycle)  # fresh in-process reconnect tracking
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-reconnect-sync-")
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name

    def run_cycles(self, heartbeats, sync_results=None):
        """Run one reconcile per heartbeat outcome; return the sync mock."""
        sync_results = sync_results or [{"status": "SYNCHRONIZED"}] * len(heartbeats)
        with mock.patch.object(lifecycle, "load_lifecycle_intent", return_value="running"), \
                mock.patch.object(lifecycle, "heartbeat_once", side_effect=heartbeats), \
                mock.patch.object(lifecycle, "reconciliation_needed", return_value=False), \
                mock.patch.object(lifecycle, "local_verification_retry_needed", return_value=False), \
                mock.patch.object(lifecycle, "current_runtime_verification_lost", return_value=False), \
                mock.patch.object(cp, "ControlPlane") as plane, \
                mock.patch.object(v24, "ensure_v2_schema"), \
                mock.patch.object(v24, "synchronize_agent_remote_services",
                                  side_effect=sync_results) as sync:
            self.plane = plane
            for outcome in heartbeats:
                try:
                    lifecycle.reconcile_once(self.root)
                except OSError:
                    self.assertIsInstance(outcome, OSError)
            return sync

    def full_call(self):
        return mock.call(self.plane.return_value, root=self.root, force_runtime=False)

    def test_long_lived_lifecycle_worker_owns_one_transport_scope(self):
        import drlink_mgmt_sync as mgmt
        from contextlib import contextmanager
        events=[]
        @contextmanager
        def scoped():
            events.append("open")
            try:
                yield
            finally:
                events.append("close")
        def loop(root):
            self.assertEqual(events,["open"])
            self.assertEqual(root,self.root)
            return 0
        with mock.patch.object(mgmt,"agent_management_transport",scoped), \
                mock.patch.object(lifecycle,"_worker_loop",side_effect=loop):
            self.assertEqual(lifecycle.worker(self.root),0)
        self.assertEqual(events,["open","close"])

    def test_pending_apply_prevents_worker_runtime_mutation(self):
        etc = Path(self.root) / "etc/frp"
        etc.mkdir(parents=True)
        pending = etc / "apply-pending.json"
        for contents in ('{"schema_version":1,"phase":"prepare"}', '{"schema_version":99}', 'not-json'):
            pending.write_text(contents)
            with mock.patch.object(lifecycle, "_reconcile_once") as reconcile:
                result = lifecycle.reconcile_once(self.root)
                self.assertEqual(result["status"], "DEFERRED")
                reconcile.assert_not_called()
            self.assertEqual(pending.read_text(), contents)
        pending.unlink()
        with mock.patch.object(lifecycle, "_reconcile_once", return_value={"status": "HEARTBEAT"}) as reconcile:
            self.assertEqual(lifecycle.reconcile_once(self.root)["status"], "HEARTBEAT")
            reconcile.assert_called_once_with(self.root)

    def test_normal_worker_defers_pending_enrollment(self):
        state=Path(self.root)/'etc/frp'
        state.mkdir(parents=True)
        marker=state/'enroll-pending.json'
        marker.write_text('retained')
        with mock.patch.object(lifecycle,'_reconcile_once') as reconcile:
            self.assertEqual(lifecycle.reconcile_once(self.root)['reason'],'pending enrollment recovery')
            reconcile.assert_not_called()
        self.assertEqual(marker.read_text(),'retained')

    def test_heartbeat_applies_typed_remote_service_requests(self):
        requests = [{"id": "request"}]
        with mock.patch.object(v24, "apply_managed_remote_service_requests",
                               return_value={"status": "SYNCHRONIZED"}) as apply:
            self.run_cycles([{"reconcile_required": False, "remote_service_requests": requests}])
        apply.assert_called_once_with(self.plane.return_value, requests, root=self.root)

    def test_first_heartbeat_after_failure_runs_full_synchronization(self):
        sync = self.run_cycles([OSError("Server unreachable"), {"reconcile_required": False}])
        self.assertEqual(sync.call_args_list, [self.full_call()])

    def test_reconnect_synchronization_happens_once(self):
        sync = self.run_cycles([OSError("down"), {"reconcile_required": False},
                                {"reconcile_required": False}])
        self.assertEqual(sync.call_args_list, [self.full_call()])

    def test_steady_heartbeats_never_synchronize(self):
        sync = self.run_cycles([{"reconcile_required": False}] * 3)
        sync.assert_not_called()

    def test_synchronization_is_retried_until_the_server_is_reachable(self):
        sync = self.run_cycles(
            [OSError("down"), {"reconcile_required": False}, {"reconcile_required": False},
             {"reconcile_required": False}],
            [{"status": "OFFLINE"}, {"status": "SYNCHRONIZED"}])
        self.assertEqual(sync.call_args_list, [self.full_call(), self.full_call()])

    def test_server_verification_request_stays_verification_only(self):
        sync = self.run_cycles([{"reconcile_required": True}])
        sync.assert_called_once_with(self.plane.return_value, root=self.root,
                                     force_runtime=False, server_verification_only=True)


if __name__ == "__main__":
    unittest.main()
