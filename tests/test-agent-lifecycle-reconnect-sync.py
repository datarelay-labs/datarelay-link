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

    def test_rollback_generation_only_accelerates_current_heartbeat(self):
        for state in ("GENERATION_STAGED","REGISTRATION_PROOF_RETAINED","NATIVE_LAUNCH_RETAINED","NATIVE_CHILD_OBSERVED",
                "ADOPTION_RETAINED","ADOPTED_CHILD_OBSERVED","RESTART_REVIEW_OBSERVED_NOT_ACTIVE",
                "RESTART_REGISTRATION_PREPARED_NOT_ACTIVE","RESTART_REGISTRATION_PENDING_NOT_ACTIVE",
                "RESTART_NATIVE_LAUNCH_RETAINED_NOT_ACTIVE","RESTART_NATIVE_CHILD_OBSERVED_NOT_ACTIVE",
                "RESTART_CONTINUATION_RETAINED_NOT_ACTIVE","RESTART_CONTINUED_CHILD_OBSERVED_NOT_ACTIVE",
                "RESTART_CONTINUATION_PENDING_NOT_ACTIVE"):
            self.assertEqual(lifecycle.rollback_generation_heartbeat_delay({"port_web_rollback_generation_state":state},30),2)
        for result in ({},{"status":"HEARTBEAT"},{"port_web_rollback_generation_state":"GENERATION_PENDING"},None):
            self.assertEqual(lifecycle.rollback_generation_heartbeat_delay(result,30),30)
        self.assertEqual(lifecycle.rollback_generation_heartbeat_delay({"port_web_rollback_generation_state":"NATIVE_CHILD_OBSERVED"},1),1)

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

    def test_normal_worker_selects_only_canonical_installed_managed_lifecycle(self):
        import drlink_mgmt_sync as mgmt
        from contextlib import nullcontext
        with mock.patch.object(mgmt,"agent_management_transport",return_value=nullcontext()), \
                mock.patch.object(lifecycle,"_normal_installed_managed_state",return_value=Path("/etc/frp/client-state.json")), \
                mock.patch.object(lifecycle,"_relay_lock") as lock, \
                mock.patch.object(lifecycle,"_worker_loop",return_value=0) as loop:
            self.assertEqual(lifecycle.worker(None),0)
            relay=loop.call_args.kwargs["relay"]
            self.assertIsInstance(relay,lifecycle.ManagedPrivateRelayLifecycle)
            self.assertTrue(relay.require_hint)
            self.assertTrue(relay.suspended)
            lock.assert_not_called()
        self.assertIsNone(lifecycle._normal_installed_managed_state(self.root))
        with mock.patch.object(sys,"platform","darwin"):
            self.assertIsNone(lifecycle._normal_installed_managed_state(None))

    def test_normal_worker_hint_requires_fresh_review_and_releases_lazy_owner(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        from frp_control_locks import ExclusiveFileLock,LockTimeout
        root=Path(self.root)
        state=root/"etc/frp/client-state.json"
        state.parent.mkdir(parents=True)
        state.write_text("{}")
        base=root/"private"
        base.mkdir(mode=0o700)
        attempt=base/("attempt-"+"a"*32)
        def provision(_):
            attempt.mkdir(mode=0o700)
            return attempt
        agent=mock.Mock(root=root,workspace=attempt,installed=False)
        agent.reconcile.return_value={"state":"CHILD_STARTED"}
        review={"state":"REVIEWED_INTENT","managed_lifecycle":True,"retained_lease":None,
                "server_epoch":"epoch","plan_digest":"b"*64,"managed_next_sequence":1}
        lease={"lease_id":"c"*32,"server_epoch":"epoch"}
        owner_lock=state.with_name("client-private-relay-owner.lock")
        with mock.patch.object(lifecycle,"_normal_installed_managed_state",return_value=state), \
                mock.patch.object(PrivateWebRelayAgent,"INSTALLED_WORKSPACE",base), \
                mock.patch.object(PrivateWebRelayAgent,"provision_installed_attempt",side_effect=provision) as create, \
                mock.patch("drlink_frpc_supervisor.PrivateWebRelayAgent",wraps=PrivateWebRelayAgent) as factory, \
                mock.patch.object(mgmt,"request_private_web_relay_review",return_value=review) as inspect, \
                mock.patch.object(mgmt,"request_private_web_relay_reservation",return_value=lease) as reserve, \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action") as revoke:
            # Use real lock and history handling in the isolated fixture.
            factory.INSTALLED_WORKSPACE=base
            factory.INSTALLED_BINARY=PrivateWebRelayAgent.INSTALLED_BINARY
            factory.provision_installed_attempt=create
            factory.return_value=agent
            relay=lifecycle._normal_installed_managed_relay(self.root)
            relay.root=self.root
            relay.retry_seconds=0
            relay.tick()
            inspect.assert_not_called()
            self.assertFalse(owner_lock.exists())
            relay.resume()
            with ExclusiveFileLock(owner_lock,timeout=0):
                relay.tick()
                create.assert_not_called()
                reserve.assert_not_called()
            (state.parent/"apply-pending.json").write_text("retained")
            relay.tick()
            create.assert_not_called()
            (state.parent/"apply-pending.json").unlink()
            # Unknown historical material is not erased or adopted.
            old=base/("attempt-"+"d"*32)
            old.mkdir(mode=0o700)
            (old/"unknown").write_text("retained")
            relay.tick()
            create.assert_not_called()
            self.assertEqual((old/"unknown").read_text(),"retained")
            (old/"unknown").unlink()  # test fixture only
            old.rmdir()
            relay.tick()
            reserve.assert_called_once()
            self.assertEqual(relay.session.lease,lease)
            with self.assertRaises(LockTimeout),ExclusiveFileLock(owner_lock,timeout=0):
                pass
            relay.suspend()
            agent.stop.assert_called_once()
            revoke.assert_called_once_with(root=self.root,lease=lease,action="revoke")
            self.assertIsNone(relay.session)
            self.assertTrue(lifecycle._managed_relay_history_clear(base))
            with ExclusiveFileLock(owner_lock,timeout=0):
                pass

    def test_normal_worker_uses_latest_heartbeat_hint_without_changing_legacy_loop(self):
        import drlink_mcp_runtime as runtime
        relay=lifecycle.ManagedPrivateRelayLifecycle(self.root,mock.Mock(),require_hint=True)
        events=[]
        def tick(**kwargs):
            events.append(relay.suspended)
        results=iter([{"status":"HEARTBEAT"},
            {"status":"HEARTBEAT","web_relay_review_v3":True},
            {"status":"DEFERRED","web_relay_review_v3":True},
            {"status":"HEARTBEAT","web_relay_review_v3":True},
            {"status":"HEARTBEAT"}])
        def heartbeat(_):
            try:
                return next(results)
            except StopIteration:
                raise KeyboardInterrupt
        with mock.patch.object(relay,"tick",side_effect=tick), \
                mock.patch.object(lifecycle,"reconcile_once",side_effect=heartbeat), \
                mock.patch.object(runtime,"publish_runtime_metrics"), \
                mock.patch.object(lifecycle.time,"monotonic",side_effect=range(0,10000,60)), \
                mock.patch.object(lifecycle.time,"sleep"):
            self.assertEqual(lifecycle._worker_loop(self.root,relay=relay),0)
        self.assertEqual(events,[True,False,True,False,True])

    def test_heartbeat_hint_survives_normal_reconciliation_only_when_true(self):
        with mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
                mock.patch.object(lifecycle,"heartbeat_once",side_effect=[
                    {"web_relay_review_v3":True},{"web_relay_review_v3":False},
                    {"web_relay_review_v3":True,"reconcile_required":True}]), \
                mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
                mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
                mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
                mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
                mock.patch.object(v24,"synchronize_agent_remote_services",
                                  return_value={"status":"SYNCHRONIZED"}) as sync:
            self.assertIs(lifecycle.reconcile_once(self.root)["web_relay_review_v3"],True)
            self.assertNotIn("web_relay_review_v3",lifecycle.reconcile_once(self.root))
            result=lifecycle.reconcile_once(self.root)
            self.assertEqual(result,{"status":"SYNCHRONIZED","web_relay_review_v3":True})
            sync.assert_called_once()

    def test_release_receipt_request_and_adoption_preserve_v6_hint(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        digest="a"*64
        receipt={"intent_digest":digest,"version":1}
        heartbeat={"state":"connected","port_web_release_receipts":[receipt],
            "web_relay_review_v3":True,"web_relay_renew_v1":True,
            "web_relay_certificate_v5":True,"web_relay_port_finalization_v6":True,
            "web_relay_rollback_publication_v7":True}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_load_response_mac",return_value="b"*64), \
             mock.patch.object(frontend,"requested_agent_port_releases",return_value=[digest]), \
             mock.patch.object(mgmt,"_request_json",return_value=heartbeat) as request:
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),heartbeat)
            self.assertEqual(request.call_args.args[2]["port_web_release_intents"],[digest])
            self.assertIs(request.call_args.args[2]["port_web_release_epoch_v2"],True)
            v2={**receipt,"version":2,"server_epoch":"new"}
            response={**heartbeat,"port_web_release_receipts":[v2],"server_epoch":"new",
                "remote_service_negotiated":["epoch_v1"],"remote_service_requests":[]}
            request.return_value=response
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),response)
            request.return_value={**response,"server_epoch":"other"}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port release"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
            request.return_value={**heartbeat,"port_web_release_receipts":[{"intent_digest":"c"*64}]}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port release"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
        with mock.patch.object(lifecycle,"heartbeat_once",return_value=heartbeat), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(frontend,"adopt_agent_port_release",return_value=True) as adopt:
            result=lifecycle.reconcile_once(self.root)
            self.assertTrue(result["web_relay_port_finalization_v6"])
            self.assertTrue(result["web_relay_rollback_publication_v7"])
            self.assertEqual(result["port_web_release_adopted"],1)
            adopt.assert_called_once()

    def test_rollback_observation_is_epoch_bound_and_retries_lost_ack(self):
        import time
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        from drlink_runtime_policy import expected_proxy_name
        owner="a"*32
        candidate=frontend._port_rollback_proxy_id(owner,"pub","epoch",2)
        review={"owner_id":owner,"publication_id":"pub","name":"portal","generation":1,
            "server_epoch":"epoch","phase":"LEGACY_FENCED","original_port":6000,"candidate_port":6000,
            "candidate_proxy_id":candidate,"candidate_proxy_name":expected_proxy_name("one",owner,candidate),
            "retirement":None,"history":{},"digest":"b"*64}
        intent=frontend._port_rollback_intent(review,int(time.time()),"c"*32)
        ack={"version":1,"state":"OBSERVED_NOT_ACTIVE","publication_id":"pub","intent_digest":intent["digest"],
            "server_epoch":"epoch","generation":1,"local_state":"PORT_NOT_ARMED",
            "retirement_intent_digest":None,"release_digest":None,"observed_at":intent["issued_at"]}
        ack["digest"]=frontend._web_ingress_digest(ack)
        heartbeat={"state":"connected","server_epoch":"epoch","remote_service_negotiated":["epoch_v1"],
            "remote_service_requests":[],"web_relay_review_v3":True,"port_web_rollback_intent":intent}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_load_response_mac",return_value="d"*64), \
             mock.patch.object(frontend,"requested_agent_port_releases",return_value=[]), \
             mock.patch.object(mgmt,"_request_json",return_value=heartbeat) as request:
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),heartbeat)
            self.assertIs(request.call_args.args[2]["port_web_rollback_observation_v1"],True)
            request.return_value={**heartbeat,"server_epoch":"foreign"}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
            request.return_value={**heartbeat,"port_web_rollback_ack":ack}
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_ack=ack),
                request.return_value)
            self.assertEqual(request.call_args.args[2]["port_web_rollback_ack"],ack)
        with mock.patch.object(lifecycle,"heartbeat_once",side_effect=[heartbeat,heartbeat,
                    {**heartbeat,"port_web_rollback_ack":ack}]), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(frontend,"store_agent_port_rollback_observation",return_value=ack), \
             mock.patch.object(mgmt,"report_agent_lifecycle_on_server",side_effect=[
                    mgmt.MgmtSyncError("lost receipt"),{"port_web_rollback_ack":ack}]) as report:
            first=lifecycle.reconcile_once(self.root)
            self.assertEqual(first["port_web_rollback_state"],"OBSERVATION_PENDING")
            self.assertTrue(first["web_relay_review_v3"])
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_state"],"OBSERVED_NOT_ACTIVE")
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_state"],"OBSERVED_NOT_ACTIVE")
            self.assertEqual(report.call_count,2)

    def test_rollback_restart_lifecycle_retries_receipt_and_refuses_old_authority(self):
        import time,base64
        import drlink_mgmt_sync as mgmt
        import frp_frontend as f
        now=int(time.time())
        req={"version":1,"state":"RESTART_REVIEW_SELECTED","activation":"NOT_ACTIVE",
            "publication_id":"pub","owner_id":"a"*32,"server_epoch":"new","retained_epoch":"old",
            "generation":2,"intent_digest":"b"*64,"stage_digest":"c"*64,
            "candidate_digest":"d"*64,"preparation_digest":"e"*64,"review_digest":"f"*64,
            "challenge":"1"*64,"issued_at":now,"expires_at":now+120}
        req["digest"]=f._web_ingress_digest(req)
        ack={"version":1,"state":"RESTART_REVIEW_OBSERVED","activation":"NOT_ACTIVE",
            "request_digest":req["digest"],"configuration_digest":"2"*64,
            **{k:req[k] for k in ("owner_id","publication_id","server_epoch","generation","candidate_digest")},
            "observed_at":now,"signature":base64.b64encode(b"fixture-signature").decode()}
        heartbeat={"state":"connected","server_epoch":"new","remote_service_negotiated":["epoch_v1"],
            "remote_service_requests":[],"port_web_rollback_restart":req}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_load_response_mac",return_value="a"*64), \
             mock.patch.object(f,"requested_agent_port_releases",return_value=[]), \
             mock.patch.object(mgmt,"_request_json",return_value=heartbeat) as request:
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),heartbeat)
            self.assertTrue(request.call_args.args[2]["port_web_rollback_restart_v1"])
            request.return_value={**heartbeat,"server_epoch":"old"}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port restart"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
            request.return_value={**heartbeat,"port_web_rollback_restart_ack":ack}
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_restart_ack=ack),request.return_value)
            self.assertEqual(request.call_args.args[2]["port_web_rollback_restart_ack"],ack)
            request.return_value=heartbeat
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"not confirmed"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_restart_ack=ack)
        with mock.patch.object(lifecycle,"heartbeat_once",side_effect=[heartbeat,heartbeat,
                {**heartbeat,"port_web_rollback_restart_ack":ack}]), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(f,"store_agent_rollback_restart_observation",return_value=ack), \
             mock.patch.object(mgmt,"report_agent_lifecycle_on_server",side_effect=[
                mgmt.MgmtSyncError("lost receipt"),{"port_web_rollback_restart_ack":ack}]) as report, \
             mock.patch.object(f,"retain_agent_rollback_launch") as launch:
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],"GENERATION_PENDING")
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],"RESTART_REVIEW_OBSERVED_NOT_ACTIVE")
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],"RESTART_REVIEW_OBSERVED_NOT_ACTIVE")
            self.assertEqual(report.call_count,2)
            launch.assert_not_called()

    def test_restart_registration_lifecycle_retries_proof_without_isolated_runtime_launch(self):
        import frp_frontend as f
        import drlink_mgmt_sync as mgmt
        req={"digest":"a"*64}
        ack={"signature":"ack"}
        grant={"digest":"b"*64}
        proof={"signature":"proof"}
        heartbeat={"state":"connected","server_epoch":"new","remote_service_negotiated":["epoch_v1"],
            "remote_service_requests":[],"port_web_rollback_restart":req,"port_web_rollback_restart_ack":ack,
            "port_web_rollback_restart_grant":grant}
        accepted={**heartbeat,"port_web_rollback_restart_proof":proof}
        with mock.patch.object(lifecycle,"heartbeat_once",side_effect=[heartbeat,heartbeat,accepted]), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(f,"store_agent_rollback_restart_observation",return_value=ack), \
             mock.patch.object(f,"store_agent_restart_registration",return_value=proof) as prepare, \
             mock.patch.object(mgmt,"report_agent_lifecycle_on_server",side_effect=[
                mgmt.MgmtSyncError("lost proof receipt"),accepted]) as report, \
             mock.patch.object(f,"retain_agent_restart_launch") as launch:
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],
                "RESTART_REGISTRATION_PENDING_NOT_ACTIVE")
            for _ in range(2):
                self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],
                    "RESTART_REGISTRATION_PREPARED_NOT_ACTIVE")
            self.assertEqual(prepare.call_count,3)
            self.assertEqual(report.call_count,2)
            launch.assert_not_called()

    def test_restart_continuation_superseded_receipt_requires_exact_authenticated_successor(self):
        import time
        import drlink_mgmt_sync as mgmt
        import frp_frontend as f
        now=int(time.time())
        req={"version":1,"state":"RESTART_REVIEW_SELECTED","activation":"NOT_ACTIVE",
            "publication_id":"pub","owner_id":"a"*32,"server_epoch":"new","retained_epoch":"old",
            "generation":2,"intent_digest":"b"*64,"stage_digest":"c"*64,
            "candidate_digest":"d"*64,"preparation_digest":"e"*64,"review_digest":"f"*64,
            "challenge":"1"*64,"issued_at":now,"expires_at":now+120}
        req["digest"]=f._web_ingress_digest(req)
        old={"lease_digest":"2"*64,"observation":{"grant_digest":"3"*64},"signature":"fixture"}
        lease={"server_epoch":"new","activation":"NOT_ACTIVE","sequence":2,"previous_digest":old["lease_digest"],
            "grant_digest":old["observation"]["grant_digest"]}
        response={"state":"connected","server_epoch":"new","remote_service_negotiated":["epoch_v1"],
            "remote_service_requests":[],
            "port_web_rollback_restart_continuation":{"request":req,"lease":lease},
            "port_web_rollback_restart_continuation_superseded":{
                "kind":"CONTINUATION","receipt_digest":f._web_ingress_digest(old)}}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_load_response_mac",return_value="a"*64), \
             mock.patch.object(f,"requested_agent_port_releases",return_value=[]), \
             mock.patch.object(mgmt,"_request_json",return_value=response) as request:
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,
                port_rollback_restart_continuation_receipt=old),response)
            request.return_value={**response,"port_web_rollback_restart_continuation":{
                "request":req,"lease":{**lease,"previous_digest":"0"*64}}}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port restart continuation"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_restart_continuation_receipt=old)
            request.return_value={**response,"port_web_rollback_restart_continuation_superseded":{
                "kind":"CONTINUATION","receipt_digest":"0"*64}}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port restart continuation"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_restart_continuation_receipt=old)
            child={"request_digest":req["digest"],"observation":{"grant_digest":lease["grant_digest"]},"signature":"fixture"}
            request.return_value={**response,"port_web_rollback_restart_continuation":{
                "request":req,"lease":{**lease,"sequence":1,"previous_digest":None}},
                "port_web_rollback_restart_continuation_superseded":{"kind":"CHILD","receipt_digest":f._web_ingress_digest(child)}}
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,
                port_rollback_restart_child=child),request.return_value)

    def test_rollback_generation_delivery_retries_lost_signed_receipt_without_runtime(self):
        import time,base64
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        from drlink_runtime_policy import expected_proxy_name
        owner="a"*32
        candidate=frontend._port_rollback_proxy_id(owner,"pub","epoch",2)
        review={"owner_id":owner,"publication_id":"pub","name":"portal","generation":1,
            "server_epoch":"epoch","phase":"LEGACY_FENCED","original_port":6000,"candidate_port":6000,
            "candidate_proxy_id":candidate,"candidate_proxy_name":expected_proxy_name("one",owner,candidate),
            "retirement":{"intent_digest":"a"*64,"result_digest":"d"*64},"history":{},"digest":"b"*64}
        now=int(time.time())
        intent=frontend._port_rollback_intent(review,now,"c"*32)
        selector={"service":{"id":"service","generation":1,"type":"tcp","port":8080,"application":"http"},
            "destination":{"object_id":None,"object_generation":None,"object_type":None,
                "target_host":"127.0.0.1","target_mode":"self","destination_client_id":owner}}
        stage={"version":1,"state":"STAGE_GENERATION","activation":"NOT_ACTIVE","intent":intent,
            "reservation_digest":"e"*64,"selector":selector,"candidate":frontend._rollback_generation_candidate(intent,selector),
            "challenge":"f"*64,"issued_at":now,"expires_at":now+120,"native_proof_digest":"1"*64}
        stage["digest"]=frontend._web_ingress_digest(stage)
        receipt={"version":1,"state":"GENERATION_STAGED","activation":"NOT_ACTIVE",
            "stage_digest":stage["digest"],"owner_id":owner,"publication_id":"pub","server_epoch":"epoch",
            "generation":2,"candidate_digest":frontend._web_ingress_digest(stage["candidate"]),
            "configuration_digest":"2"*64,"observed_at":now,"signature":base64.b64encode(b"fixture-signature").decode()}
        heartbeat={"state":"connected","server_epoch":"epoch","remote_service_negotiated":["epoch_v1"],
            "remote_service_requests":[],"web_relay_review_v3":True,"port_web_rollback_generation":stage}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_load_response_mac",return_value="d"*64), \
             mock.patch.object(frontend,"requested_agent_port_releases",return_value=[]), \
             mock.patch.object(mgmt,"_request_json",return_value=heartbeat) as request:
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),heartbeat)
            self.assertIs(request.call_args.args[2]["port_web_rollback_generation_v1"],True)
            request.return_value={**heartbeat,"server_epoch":"foreign"}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback generation"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
            request.return_value={**heartbeat,"port_web_rollback_generation_ack":receipt}
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_generation_ack=receipt),
                request.return_value)
            self.assertEqual(request.call_args.args[2]["port_web_rollback_generation_ack"],receipt)
            native={"version":1,"state":"CANDIDATE_ABSENT_NOT_RESERVED","intent_digest":intent["digest"],
                "target_digest":"3"*64,"boot_id":"12345678-1234-1234-1234-123456789abc",
                "invocation":"4"*32,"pid":123,"process_start":"42","config_sha256":"5"*64,
                "binary_sha256":sorted(frontend._MAIN_FRPS_QUALIFIED_SHA256)[0],
                "journal_identity":[1,2,3,4,5],"observed_at":now}
            native["digest"]=frontend._web_ingress_digest(native)
            grant={"version":1,"state":"REGISTER_CANDIDATE","activation":"NOT_ACTIVE",
                "stage_digest":stage["digest"],"ack_digest":frontend._web_ingress_digest(receipt),
                "challenge":"6"*64,"issued_at":now,"expires_at":now+60,"native":native}
            grant["digest"]=frontend._web_ingress_digest(grant)
            request.return_value={**heartbeat,"port_web_rollback_generation_ack":receipt,
                "port_web_rollback_registration_grant":grant}
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root),request.return_value)
            self.assertIs(request.call_args.args[2]["port_web_rollback_registration_v1"],True)
            request.return_value={**request.return_value,"port_web_rollback_registration_grant":{**grant,"challenge":"7"*64}}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback generation"):
                mgmt.report_agent_lifecycle_on_server(root=self.root)
            lease={"server_epoch":"epoch","digest":"8"*64}
            adoption_receipt={"lease_digest":lease["digest"]}
            response={**heartbeat,"port_web_rollback_adoption":lease,
                "port_web_rollback_adoption_receipt":adoption_receipt}
            request.return_value=response
            self.assertEqual(mgmt.report_agent_lifecycle_on_server(root=self.root,
                port_rollback_adoption_receipt=adoption_receipt),response)
            self.assertTrue(request.call_args.args[2]["port_web_rollback_adoption_v1"])
            self.assertEqual(request.call_args.args[2]["port_web_rollback_adoption_receipt"],adoption_receipt)
            request.return_value={**response,"port_web_rollback_adoption_receipt":{}}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback adoption"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_adoption_receipt=adoption_receipt)
            request.return_value={**response,"port_web_rollback_adoption":{**lease,"server_epoch":"other"}}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback adoption"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_adoption_receipt=adoption_receipt)
            request.return_value={**response,"port_web_rollback_generation_ack":receipt,
                "port_web_rollback_registration_grant":grant}
            with self.assertRaisesRegex(mgmt.MgmtSyncError,"Unexpected Port rollback adoption"):
                mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_adoption_receipt=adoption_receipt)
            with mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=True):
                with self.assertRaisesRegex(mgmt.MgmtSyncError,"requires authenticated HTTPS"):
                    mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_generation_ack=receipt)
                with self.assertRaisesRegex(mgmt.MgmtSyncError,"requires authenticated HTTPS"):
                    mgmt.report_agent_lifecycle_on_server(root=self.root,port_rollback_adoption_receipt=adoption_receipt)
        with mock.patch.object(lifecycle,"heartbeat_once",side_effect=[heartbeat,heartbeat,
                    {**heartbeat,"port_web_rollback_generation_ack":receipt}]), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(frontend,"store_agent_port_rollback_generation",return_value=receipt), \
             mock.patch.object(mgmt,"report_agent_lifecycle_on_server",side_effect=[
                    mgmt.MgmtSyncError("lost receipt"),{"port_web_rollback_generation_ack":receipt}]) as report:
            first=lifecycle.reconcile_once(self.root)
            self.assertEqual(first["port_web_rollback_generation_state"],"GENERATION_PENDING")
            self.assertTrue(first["web_relay_review_v3"])
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],"GENERATION_STAGED")
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_rollback_generation_state"],"GENERATION_STAGED")
            self.assertEqual(report.call_count,2)
        with mock.patch.object(lifecycle,"heartbeat_once",return_value=heartbeat), \
             mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
             mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
             mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
             mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
             mock.patch.object(frontend,"store_agent_port_rollback_generation",return_value=receipt), \
             mock.patch.object(frontend,"store_agent_port_rollback_registration") as retain, \
             mock.patch.object(mgmt,"report_agent_lifecycle_on_server",return_value={**heartbeat,
                "port_web_rollback_generation_ack":receipt,"port_web_rollback_registration_grant":grant}):
            result=lifecycle.reconcile_once(self.root)
            self.assertEqual(result["port_web_rollback_generation_state"],"REGISTRATION_PROOF_RETAINED")
            retain.assert_called_once()
            self.assertEqual(retain.call_args.args[1:3],(stage,grant))

    def test_port_retirement_delivery_retry_preserves_existing_relay_hint(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        intent={"digest":"fixture"}
        ack={"state":"INTENT_STORED"}
        heartbeat={"web_relay_review_v3":True,"port_web_retirement_intent":intent}
        with mock.patch.object(lifecycle,"heartbeat_once",side_effect=[
                    heartbeat,heartbeat,{**heartbeat,"port_web_retirement_ack":ack}]), \
                mock.patch.object(lifecycle,"reconciliation_needed",return_value=False), \
                mock.patch.object(lifecycle,"local_verification_retry_needed",return_value=False), \
                mock.patch.object(lifecycle,"current_runtime_verification_lost",return_value=False), \
                mock.patch.object(cp,"ControlPlane"),mock.patch.object(v24,"ensure_v2_schema"), \
                mock.patch.object(frontend,"store_agent_port_web_retirement_intent",return_value=ack), \
                mock.patch.object(mgmt,"report_agent_lifecycle_on_server",side_effect=[
                    mgmt.MgmtSyncError("lost receipt"),{"port_web_retirement_ack":ack}]) as report:
            first=lifecycle.reconcile_once(self.root)
            self.assertEqual(first["port_web_retirement_state"],"DELIVERY_PENDING")
            self.assertTrue(first["web_relay_review_v3"])
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_retirement_state"],"INTENT_STORED")
            self.assertEqual(lifecycle.reconcile_once(self.root)["port_web_retirement_state"],"INTENT_STORED")
            self.assertEqual(report.call_count,2)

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

    def test_installed_agent_explicit_entry_requires_canonical_workspace_and_binary(self):
        import drlink_frpc_supervisor as supervisor
        cls=supervisor.PrivateWebRelayAgent
        workspace=cls.INSTALLED_WORKSPACE/('attempt-'+'a'*32)
        with mock.patch.object(supervisor.os,'geteuid',return_value=0):
            for args in ({'workspace':workspace,'binary':cls.INSTALLED_BINARY},
                         {'workspace':Path('/tmp/foreign'),'binary':cls.INSTALLED_BINARY,'installed':True},
                         {'workspace':workspace,'binary':Path('/tmp/frpc'),'installed':True}):
                with self.subTest(args=args),self.assertRaisesRegex(ValueError,'canonical qualification workspace'):
                    cls('/',**args)
            with self.assertRaisesRegex(ValueError,'cannot bind isolated root'):
                cls(self.root,workspace=workspace,binary=cls.INSTALLED_BINARY,installed=True)

    def test_installed_agent_entrypoint_reuses_signed_one_shot_worker(self):
        with mock.patch.object(lifecycle,'private_relay_worker',
                return_value={'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}) as worker:
            workspace='/var/lib/drlink/runtime/private-web-relay/attempt-'+'a'*32
            self.assertEqual(lifecycle.main(['private-relay','--root','/','--workspace',workspace,
                '--binary','/usr/local/bin/frpc','--epoch','fixture','--digest','b'*64,'--installed']),0)
            worker.assert_called_once_with('/',workspace=workspace,binary='/usr/local/bin/frpc',
                epoch='fixture',digest='b'*64,retire_only=False,review_only=False,installed=True)

    def test_worker_explicit_relay_start_selects_only_reviewed_attempt(self):
        with mock.patch.object(lifecycle,'installed_private_relay_start',
                return_value={'state':'RETIRE_REQUIRED'}) as start, \
                mock.patch.object(lifecycle,'worker',return_value=0) as ordinary:
            self.assertEqual(lifecycle.main(['worker']),0)
            ordinary.assert_called_once_with(None)
            start.assert_not_called()
            with self.assertRaises(SystemExit):
                lifecycle.main(['worker','--private-relay-attempt','a'*32])
            start.assert_not_called()
            self.assertEqual(lifecycle.main(['worker','--private-relay-attempt','a'*32,
                '--epoch','reviewed','--digest','b'*64]),0)
            start.assert_called_once_with('a'*32,epoch='reviewed',digest='b'*64)

    def test_installed_relay_start_does_not_reserve_on_paused_or_reused_attempt(self):
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        from contextlib import nullcontext
        import drlink_mgmt_sync as mgmt
        with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='paused') as intent, \
                mock.patch.object(PrivateWebRelayAgent,'provision_installed_attempt') as provision, \
                mock.patch.object(lifecycle,'worker',return_value=0) as ordinary, \
                mock.patch.object(lifecycle,'SharedPrivateRelaySession') as shared, \
                mock.patch.object(mgmt,'agent_management_transport',side_effect=nullcontext):
            with self.assertRaisesRegex(ValueError,'paused'):
                lifecycle.installed_private_relay_start('a'*32,epoch='reviewed',digest='b'*64)
            provision.assert_not_called()
            shared.assert_not_called()
            intent.return_value='running'
            provision.side_effect=FileExistsError('retained attempt')
            self.assertEqual(lifecycle.installed_private_relay_start('a'*32,epoch='reviewed',digest='b'*64),0)
            ordinary.assert_called_once_with('/')
            shared.assert_not_called()

    def _shared_fixture(self):
        root=Path(self.root)
        state=root/'etc/frp'
        state.mkdir(parents=True)
        workspace=root/'private'
        workspace.mkdir()
        agent=mock.Mock(root=root,workspace=workspace,installed=False)
        agent.reconcile.return_value={'state':'CHILD_STARTED'}
        relay=lifecycle.SharedPrivateRelaySession(agent,epoch='epoch',digest='a'*64)
        return relay,agent,state,workspace

    def test_shared_relay_releases_writer_barriers_between_ticks_and_retires_on_contention(self):
        import drlink_mgmt_sync as mgmt
        from frp_control_locks import ExclusiveFileLock, LockTimeout
        relay,agent,state,workspace=self._shared_fixture()
        review={'state':'REVIEWED_INTENT','server_epoch':'epoch','plan_digest':'a'*64}
        lease={'lease_id':'b'*32}
        locks=[state/'client-software-upgrade.lock',state/'client-synchronize.lock']
        def assert_owned(*args,**kwargs):
            for lock in locks:
                with self.assertRaises(LockTimeout):
                    with ExclusiveFileLock(lock,timeout=0):
                        self.fail('Relay operation lost writer barrier')
        agent.start.side_effect=assert_owned
        with mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), \
                mock.patch.object(mgmt,'request_private_web_relay_reservation',return_value=lease) as reserve, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            relay.tick()
            self.assertTrue((workspace/'relay-attempt.json').is_file())
            self.assertTrue((workspace/'relay-receipt.json').is_file())
            self.assertFalse(relay.finished)
            with ExclusiveFileLock(locks[0],timeout=0), ExclusiveFileLock(locks[1],timeout=0):
                relay.tick()
                self.assertTrue(relay.finished)
            agent.stop.assert_called_once()
            revoke.assert_called_once_with(root=self.root,lease=lease,action='revoke')
            relay.tick()
            reserve.assert_called_once()

    def test_shared_owner_released_only_after_local_exit(self):
        import drlink_mgmt_sync as mgmt
        relay,agent,state,workspace=self._shared_fixture()
        relay.release_owner=mock.Mock()
        relay.lease={'lease_id':'b'*32}
        with mock.patch.object(mgmt,'request_private_web_relay_lease_action',
                side_effect=OSError('ambiguous revoke')):
            with self.assertRaises(OSError):
                relay.retire()
            self.assertIsNone(relay.release_owner)
        relay=lifecycle.SharedPrivateRelaySession(agent,epoch='epoch',digest='a'*64)
        release=mock.Mock()
        relay.release_owner=release
        agent.stop.side_effect=ValueError('unknown local child')
        with self.assertRaisesRegex(ValueError,'unknown local child'):
            relay.retire()
        release.assert_not_called()

    def test_normal_worker_defers_pending_enrollment(self):
        state=Path(self.root)/'etc/frp'
        state.mkdir(parents=True)
        marker=state/'enroll-pending.json'
        marker.write_text('retained')
        with mock.patch.object(lifecycle,'_reconcile_once') as reconcile:
            self.assertEqual(lifecycle.reconcile_once(self.root)['reason'],'pending enrollment recovery')
            reconcile.assert_not_called()
        self.assertEqual(marker.read_text(),'retained')

    def test_shared_relay_ambiguous_reserve_is_consumed_without_retry(self):
        import drlink_mgmt_sync as mgmt
        relay,agent,state,workspace=self._shared_fixture()
        review={'state':'REVIEWED_INTENT','server_epoch':'epoch','plan_digest':'a'*64}
        with mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), \
                mock.patch.object(mgmt,'request_private_web_relay_reservation',side_effect=OSError('lost response')) as reserve, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            with self.assertRaises(OSError):
                relay.tick()
            relay.tick()
            reserve.assert_called_once()
            revoke.assert_not_called()
            agent.start.assert_not_called()
            self.assertTrue(relay.finished)
            self.assertTrue((workspace/'relay-attempt.json').exists())

    def test_managed_relay_renews_only_after_confirmed_retirement_and_fresh_review(self):
        import drlink_mgmt_sync as mgmt
        import os
        root=Path(self.root)
        (root/'etc/frp').mkdir(parents=True)
        base=root/'private'
        base.mkdir(mode=0o700)
        agents=[]
        def create():
            workspace=base/('attempt-%032x'%len(agents))
            workspace.mkdir(mode=0o700)
            agent=mock.Mock(root=root,workspace=workspace,installed=False)
            agent.reconcile.return_value={'state':'CHILD_STARTED'}
            agents.append(agent)
            return agent
        relay=lifecycle.ManagedPrivateRelayLifecycle(self.root,create,retry_seconds=0)
        reviews=[{'state':'REVIEWED_INTENT','managed_lifecycle':True,'retained_lease':None,
                  'server_epoch':'epoch','plan_digest':digest*64,'managed_next_sequence':seq}
                 for seq,digest in enumerate(('a','b'),1)]
        leases=[{'lease_id':ch*32,'server_epoch':'epoch'} for ch in ('a','b')]
        with mock.patch.object(mgmt,'request_private_web_relay_review',
                side_effect=[reviews[0],reviews[0],reviews[1],reviews[1]]) as review, \
                mock.patch.object(mgmt,'request_private_web_relay_reservation',side_effect=leases) as reserve, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            relay.tick()
            reserve.assert_not_called()  # paused before first healthy heartbeat
            relay.resume()
            relay.tick()
            self.assertEqual(relay.session.lease,leases[0])
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            agents[0].reconcile.return_value={'state':'RETIRE_REQUIRED'}
            relay.tick()
            self.assertIsNone(relay.session)
            self.assertTrue(lifecycle._managed_relay_history_clear(base))
            revoke.assert_called_once_with(root=self.root,lease=leases[0],action='revoke')
            relay.tick()
            self.assertEqual(relay.session.lease,leases[1])
            self.assertEqual(reserve.call_args.kwargs['plan_digest'],'b'*64)
            self.assertEqual(review.call_count,4)
            relay.suspend()
            self.assertIsNone(relay.session)
            self.assertTrue(lifecycle._managed_relay_history_clear(base))
            relay.tick()
            self.assertEqual(reserve.call_count,2)
            self.assertEqual(revoke.call_count,2)

    def test_managed_relay_never_retries_ambiguous_reservation_or_revoke(self):
        import drlink_mgmt_sync as mgmt
        for failure in ('reserve','revoke'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                (root/'etc/frp').mkdir(parents=True)
                base=root/'private'
                base.mkdir(mode=0o700)
                workspace=base/('attempt-'+'a'*32)
                workspace.mkdir(mode=0o700)
                agent=mock.Mock(root=root,workspace=workspace,installed=False)
                agent.reconcile.return_value={'state':'RETIRE_REQUIRED'}
                create=mock.Mock(return_value=agent)
                relay=lifecycle.ManagedPrivateRelayLifecycle(tmp,create,retry_seconds=0)
                relay.resume()
                review={'state':'REVIEWED_INTENT','managed_lifecycle':True,'retained_lease':None,
                        'server_epoch':'epoch','plan_digest':'a'*64,'managed_next_sequence':1}
                with mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), \
                        mock.patch.object(mgmt,'request_private_web_relay_reservation',
                            side_effect=OSError('lost reserve') if failure=='reserve' else None,
                            return_value={'lease_id':'b'*32}) as reserve, \
                        mock.patch.object(mgmt,'request_private_web_relay_lease_action',
                            side_effect=OSError('lost revoke') if failure=='revoke' else None):
                    relay.tick()
                    self.assertTrue(relay.finished)
                    self.assertFalse(lifecycle._managed_relay_history_clear(base))
                    relay.tick()
                    relay.resume()
                    relay.tick()
                    reserve.assert_called_once()
                    create.assert_called_once()
                    self.assertTrue(agent.stop.called)

    def _stopped_managed_fixture(self, *, known=True, stopped=True, fenced=False):
        root=Path(self.root)
        base=root/'private'
        base.mkdir(mode=0o700)
        attempt=base/('attempt-'+'a'*32)
        attempt.mkdir(mode=0o700)
        lease={'lease_id':'b'*32,'owner_id':'c'*32,'server_epoch':'epoch',
               'scope_digest':'d'*64,'expires_at':123456}
        prior={'protocol_version':2,'managed_lifecycle':True,'owner_id':lease['owner_id'],
               'state':'REVIEWED_INTENT','retained_lease':None,
               'server_epoch':'epoch','plan_digest':'e'*64}
        intent={'state':'ATTEMPT','server_epoch':'epoch','plan_digest':'e'*64}
        if fenced:
            intent['managed_attempt']={'attempt_id':'a'*32,'sequence':1}
            prior.update(protocol_version=3,managed_next_sequence=1)
        lifecycle._store_relay_receipt(attempt,intent,marker='managed-attempt.json')
        lifecycle._store_relay_receipt(attempt,prior,initial=True)
        if known:
            lifecycle._store_relay_receipt(attempt,lease)
        if stopped:
            lifecycle._store_relay_receipt(attempt,{'state':'LOCAL_STOPPED','reserve_started':True,
                'lease_id':lease['lease_id'] if known else None},marker='relay-local-stopped.json')
        return base,attempt,lease,prior

    def test_managed_recovery_retires_only_exact_lease_and_waits_for_absence(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture()
        retained=dict(prior,state='RETIRE_REQUIRED',retained_lease=lease)
        with mock.patch.object(mgmt,'request_private_web_relay_review',
                side_effect=[retained,retained,prior]) as review, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke, \
                mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            result=lifecycle.reconcile_stopped_managed_relay(self.root,base)
            self.assertEqual(result['state'],'WAITING_SERVER_RETIREMENT')
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            revoke.assert_called_once_with(root=self.root,lease=lease,action='revoke')
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],'CLEAR')
            self.assertTrue(lifecycle._managed_relay_history_clear(base))
            revoke.assert_called_once()
            reserve.assert_not_called()
            self.assertEqual(review.call_count,3)
            self.assertTrue((attempt/'relay-receipt.json').is_file())

    def test_managed_retirement_receipt_cannot_hide_residual_workspace(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,_=self._stopped_managed_fixture(fenced=True)
        lifecycle._record_managed_relay_retirement(attempt,lease['lease_id'])
        marker=attempt/'relay-retired.json'
        identity=(marker.stat().st_ino,marker.read_bytes())
        lifecycle._record_managed_relay_retirement(attempt,lease['lease_id'])
        self.assertEqual((marker.stat().st_ino,marker.read_bytes()),identity)
        with self.assertRaisesRegex(ValueError,'lease changed'):
            lifecycle._record_managed_relay_retirement(attempt,'f'*32)
        self.assertTrue(lifecycle._managed_relay_history_clear(base))
        residual=attempt/'native-material'
        residual.mkdir(mode=0o700)
        with mock.patch.object(mgmt,'request_private_web_relay_review') as review, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base),
                             {'state':'RECOVERY_REQUIRED','remaining':None})
            with self.assertRaisesRegex(ValueError,'material absence'):
                lifecycle._record_managed_relay_retirement(attempt,lease['lease_id'])
            review.assert_not_called()
            revoke.assert_not_called()
        self.assertTrue(residual.is_dir())
        self.assertEqual((marker.stat().st_ino,marker.read_bytes()),identity)
        residual.rmdir()
        receipt=attempt/'relay-receipt.json'
        receipt.unlink()
        lifecycle._store_relay_receipt(attempt,{**lease,'lease_id':'f'*32})
        self.assertFalse(lifecycle._managed_relay_history_clear(base))

    def test_managed_recovery_lost_reservation_never_revokes_unidentified_lease(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture(known=False)
        with mock.patch.object(mgmt,'request_private_web_relay_review',return_value=prior) as review, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke, \
                mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                             'AMBIGUOUS_RESERVATION')
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            review.assert_not_called()
            revoke.assert_not_called()
            reserve.assert_not_called()

    def test_managed_fence_client_validates_signed_operation_binding(self):
        import drlink_mgmt_sync as mgmt
        import time
        owner='a'*32
        attempt={'attempt_id':'b'*32,'sequence':1}
        epoch='epoch'
        digest='c'*64
        receipt={'protocol_version':2,'server_epoch':epoch,'plan_digest':digest,
                 'managed_attempt':attempt,'owner_id':owner,'state':'CANCELLED',
                 'activation':'NOT_ACTIVE','lease_id':None,'lease_retained':False}
        review={'protocol_version':3,'owner_id':owner,'server_epoch':epoch,'plan_digest':digest,
                'state':'REVIEWED_INTENT','activation':'NOT_ACTIVE','route_count':1,
                'retained_lease':None,'managed_lifecycle':True,'managed_next_sequence':1}
        lease={'lease_id':'d'*32,'owner_id':owner,'server_epoch':epoch,'scope_digest':'e'*64,
               'state':'NOT_ACTIVE','expires_at':int(time.time())+120,
               'control_endpoint':{'control_host':'control.example.com','control_port':443,
                   'control_tls_name':'drlink-relay-'+'d'*32+'.control.example.com','review_digest':'f'*64}}
        options=dict(root=self.root,server_epoch=epoch,plan_digest=digest,managed_attempt=attempt)
        with mock.patch.object(mgmt,'resolve_mgmt_base_url',return_value='https://control.example.com'), \
                mock.patch.object(mgmt,'_agent_identity',return_value={'machine_id':owner}), \
                mock.patch.object(mgmt,'_request_json',return_value=review) as request:
            self.assertEqual(mgmt.request_private_web_relay_review(root=self.root,managed=True,fenced=True),review)
            self.assertEqual(request.call_args.args[2],{'protocol_version':3})
            request.return_value=dict(review,managed_next_sequence=True)
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt.request_private_web_relay_review(root=self.root,managed=True,fenced=True)
            request.return_value=dict(lease,managed_attempt=attempt)
            self.assertEqual(mgmt.request_private_web_relay_reservation(**options),lease)
            self.assertEqual(request.call_args.args[2]['managed_attempt'],attempt)
            request.return_value=dict(lease,managed_attempt=dict(attempt,sequence=True))
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.request_private_web_relay_reservation(**options)
            request.return_value=receipt
            self.assertEqual(mgmt.cancel_managed_web_relay_attempt(**options,expected_owner=owner),receipt)
            count=request.call_count
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt.cancel_managed_web_relay_attempt(**options,expected_owner='9'*32)
            self.assertEqual(request.call_count,count)
            request.return_value=dict(receipt,managed_attempt=dict(attempt,sequence=2))
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.cancel_managed_web_relay_attempt(**options,expected_owner=owner)

    def test_managed_replacement_client_binds_both_attempts_and_predecessor(self):
        import drlink_mgmt_sync as mgmt
        import time
        owner='a'*32
        attempt={'attempt_id':'b'*32,'sequence':2}
        link={'predecessor_lease_id':'c'*32,'predecessor_scope_digest':'d'*64,
              'predecessor_attempt':{'attempt_id':'e'*32,'sequence':1},'attempt':attempt}
        options=dict(root=self.root,server_epoch='epoch',plan_digest='f'*64,
                     managed_attempt=attempt,replacement=link)
        lease={'lease_id':'1'*32,'owner_id':owner,'server_epoch':'epoch','scope_digest':'2'*64,
               'state':'NOT_ACTIVE','expires_at':int(time.time())+3600,
               'renew_until':int(time.time())+900,'replacement':link,
               'control_endpoint':{'control_host':'control.example.com','control_port':443,
                   'control_tls_name':'drlink-relay-'+'1'*32+'.control.example.com','review_digest':'3'*64}}
        receipt={'protocol_version':3,'server_epoch':'epoch','plan_digest':'f'*64,
                 'managed_attempt':attempt,'replacement':link,'owner_id':owner,'state':'CANCELLED',
                 'activation':'NOT_ACTIVE','lease_id':None,'lease_retained':False}
        with mock.patch.object(mgmt,'resolve_mgmt_base_url',return_value='https://control.example.com'), \
                mock.patch.object(mgmt,'_agent_identity',return_value={'machine_id':owner}), \
                mock.patch.object(mgmt,'_request_json',return_value=dict(lease,managed_attempt=attempt)) as req:
            self.assertEqual(mgmt.request_private_web_relay_reservation(**options,renewable=True),lease)
            self.assertEqual(req.call_args.args[2],{'protocol_version':4,'server_epoch':'epoch',
                'plan_digest':'f'*64,'managed_attempt':attempt,'replacement':link})
            for bad in ({**lease,'replacement':{**link,'predecessor_scope_digest':'0'*64}},
                        {**lease,'lease_id':link['predecessor_lease_id']},
                        {**lease,'scope_digest':link['predecessor_scope_digest']}):
                req.return_value=dict(bad,managed_attempt=attempt)
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    mgmt.request_private_web_relay_reservation(**options,renewable=True)
            req.return_value=receipt
            self.assertEqual(mgmt.cancel_managed_web_relay_attempt(**options,expected_owner=owner),receipt)
            self.assertEqual(req.call_args.args[2]['protocol_version'],3)
            req.return_value=dict(receipt,lease_id=link['predecessor_lease_id'],lease_retained=True)
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.cancel_managed_web_relay_attempt(**options,expected_owner=owner)

    def test_replacement_material_client_binds_signed_pair_and_local_csr(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        import time
        owner="a"*32
        lid="1"*32
        link={"predecessor_lease_id":"2"*32,"predecessor_scope_digest":"3"*64,
              "predecessor_attempt":{"attempt_id":"4"*32,"sequence":1},
              "attempt":{"attempt_id":"5"*32,"sequence":2}}
        now=int(time.time())
        name="drlink-relay-"+lid+".control.example.com"
        lease={"lease_id":lid,"owner_id":owner,"server_epoch":"epoch","scope_digest":"6"*64,
               "state":"NOT_ACTIVE","expires_at":now+1800,"renew_until":now+900,
               "replacement":link,"control_endpoint":{"control_host":"control.example.com",
                   "control_port":443,"control_tls_name":name,"review_digest":"7"*64}}
        scope={"owner_id":owner,"server_epoch":"epoch","digest":lease["scope_digest"]}
        native_lease={"lease_id":lid,"scope":scope,"created_at":now-10,
                      "expires_at":lease["expires_at"],"renew_until":lease["renew_until"]}
        change={}
        def reply(method,url,body,**kwargs):
            self.assertEqual(method,"POST")
            self.assertTrue(url.endswith("/v1/web-relay/material"))
            self.assertEqual(body["protocol_version"],2)
            self.assertEqual(body["replacement"],link)
            self.assertEqual(body["control_review_digest"],lease["control_endpoint"]["review_digest"])
            self.assertEqual(body["scope_digest"],lease["scope_digest"])
            csr=frontend._web_relay_read_csr(body["csr_pem"],owner,lid)
            _,agent,_=frontend._build_web_relay_session_material(native_lease,csr,
                control_tls_name=name,now=now)
            agent.update(protocol_version=2,replacement=link,connection={"control_host":"control.example.com",
                "control_port":443,"control_tls_name":name,"routes":[{"proxy_name":"proxy",
                "target_host":"127.0.0.1","target_port":8080,"relay_port":18001}]})
            agent.update(change)
            return agent
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
                mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
                mock.patch.object(mgmt,"_request_json",side_effect=reply) as req:
            result=mgmt.request_private_web_relay_material(root=self.root,lease=lease)
            self.assertEqual(result["connection"]["control_tls_name"],name)
            self.assertIn("private_key",result)
            self.assertNotIn("replacement",result)
            self.assertEqual(req.call_count,1)
            for field,bad in (("protocol_version",1),("replacement",{**link,
                    "predecessor_scope_digest":"0"*64}),("replacement",{**link,"attempt":{
                    "attempt_id":"9"*32,"sequence":3}}),("scope_digest","0"*64)):
                change.clear()
                change[field]=bad
                count=req.call_count
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    mgmt.request_private_web_relay_material(root=self.root,lease=lease)
                self.assertEqual(req.call_count,count+1)
            count=req.call_count
            for bad in ({**lease,"replacement":{**link,"predecessor_lease_id":lid}},
                        {k:v for k,v in lease.items() if k!="control_endpoint"},
                        {k:v for k,v in lease.items() if k!="renew_until"}):
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_web_relay_material(root=self.root,lease=bad)
            self.assertEqual(req.call_count,count)

    def test_reserved_successor_owns_independent_child_and_consumed_material_attempt(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        import time
        for lose_material in (False,True):
            with self.subTest(lose_material=lose_material):
                root=Path(self.root)/str(lose_material)
                root.mkdir()
                state=root/'etc/frp'
                state.mkdir(parents=True)
                base=root/'attempts'
                base.mkdir(mode=0o700)
                old=base/('attempt-'+'a'*32)
                old.mkdir(mode=0o700)
                new=base/('attempt-'+'b'*32)
                new.mkdir(mode=0o700)
                old_agent=mock.Mock(root=root,workspace=old,installed=False,binary=Path('/fixture/frpc'))
                old_agent.reconcile.return_value={'state':'CHILD_STARTED'}
                prior_attempt={'attempt_id':'a'*32,'sequence':1}
                next_attempt={'attempt_id':'b'*32,'sequence':2}
                relay=lifecycle.SharedPrivateRelaySession(old_agent,epoch='epoch',digest='c'*64,
                    managed=True,renewable=True,managed_attempt=prior_attempt)
                relay.lease={'lease_id':'d'*32,'owner_id':'e'*32,'scope_digest':'f'*64,
                    'server_epoch':'epoch','expires_at':int(time.time())+1800}
                relay.attempted=True
                relay.reserve_started=True
                lifecycle._store_relay_receipt(old,{'state':'ATTEMPT','server_epoch':relay.epoch,
                    'plan_digest':relay.digest,'managed_attempt':prior_attempt},marker='managed-attempt.json')
                link={'predecessor_lease_id':relay.lease['lease_id'],
                    'predecessor_scope_digest':relay.lease['scope_digest'],
                    'predecessor_attempt':prior_attempt,'attempt':next_attempt}
                intent={'state':'REPLACEMENT_ATTEMPT','owner_id':relay.lease['owner_id'],
                        'server_epoch':relay.epoch,'plan_digest':relay.digest,'replacement':link}
                lease={**relay.lease,'lease_id':'1'*32,'scope_digest':'2'*64,'replacement':link,
                    'state':'NOT_ACTIVE','renew_until':int(time.time())+300}
                lifecycle._store_relay_receipt(old,intent,marker='relay-replacement-intent.json')
                lifecycle._store_relay_receipt(old,lease,marker='relay-replacement-receipt.json')
                candidate=object.__new__(PrivateWebRelayAgent)
                candidate.root=root
                candidate.binary=old_agent.binary
                candidate.installed=False
                candidate.workspace=new
                candidate._attempted=False
                candidate._retired=False
                candidate._process=None
                candidate._directory=None
                def start(received):
                    self.assertEqual(received,lease)
                    marker=lifecycle._managed_receipt(old/'relay-replacement-started.json')
                    self.assertEqual(marker['lease_id'],lease['lease_id'])
                    self.assertEqual(marker['replacement'],link)
                    self.assertEqual(lifecycle._managed_receipt(new/'relay-receipt.json'),lease)
                    if lose_material:
                        raise mgmt.MgmtAmbiguousWriteError('fixture material lost')
                    candidate._process=mock.Mock()
                    return {'lease_id':lease['lease_id'],'state':'CHILD_STARTED','activation':'NOT_ACTIVE'}
                def stop():
                    candidate._process=None
                    return {'lease_id':lease['lease_id'],'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}
                candidate.start=mock.Mock(side_effect=start)
                candidate.stop=mock.Mock(side_effect=stop)
                candidate.reconcile=mock.Mock(return_value={
                    'lease_id':lease['lease_id'],'state':'CHILD_STARTED','activation':'NOT_ACTIVE'})
                with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='running'), \
                        mock.patch.object(mgmt,'cancel_managed_web_relay_attempt') as cancel:
                    if lose_material:
                        with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                            relay.start_reserved_successor(candidate)
                    else:
                        self.assertEqual(relay.start_reserved_successor(candidate)['state'],'CHILD_STARTED')
                        self.assertEqual(relay.reconcile_successor()['state'],'CHILD_STARTED')
                        with self.assertRaisesRegex(ValueError,'local teardown unconfirmed'):
                            lifecycle._cancel_unissued_relay_successor(str(root),old,relay.lease,
                                relay.epoch,relay.digest,prior_attempt)
                        cancel.assert_not_called()
                        relay._stop_successor_child()
                    self.assertTrue(relay.successor_local_stopped)
                    self.assertEqual(lifecycle._managed_receipt(old/'relay-replacement-local-stopped.json'),
                        {'state':'LOCAL_STOPPED','lease_id':lease['lease_id'],'replacement':link})
                    with self.assertRaisesRegex(ValueError,'successor child unavailable'):
                        relay.start_reserved_successor(candidate)
                    candidate.start.assert_called_once()
                    candidate.stop.assert_called_once()
                    old_agent.stop.assert_not_called()
                    self.assertFalse(relay.finished)
                    cancel.assert_not_called()
                    self.assertEqual(lifecycle.reconcile_stopped_managed_relay(str(root),base)['state'],
                                     'RECOVERY_REQUIRED')

    def test_managed_rollover_continues_acknowledged_reservation_before_material(self):
        import time
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        root=Path(self.root)
        state=root/"etc/frp"
        state.mkdir(parents=True)
        base=root/"attempts"
        base.mkdir(mode=0o700)
        old=base/("attempt-"+"a"*32)
        old.mkdir(mode=0o700)
        new=base/("attempt-"+"b"*32)
        prior={"attempt_id":"a"*32,"sequence":1}
        following={"attempt_id":"b"*32,"sequence":2}
        agent=mock.Mock(root=root,workspace=old,installed=False,binary=Path("/fixture/frpc"))
        agent.reconcile.return_value={"state":"CHILD_STARTED"}
        session=lifecycle.SharedPrivateRelaySession(agent,epoch="epoch",digest="c"*64,
                managed=True,renewable=True,managed_attempt=prior)
        session.reserve_started=True
        now=int(time.time())
        session.lease={"lease_id":"d"*32,"owner_id":"e"*32,"scope_digest":"f"*64,
                       "server_epoch":"epoch","expires_at":now+500}
        link={"predecessor_lease_id":session.lease["lease_id"],"predecessor_scope_digest":session.lease["scope_digest"],
              "predecessor_attempt":prior,"attempt":following}
        intent={"state":"REPLACEMENT_ATTEMPT","owner_id":session.lease["owner_id"],
                "server_epoch":"epoch","plan_digest":"c"*64,"replacement":link}
        receipt={**session.lease,"lease_id":"1"*32,"scope_digest":"2"*64,"replacement":link,
                 "state":"NOT_ACTIVE","renew_until":now+200}
        lifecycle._store_relay_receipt(old,intent,marker="relay-replacement-intent.json")
        candidate=object.__new__(PrivateWebRelayAgent)
        candidate.root=root
        candidate.binary=agent.binary
        candidate.installed=False
        candidate.workspace=new
        candidate._attempted=candidate._retired=False
        candidate._directory=candidate._process=None
        def start(lease):
            self.assertEqual(lease,receipt)
            self.assertTrue((old/"relay-replacement-started.json").exists())
            return {"lease_id":lease["lease_id"],"state":"CHILD_STARTED","activation":"NOT_ACTIVE"}
        candidate.start=mock.Mock(side_effect=start)
        def provision(attempt):
            self.assertEqual(attempt,following["attempt_id"])
            if factory.call_count==1:
                raise OSError("transient provisioning failure before create")
            new.mkdir(mode=0o700)
            return candidate
        factory=mock.Mock(side_effect=provision)
        managed=lifecycle.ManagedPrivateRelayLifecycle(self.root,mock.Mock(),successor_factory=factory,retry_seconds=1)
        managed.session=session
        managed.promotion_supported=managed.renewable=True
        next_check=100.0
        with mock.patch.object(lifecycle.time,"monotonic",side_effect=lambda:next_check), \
                mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
                mock.patch.object(mgmt,"request_private_web_relay_reservation") as reserve, \
                mock.patch.object(session,"promote_reserved_successor"):
            managed._advance_replacement()  # ambiguous remote reservation; no local work
            reserve.assert_not_called()
            factory.assert_not_called()
            lifecycle._store_relay_receipt(old,receipt,marker="relay-replacement-receipt.json")
            next_check+=1
            managed._advance_replacement()  # safe local failure, before workspace exists
            factory.assert_called_once()
            self.assertFalse(new.exists())
            managed._advance_replacement()  # bounded local retry
            self.assertEqual(factory.call_count,1)
            next_check+=1
            with mock.patch.object(lifecycle.time,"time",return_value=receipt["renew_until"]):
                managed._advance_replacement()
            self.assertEqual(factory.call_count,1)
            next_check+=1
            new.mkdir(mode=0o700)  # previously observed by another local lifecycle
            managed._advance_replacement()
            self.assertEqual(factory.call_count,1)
            self.assertTrue(new.is_dir())
            new.rmdir()  # isolated scenario reset only; production never removes or reuses
            next_check+=1
            managed._advance_replacement()
            self.assertEqual(factory.call_count,2)
            self.assertIs(session.successor_agent,candidate)
            candidate.start.assert_called_once_with(receipt)
            managed._advance_replacement()
            candidate.start.assert_called_once()
            reserve.assert_not_called()
            agent.stop.assert_not_called()

    def test_managed_successor_durable_intent_survives_lost_reservation(self):
        import drlink_mgmt_sync as mgmt
        import time
        relay,agent,state,workspace=self._shared_fixture()
        relay.managed=True
        relay.renewable=True
        relay.managed_attempt={'attempt_id':'a'*32,'sequence':1}
        relay.reserve_started=True
        relay.attempted=True
        lease={'lease_id':'b'*32,'owner_id':'c'*32,'server_epoch':relay.epoch,
               'scope_digest':'d'*64,'expires_at':int(time.time())+3600}
        relay.lease=lease
        review={'state':'RETIRE_REQUIRED','retained_lease':lease,'managed_lifecycle':True,
                'server_epoch':relay.epoch,'plan_digest':relay.digest,'managed_next_sequence':2}
        status={**lease,'ingress_state':'INGRESS_READY','authority_current':True}
        def lost(**kwargs):
            intent=lifecycle._managed_receipt(workspace/'relay-replacement-intent.json')
            self.assertEqual(intent['replacement'],kwargs['replacement'])
            self.assertEqual(intent['replacement']['predecessor_attempt'],relay.managed_attempt)
            self.assertEqual(intent['replacement']['predecessor_lease_id'],lease['lease_id'])
            raise OSError('lost reservation reply')
        with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='running'), \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action',return_value=status), \
                mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), \
                mock.patch.object(mgmt,'request_private_web_relay_reservation',side_effect=lost) as reserve:
            with self.assertRaises(OSError):
                relay.reserve_successor()
            self.assertFalse(relay.finished)
            self.assertFalse((workspace/'relay-replacement-receipt.json').exists())
            with self.assertRaisesRegex(ValueError,'successor unavailable'):
                relay.reserve_successor()
            reserve.assert_called_once()
            agent.start.assert_not_called()
            agent.stop.assert_not_called()
        link=lifecycle._managed_receipt(workspace/'relay-replacement-intent.json')['replacement']
        receipt={'protocol_version':3,'owner_id':lease['owner_id'],'server_epoch':relay.epoch,
                 'plan_digest':relay.digest,'managed_attempt':link['attempt'],'replacement':link,
                 'state':'CANCELLED','activation':'NOT_ACTIVE','lease_id':'e'*32,'lease_retained':True}
        args=(self.root,workspace,lease,relay.epoch,relay.digest,relay.managed_attempt)
        with mock.patch.object(mgmt,'cancel_managed_web_relay_attempt',return_value=receipt) as cancel:
            self.assertFalse(lifecycle._cancel_unissued_relay_successor(*args))
            self.assertFalse((workspace/'relay-replacement-cancelled.json').exists())
            cancel.return_value={**receipt,'lease_retained':False}
            self.assertTrue(lifecycle._cancel_unissued_relay_successor(*args))
            self.assertTrue(lifecycle._cancel_unissued_relay_successor(*args))
            self.assertEqual(cancel.call_count,2)
            self.assertEqual(cancel.call_args.kwargs['replacement'],link)
            self.assertEqual(cancel.call_args.kwargs['expected_owner'],lease['owner_id'])
        agent.stop.assert_not_called()

    def test_installed_ingress_observation_does_not_cache_or_revive_stopped_attempt(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        attempt=Path(self.root)/"attempt-fixture"
        attempt.mkdir()
        lease={"server_epoch":"epoch"}
        reply={"ingress_state":"INGRESS_READY"}
        with mock.patch.object(lifecycle,"_normal_installed_managed_state",return_value=Path("/etc/frp/client-state.json")), \
                mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
                mock.patch.object(lifecycle,"_managed_relay_attempts",return_value=[(attempt,{"server_epoch":"epoch"})]), \
                mock.patch.object(lifecycle,"_managed_receipt",return_value=lease), \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action",return_value=reply) as query:
            self.assertEqual(lifecycle.observe_installed_managed_ingress(self.root),reply)
            query.assert_called_once_with(root=self.root,lease=lease,action="status",observe_ingress=True)
            with mock.patch.object(lifecycle,"_managed_receipt",side_effect=[lease,{"server_epoch":"changed"}]):
                self.assertIsNone(lifecycle.observe_installed_managed_ingress(self.root))
            query.side_effect=mgmt.MgmtSyncError("offline")
            self.assertIsNone(lifecycle.observe_installed_managed_ingress(self.root))
            def stopped(**kwargs):
                (attempt/"relay-local-stopped.json").write_text("{}")
                return reply
            query.side_effect=stopped
            self.assertIsNone(lifecycle.observe_installed_managed_ingress(self.root))
            count=query.call_count
            self.assertIsNone(lifecycle.observe_installed_managed_ingress(self.root))
            self.assertEqual(query.call_count,count)

    def test_live_ingress_status_receipt_rejects_unbound_routes(self):
        import drlink_mgmt_sync as mgmt
        import time
        owner="a"*32
        lease={"lease_id":"b"*32,"owner_id":owner,"server_epoch":"epoch",
               "scope_digest":"c"*64,"expires_at":int(time.time())+600}
        reply={**lease,"phase":"RESERVED","authority_current":True,"runtime_claimed":True,
               "activation":"NOT_ACTIVE","protocol_version":2,"ingress_state":"INGRESS_READY",
               "ready_routes":[{"publication_id":"pub-one","generation":1}]}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
                mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
                mock.patch.object(mgmt,"_request_json",return_value=reply) as request:
            args=dict(root=self.root,lease=lease,action="status",observe_ingress=True)
            self.assertEqual(mgmt.request_private_web_relay_lease_action(**args),reply)
            self.assertEqual(request.call_args.args[2]["protocol_version"],2)
            for bad in ({"authority_current":False},{"ready_routes":[]},
                        {"ready_routes":[{"publication_id":"pub-one","generation":True}]},
                        {"ready_routes":reply["ready_routes"]*2},{"server_epoch":"foreign"}):
                request.return_value={**reply,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_web_relay_lease_action(**args)

    def test_preparation_status_is_never_serving_authority_or_renewal(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        import time
        now=int(time.time())
        owner="a"*32
        link={"predecessor_lease_id":"c"*32,"predecessor_scope_digest":"d"*64,
              "predecessor_attempt":{"attempt_id":"e"*32,"sequence":1},
              "attempt":{"attempt_id":"f"*32,"sequence":2}}
        lease={"lease_id":"b"*32,"owner_id":owner,"server_epoch":"epoch",
               "scope_digest":"1"*64,"expires_at":now+1800,"renew_until":now+250,
               "replacement":link}
        reply={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest","expires_at","replacement")}
        reply.update(phase="RESERVED",authority_current=False,runtime_claimed=True,
                     activation="NOT_ACTIVE",protocol_version=3,preparation_state="PREPARED",
                     preparation_current=True,ready_routes=[{"publication_id":"pub","generation":1}])
        args=dict(root=self.root,lease=lease,action="status",observe_preparation=True)
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
                mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
                mock.patch.object(mgmt,"_request_json",return_value=reply) as request:
            self.assertEqual(mgmt.request_private_web_relay_lease_action(**args),reply)
            self.assertEqual(request.call_args.args[2],{"protocol_version":3,"lease_id":lease["lease_id"],
                "server_epoch":"epoch","scope_digest":lease["scope_digest"],"replacement":link})
            for bad in ({"authority_current":True},{"preparation_current":False},
                        {"ready_routes":[]},{"runtime_claimed":False},{"phase":"RETIRING"},
                        {"replacement":{**link,"predecessor_scope_digest":"0"*64}},
                        {"protocol_version":2},{"preparation_state":"INGRESS_READY"}):
                request.return_value={**reply,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_web_relay_lease_action(**args)
            request.return_value={**reply,"preparation_state":"UNVERIFIED","ready_routes":[]}
            self.assertTrue(mgmt.request_private_web_relay_lease_action(**args)["preparation_current"])
            request.return_value={**request.return_value,"preparation_current":False}
            self.assertFalse(mgmt.request_private_web_relay_lease_action(**args)["preparation_current"])
        agent=object.__new__(PrivateWebRelayAgent)
        agent.root=Path(self.root)
        agent._attempted=True
        agent._retired=False
        agent._process=mock.Mock()
        agent._process.poll.return_value=None
        agent._lease_id=lease["lease_id"]
        agent._lease_receipt=lease
        agent._expires_at=lease["expires_at"]
        agent._deadline=time.monotonic()+1800
        agent._operational_deadline=time.monotonic()+250
        with mock.patch.object(mgmt,"request_private_web_relay_lease_action",return_value=reply) as status, \
                mock.patch.object(mgmt,"request_private_web_relay_renewal") as renew, \
                mock.patch.object(agent,"stop",return_value={"state":"RETIRE_REQUIRED"}) as stop:
            self.assertEqual(agent.reconcile()["state"],"CHILD_STARTED")
            status.assert_called_once_with(**args)
            stop.assert_not_called()
            renew.assert_not_called()
            status.return_value={**reply,"preparation_current":False}
            self.assertEqual(agent.reconcile()["state"],"RETIRE_REQUIRED")
            stop.assert_called_once()
            renew.assert_not_called()

    def test_promoted_successor_lost_reply_reconciles_without_replay_and_adopts(self,certificate=False):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        import time
        root=Path(self.root)
        (root/'etc/frp').mkdir(parents=True,exist_ok=True)
        base=root/'promotion-attempts'
        base.mkdir(mode=0o700)
        old_path=base/('attempt-'+'a'*32)
        new_path=base/('attempt-'+'b'*32)
        old_path.mkdir(mode=0o700)
        new_path.mkdir(mode=0o700)
        now=int(time.time())
        old_attempt={'attempt_id':'a'*32,'sequence':1}
        new_attempt={'attempt_id':'b'*32,'sequence':2}
        old_lease=dict(lease_id='c'*32,owner_id='d'*32,scope_digest='e'*64,
            server_epoch='epoch',expires_at=now+1800,renew_until=now+600)
        link=dict(predecessor_lease_id=old_lease['lease_id'],
            predecessor_scope_digest=old_lease['scope_digest'],
            predecessor_attempt=old_attempt,attempt=new_attempt)
        lease={**old_lease,'lease_id':'1'*32,'scope_digest':'2'*64,'replacement':link}
        def agent(path,receipt):
            a=object.__new__(PrivateWebRelayAgent)
            a.root=root
            a.workspace=path
            a._attempted=True
            a._retired=False
            a._promotion_attempted=False
            a._serving_selection_digest=None
            a._lease_id=receipt['lease_id']
            a._lease_receipt=receipt
            a._expires_at=receipt['expires_at']
            a._deadline=time.monotonic()+1800
            a._operational_deadline=time.monotonic()+600
            a._process=mock.Mock()
            a._process.poll.return_value=None
            a._directory=None
            def stop():
                a._process=None
                a._retired=True
                return {'lease_id':receipt['lease_id'],'state':'RETIRE_REQUIRED','activation':'NOT_ACTIVE'}
            a.stop=mock.Mock(side_effect=stop)
            return a
        old=agent(old_path,old_lease)
        new=agent(new_path,lease)
        relay=lifecycle.SharedPrivateRelaySession(old,epoch='epoch',digest='f'*64,
            managed=True,renewable=True,managed_attempt=old_attempt)
        relay.lease=old_lease
        relay.attempted=True
        relay.reserve_started=True
        relay.successor_agent=new
        relay.successor_lease=lease
        original=relay.digest
        if certificate:
            relay.effective_plan_digest='9'*64
            relay._certificate_selection={'original_plan_digest':original,'effective_plan_digest':'9'*64,
                'committed':dict(certificate_review_digest='1'*64,lease_set_digest='2'*64,
                                 successor_plan_digest='9'*64,candidate_sha256='4'*64)}
            lifecycle._store_relay_receipt(old_path,dict(state='REPLACEMENT_ATTEMPT',owner_id=old_lease['owner_id'],
                server_epoch='epoch',plan_digest=relay.effective_plan_digest,replacement=link,
                certificate_selection=relay._certificate_selection),marker='relay-replacement-intent.json')
            lifecycle._store_relay_receipt(old_path,lease,marker='relay-replacement-receipt.json')
        for path,attempt,received in ((old_path,old_attempt,old_lease),(new_path,new_attempt,lease)):
            lifecycle._store_relay_receipt(path,{'state':'ATTEMPT','server_epoch':'epoch',
                'plan_digest':original if path==old_path else relay.effective_plan_digest,
                'managed_attempt':attempt},marker='managed-attempt.json')
            lifecycle._store_relay_receipt(path,received)
        lifecycle._store_relay_receipt(new_path,{'state':'REPLACEMENT_PARENT','lease_id':lease['lease_id'],
            'replacement':link},marker='relay-replacement-parent.json')
        routes=[{'publication_id':'pub','generation':1}]
        response={k:lease[k] for k in ('lease_id','owner_id','scope_digest','server_epoch',
            'expires_at','renew_until','replacement')}
        response.update(protocol_version=4,phase='RESERVED',promotion_state='SERVING',
            selection_digest='3'*64,ready_routes=routes,activation='NOT_ACTIVE')
        prep=dict(preparation_state='PREPARED',preparation_current=True,ready_routes=routes)
        with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='running'), \
                mock.patch.object(old,'reconcile',return_value={'state':'CHILD_STARTED'}), \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action',return_value=prep), \
                mock.patch.object(mgmt,'request_private_web_relay_promotion') as call:
            def lost(**kwargs):
                self.assertTrue(kwargs['promote'])
                self.assertTrue((old_path/'relay-promotion-intent.json').is_file())
                raise mgmt.MgmtAmbiguousWriteError('lost promotion response')
            call.side_effect=lost
            self.assertEqual(relay.promote_reserved_successor()['state'],'PROMOTION_PENDING')
            self.assertEqual(len(list(lifecycle._managed_relay_attempts(base))),2)
            with self.assertRaisesRegex(ValueError,'promotion unavailable'):
                relay.promote_reserved_successor()
            with self.assertRaisesRegex(ValueError,'already consumed'):
                new.observe_serving_promotion(promote=True)
            call.assert_called_once()
            old.stop.assert_not_called()
            new.stop.assert_not_called()
            call.side_effect=None
            call.return_value={**response,'promotion_state':'UNVERIFIED','selection_digest':None,'ready_routes':[]}
            self.assertEqual(relay.reconcile_promoted_successor()['state'],'PROMOTION_PENDING')
            self.assertFalse(call.call_args.kwargs['promote'])
            call.return_value=response
            self.assertEqual(relay.reconcile_promoted_successor()['state'],'PROMOTION_DRAINING')
            old.stop.assert_not_called()
            self.assertEqual(new._serving_selection_digest,response['selection_digest'])
            call.return_value={**response,'selection_digest':'4'*64}
            with self.assertRaisesRegex(ValueError,'promotion changed'):
                relay.reconcile_promoted_successor()
            call.return_value={**response,'promotion_state':'SETTLED'}
            self.assertEqual(relay.reconcile_promoted_successor()['state'],'PROMOTION_SETTLED')
            self.assertIs(relay.agent,new)
            self.assertEqual(relay.managed_attempt,new_attempt)
            old.stop.assert_called_once()
            new.stop.assert_not_called()
            self.assertFalse(relay.promotion_requested)
            self.assertEqual(len(list(lifecycle._managed_relay_attempts(base))),1)
            self.assertEqual(new.reconcile()['state'],'CHILD_STARTED')
            self.assertEqual(sum(c.kwargs['promote'] for c in call.call_args_list),1)
            historical=lifecycle._review_adopted_relay_history(new_path,
                lifecycle._managed_receipt(new_path/'managed-attempt.json'))
            self.assertEqual(historical['owner_id'],lease['owner_id'])
            self.assertEqual(historical['managed_next_sequence'],2)
            self.assertEqual(historical['plan_digest'],relay.digest)
            self.assertEqual(relay.digest,'9'*64 if certificate else original)
            self.assertEqual(lifecycle._managed_receipt(old_path/'managed-attempt.json')['plan_digest'],original)
            (old_path/'relay-promotion-settled.json').unlink()
            with self.assertRaises(OSError):
                lifecycle._review_adopted_relay_history(new_path,
                    lifecycle._managed_receipt(new_path/'managed-attempt.json'))

    def test_certificate_replacement_settled_adoption_preserves_parent_plan(self):
        self.test_promoted_successor_lost_reply_reconciles_without_replay_and_adopts(certificate=True)

    def test_stopped_replacement_pair_recovery_requires_both_local_receipts(self,certificate=False):
        import drlink_mgmt_sync as mgmt
        import time
        base=Path(self.root)/'stopped-pair'
        base.mkdir(mode=0o700)
        parent=base/('attempt-'+'a'*32)
        child=base/('attempt-'+'b'*32)
        parent.mkdir(mode=0o700)
        child.mkdir(mode=0o700)
        now=int(time.time())
        old_attempt={'attempt_id':'a'*32,'sequence':1}
        new_attempt={'attempt_id':'b'*32,'sequence':2}
        old=dict(lease_id='c'*32,owner_id='d'*32,scope_digest='e'*64,
                 server_epoch='epoch',expires_at=now+1800,renew_until=now+600)
        link=dict(predecessor_lease_id=old['lease_id'],predecessor_scope_digest=old['scope_digest'],
                  predecessor_attempt=old_attempt,attempt=new_attempt)
        new={**old,'lease_id':'1'*32,'scope_digest':'2'*64,'replacement':link}
        digest='f'*64
        effective='9'*64 if certificate else digest
        def store(path,value,marker=None):
            if marker=='relay-attempt.json':
                lifecycle._store_relay_receipt(path,value,initial=True)
            else:
                lifecycle._store_relay_receipt(path,value,marker=marker)
        for path,attempt,lease in ((parent,old_attempt,old),(child,new_attempt,new)):
            store(path,dict(state='ATTEMPT',server_epoch='epoch',plan_digest=digest if path==parent else effective,managed_attempt=attempt),
                  'managed-attempt.json')
            store(path,lease)
        store(parent,dict(protocol_version=3,managed_next_sequence=1,managed_lifecycle=True,
            state='REVIEWED_INTENT',retained_lease=None,owner_id=old['owner_id'],
            server_epoch='epoch',plan_digest=digest),'relay-attempt.json')
        replacement=dict(state='REPLACEMENT_ATTEMPT',owner_id=old['owner_id'],server_epoch='epoch',
                         plan_digest=effective,replacement=link)
        if certificate:
            replacement['certificate_selection']={'original_plan_digest':digest,'effective_plan_digest':effective,
                'committed':dict(certificate_review_digest='1'*64,lease_set_digest='2'*64,
                                 successor_plan_digest=effective,candidate_sha256='4'*64)}
        store(parent,replacement,'relay-replacement-intent.json')
        store(parent,new,'relay-replacement-receipt.json')
        store(parent,dict(state='MATERIAL_ATTEMPT',replacement=link,lease_id=new['lease_id'],
                          scope_digest=new['scope_digest'],workspace=child.name),'relay-replacement-started.json')
        store(child,dict(state='REPLACEMENT_PARENT',replacement=link,lease_id=new['lease_id']),
              'relay-replacement-parent.json')
        store(parent,dict(state='LOCAL_STOPPED',reserve_started=True,lease_id=old['lease_id']),
              'relay-local-stopped.json')
        cancelled=dict(protocol_version=3,owner_id=old['owner_id'],server_epoch='epoch',
            plan_digest=effective,managed_attempt=new_attempt,state='CANCELLED',lease_id=new['lease_id'],
            lease_retained=True,activation='NOT_ACTIVE',replacement=link)
        ready=dict(protocol_version=2,managed_lifecycle=True,owner_id=old['owner_id'],
                   server_epoch='epoch',retained_lease=None)
        with mock.patch.object(mgmt,'cancel_managed_web_relay_attempt',return_value=cancelled) as cancel, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke, \
                mock.patch.object(mgmt,'request_private_web_relay_review',return_value=ready), \
                mock.patch.object(mgmt,'request_private_web_relay_promotion') as promote:
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],'RECOVERY_REQUIRED')
            cancel.assert_not_called()
            revoke.assert_not_called()
            store(parent,dict(state='LOCAL_STOPPED',lease_id=new['lease_id'],replacement=link),
                  'relay-replacement-local-stopped.json')
            (child/'unknown-material').write_text('fixture')
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],'RECOVERY_REQUIRED')
            cancel.assert_not_called()
            (child/'unknown-material').unlink()
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base),
                {'state':'WAITING_SERVER_RETIREMENT','remaining':2})
            self.assertEqual(revoke.call_args.kwargs['lease'],old)
            self.assertFalse((child/'relay-retired.json').exists())
            cancel.return_value={**cancelled,'lease_retained':False}
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base),
                {'state':'CLEAR','remaining':0})
            self.assertEqual(lifecycle._managed_receipt(child/'relay-retired.json'),
                {'state':'RETIRED','lease_id':new['lease_id']})
            self.assertEqual(lifecycle._managed_receipt(parent/'relay-retired.json'),
                {'state':'RETIRED','lease_id':old['lease_id']})
            promote.assert_not_called()

    def test_certificate_replacement_stopped_pair_recovers_exact_effective_plan(self):
        self.test_stopped_replacement_pair_recovery_requires_both_local_receipts(certificate=True)

    def test_selected_managed_rollover_never_replays_consumed_intent(self):
        import time
        base=Path(self.root)/'rollover'
        base.mkdir(mode=0o700)
        session=mock.Mock()
        session.finished=False
        session.renewable=True
        session.promotion_requested=False
        session.successor_agent=None
        session.successor_local_stopped=False
        session.successor_stop_required=False
        session.agent.workspace=base
        session.lease={'expires_at':int(time.time())+500}
        lease={'replacement':{'attempt':{'attempt_id':'b'*32}}}
        def reserve():
            (base/'relay-replacement-intent.json').write_text('{}')
            return lease
        session.reserve_successor.side_effect=reserve
        session._unstarted_successor_receipt.return_value=({},lease,lease["replacement"])
        def start(candidate):
            session.successor_agent=candidate
        session.start_reserved_successor.side_effect=start
        def promote():
            session.promotion_requested=True
        session.promote_reserved_successor.side_effect=promote
        factory=mock.Mock(return_value=mock.Mock())
        managed=lifecycle.ManagedPrivateRelayLifecycle(self.root,mock.Mock(),successor_factory=factory)
        managed.session=session
        managed.renewable=True
        managed._advance_replacement()
        session.reserve_successor.assert_not_called()
        managed.promotion_supported=True
        managed._advance_replacement()
        session.reserve_successor.assert_called_once()
        factory.assert_called_once_with('b'*32)
        session.start_reserved_successor.assert_called_once_with(factory.return_value)
        session.promote_reserved_successor.assert_called_once()
        managed._advance_replacement()
        session.promote_reserved_successor.assert_called_once()
        session.successor_agent=None
        session.promotion_requested=False
        managed._advance_replacement()
        session.reserve_successor.assert_called_once()

    def test_port_finalization_client_exact_review_and_one_shot_consent(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        import time
        owner="a"*32
        lease=dict(lease_id="b"*32,owner_id=owner,server_epoch="epoch",scope_digest="c"*64,
            expires_at=int(time.time())+900)
        candidate=dict(finalization_review_digest="1"*64,prior_plan_digest="2"*64,
            successor_plan_digest="3"*64,cohort_digest="4"*64,binding_digest="5"*64)
        status={**lease,"protocol_version":6,"original_plan_digest":"2"*64,
            "effective_plan_digest":"2"*64,"candidate":candidate,"activation":"NOT_ACTIVE"}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_request_json",return_value=status) as request:
            self.assertEqual(mgmt.request_private_port_finalization(root=self.root,lease=lease),status)
            for bad in ({"owner_id":"f"*32},{"effective_plan_digest":"9"*64},{"activation":"ACTIVE"},
                        {"candidate":{**candidate,"other_owner":"f"*32}}):
                request.return_value={**status,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_port_finalization(root=self.root,lease=lease)
            consent={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest")}
            consent.update(protocol_version=6,**candidate,lease_digest="6"*64,claim_id="7"*32,
                state="AUTHORIZED_NOT_ACTIVE",activation="NOT_ACTIVE")
            consent["digest"]=frontend._web_ingress_digest(consent)
            committed_status={**status,"effective_plan_digest":candidate["successor_plan_digest"],
                "candidate":None,"committed":candidate}
            request.return_value=committed_status
            self.assertEqual(mgmt.request_private_port_finalization(root=self.root,lease=lease),committed_status)
            for bad in ({"candidate":candidate},{"effective_plan_digest":"9"*64},{"committed":None}):
                request.return_value={**committed_status,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_port_finalization(root=self.root,lease=lease)
            request.return_value=consent
            self.assertEqual(mgmt.request_private_port_finalization(root=self.root,lease=lease,candidate=candidate),consent)
            request.return_value={**consent,"claim_id":"0"*32}
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.request_private_port_finalization(root=self.root,lease=lease,candidate=candidate)
        session,agent,_,_=self._shared_fixture()
        session.managed=True;session.renewable=True
        session.lease=lease
        status={**status,"original_plan_digest":session.digest,"effective_plan_digest":session.digest,
            "candidate":{**candidate,"prior_plan_digest":session.digest}}
        def request(**kwargs):
            if "candidate" in kwargs:
                raise mgmt.MgmtAmbiguousWriteError("lost response")
            return status
        with mock.patch.object(mgmt,"request_private_port_finalization",side_effect=request) as call:
            session.observe_port_finalization();call.assert_not_called()
            session.port_finalization_supported=True
            session.observe_port_finalization()
            session._next_port_finalization_review=0
            session.observe_port_finalization()
            self.assertEqual(len([c for c in call.call_args_list if "candidate" in c.kwargs]),1)
            self.assertEqual(session.effective_plan_digest,session.digest)
            status={**status,"effective_plan_digest":"9"*64}
            session._next_port_finalization_review=0
            with self.assertRaisesRegex(ValueError,"without adoption"):
                session.observe_port_finalization()
            accepted=next(iter(session._port_finalization_attempts.values()))
            status={**status,"effective_plan_digest":accepted["successor_plan_digest"],
                "candidate":None,"committed":accepted}
            session._next_port_finalization_review=0
            session.observe_port_finalization()
            self.assertEqual(session.effective_plan_digest,accepted["successor_plan_digest"])
            self.assertEqual(session.digest,accepted["prior_plan_digest"])
            self.assertEqual(session._port_finalization_selection["committed"],accepted)
            session.certificate_supported=True
            with mock.patch.object(mgmt,"request_private_web_certificate_successor") as certificate:
                session.observe_certificate_successor()
                certificate.assert_not_called()
            session._next_port_finalization_review=0
            session.observe_port_finalization()
            self.assertEqual(len([c for c in call.call_args_list if "candidate" in c.kwargs]),1)

    def test_rollback_publication_client_exact_consent_and_no_activation(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        import time
        owner="a"*32
        lease=dict(lease_id="b"*32,owner_id=owner,server_epoch="epoch",scope_digest="c"*64,
            expires_at=int(time.time())+900)
        candidate=dict(rollback_review_digest="1"*64,prior_plan_digest="2"*64,
            successor_plan_digest="3"*64,cohort_digest="4"*64,binding_digest="5"*64,lane_digest="8"*64)
        status={**lease,"protocol_version":7,"original_plan_digest":"2"*64,
            "effective_plan_digest":"2"*64,"candidate":candidate,"activation":"NOT_ACTIVE"}
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
             mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
             mock.patch.object(mgmt,"mgmt_insecure_tls_enabled",return_value=False), \
             mock.patch.object(mgmt,"_request_json",return_value=status) as request:
            self.assertEqual(mgmt.request_private_rollback_publication(root=self.root,lease=lease),status)
            for bad in ({"protocol_version":6},{"owner_id":"f"*32},{"effective_plan_digest":"9"*64},
                        {"activation":"ACTIVE"},{"committed":candidate},{"candidate":{**candidate,"lane_digest":"bad"}}):
                request.return_value={**status,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_rollback_publication(root=self.root,lease=lease)
            consent={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest")}
            consent.update(protocol_version=7,**candidate,lease_digest="6"*64,claim_id="7"*32,
                state="AUTHORIZED_NOT_ACTIVE",activation="NOT_ACTIVE")
            consent["digest"]=frontend._web_ingress_digest(consent)
            committed_status={**status,"effective_plan_digest":candidate["successor_plan_digest"],
                "candidate":None,"committed":candidate}
            request.return_value=committed_status
            self.assertEqual(mgmt.request_private_rollback_publication(root=self.root,lease=lease),committed_status)
            for bad in ({"candidate":candidate},{"effective_plan_digest":"9"*64},{"committed":None}):
                request.return_value={**committed_status,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_rollback_publication(root=self.root,lease=lease)
            request.return_value=consent
            self.assertEqual(mgmt.request_private_rollback_publication(root=self.root,lease=lease,candidate=candidate),consent)
            self.assertEqual(request.call_args.args[2]["protocol_version"],7)
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt.request_private_port_finalization(root=self.root,lease=lease,candidate=candidate)
            request.return_value={**consent,"claim_id":"0"*32}
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.request_private_rollback_publication(root=self.root,lease=lease,candidate=candidate)
        session,agent,_,_=self._shared_fixture()
        session.managed=True;session.renewable=True;session.lease=lease
        status={**status,"original_plan_digest":session.digest,"effective_plan_digest":session.digest,
            "candidate":{**candidate,"prior_plan_digest":session.digest}}
        def request(**kwargs):
            if "candidate" in kwargs:
                raise mgmt.MgmtAmbiguousWriteError("lost response")
            return status
        with mock.patch.object(mgmt,"request_private_rollback_publication",side_effect=request) as call:
            session.observe_rollback_publication();call.assert_not_called()
            session.rollback_publication_supported=True
            session.observe_rollback_publication()
            session._next_rollback_publication_review=0
            session.observe_rollback_publication()
            self.assertEqual(len([c for c in call.call_args_list if "candidate" in c.kwargs]),1)
            self.assertEqual(session.effective_plan_digest,session.digest)
            status={**status,"effective_plan_digest":"9"*64}
            session._next_rollback_publication_review=0
            with self.assertRaisesRegex(ValueError,"cannot change serving plan"):
                session.observe_rollback_publication()
            self.assertEqual(session.effective_plan_digest,session.digest)
            accepted=next(iter(session._rollback_publication_attempts.values()))
            status={**status,"effective_plan_digest":accepted["successor_plan_digest"],
                "candidate":None,"committed":accepted}
            session._next_rollback_publication_review=0
            session.observe_rollback_publication()
            self.assertEqual(session.effective_plan_digest,accepted["successor_plan_digest"])
            self.assertEqual(session.digest,accepted["prior_plan_digest"])
            self.assertEqual(session._rollback_publication_selection["committed"],accepted)
            session.certificate_supported=True
            session.port_finalization_supported=True
            with mock.patch.object(mgmt,"request_private_web_certificate_successor") as cert, \
                 mock.patch.object(mgmt,"request_private_port_finalization") as forward:
                session.observe_certificate_successor()
                session.observe_port_finalization()
                cert.assert_not_called();forward.assert_not_called()
            session._next_rollback_publication_review=0
            session.observe_rollback_publication()
            self.assertEqual(len([c for c in call.call_args_list if "candidate" in c.kwargs]),1)

    def test_certificate_client_status_and_consent_exact_scope(self):
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        import time
        owner='a'*32
        lease=dict(lease_id='b'*32,owner_id=owner,server_epoch='epoch',scope_digest='c'*64,
                   expires_at=int(time.time())+900)
        candidate=dict(certificate_review_digest='1'*64,lease_set_digest='2'*64,
                       successor_plan_digest='3'*64,candidate_sha256='4'*64)
        status={**lease,'protocol_version':5,'original_plan_digest':'5'*64,
            'effective_plan_digest':'5'*64,'candidate':candidate,'committed':None,'activation':'NOT_ACTIVE'}
        with mock.patch.object(mgmt,'resolve_mgmt_base_url',return_value='https://control.example.com'), \
                mock.patch.object(mgmt,'_agent_identity',return_value={'machine_id':owner}), \
                mock.patch.object(mgmt,'_request_json',return_value=status) as request:
            self.assertEqual(mgmt.request_private_web_certificate_successor(root=self.root,lease=lease),status)
            self.assertTrue(request.call_args.args[1].endswith('/status'))
            for bad in ({'owner_id':'f'*32},{'expires_at':0},{'effective_plan_digest':'6'*64},
                        {'candidate':{**candidate,'other_owner':'f'*32}},{'activation':'ACTIVE'},
                        {'committed':candidate}):
                request.return_value={**status,**bad}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_web_certificate_successor(root=self.root,lease=lease)
            consent={k:lease[k] for k in ('lease_id','owner_id','server_epoch','scope_digest')}
            consent.update(protocol_version=5,**candidate,lease_digest='6'*64,
                           state='AUTHORIZED_NOT_ACTIVE',activation='NOT_ACTIVE')
            consent['digest']=frontend._web_ingress_digest(consent)
            request.return_value=consent
            self.assertEqual(mgmt.request_private_web_certificate_successor(root=self.root,lease=lease,candidate=candidate),consent)
            self.assertTrue(request.call_args.args[1].endswith('/promote'))
            self.assertEqual(request.call_args.args[2]['candidate_sha256'],candidate['candidate_sha256'])
            request.return_value={**consent,'candidate_sha256':'9'*64}
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                mgmt.request_private_web_certificate_successor(root=self.root,lease=lease,candidate=candidate)

    def test_live_certificate_consent_is_one_shot_and_original_attempt_is_immutable(self):
        import drlink_mgmt_sync as mgmt
        from copy import deepcopy
        session,agent,_,_=self._shared_fixture()
        session.managed=True;session.renewable=True
        session.lease={'lease_id':'b'*32}
        candidate=dict(certificate_review_digest='1'*64,lease_set_digest='2'*64,
                       successor_plan_digest='3'*64,candidate_sha256='4'*64)
        status=dict(original_plan_digest=session.digest,effective_plan_digest=session.digest,
                    candidate=candidate,committed=None)
        committed={**status,'effective_plan_digest':candidate['successor_plan_digest'],'candidate':None,'committed':candidate}
        calls=[]
        def request(**kw):
            calls.append(deepcopy(kw))
            if 'candidate' in kw:
                raise mgmt.MgmtAmbiguousWriteError('lost response')
            return status
        with mock.patch.object(mgmt,'request_private_web_certificate_successor',side_effect=request) as call:
            session.observe_certificate_successor();call.assert_not_called()
            session.certificate_supported=True
            session.observe_certificate_successor()
            session._next_certificate_review=0
            session.observe_certificate_successor()
            self.assertEqual(len([c for c in calls if 'candidate' in c]),1)
            self.assertEqual(session.effective_plan_digest,session.digest)
            status=committed
            session._next_certificate_review=0
            session.observe_certificate_successor()
            self.assertEqual(session.effective_plan_digest,candidate['successor_plan_digest'])
            self.assertEqual(session.digest,status['original_plan_digest'])
            self.assertFalse((agent.workspace/'relay-replacement-intent.json').exists())
            status={**committed,'effective_plan_digest':'9'*64,'committed':{**candidate,'successor_plan_digest':'9'*64}}
            session._next_certificate_review=0
            with self.assertRaisesRegex(ValueError,'not consented'):
                session.observe_certificate_successor()

    def test_port_finalization_selection_chains_certificate_and_rollover(self):
        import drlink_mgmt_sync as mgmt
        import time
        relay,agent,_,workspace=self._shared_fixture()
        relay.managed=True;relay.renewable=True
        relay.reserve_started=True;relay.attempted=True
        relay.managed_attempt={"attempt_id":"a"*32,"sequence":1}
        original=relay.digest
        certificate_plan="8"*64
        effective="9"*64
        lease={"lease_id":"b"*32,"owner_id":"c"*32,"server_epoch":relay.epoch,
               "scope_digest":"d"*64,"expires_at":int(time.time())+3600}
        relay.lease=lease
        certificate={"original_plan_digest":original,"effective_plan_digest":certificate_plan,
            "committed":dict(certificate_review_digest="1"*64,lease_set_digest="2"*64,
                successor_plan_digest=certificate_plan,candidate_sha256="4"*64)}
        candidate=dict(finalization_review_digest="5"*64,prior_plan_digest=certificate_plan,
            successor_plan_digest=effective,cohort_digest="6"*64,binding_digest="7"*64)
        relay.effective_plan_digest=certificate_plan
        relay._certificate_selection=certificate
        relay.port_finalization_supported=True
        status={"original_plan_digest":original,"effective_plan_digest":certificate_plan,"candidate":candidate}
        with mock.patch.object(mgmt,"request_private_port_finalization",return_value=status) as request:
            relay.observe_port_finalization()
            self.assertEqual(request.call_count,2)
            request.return_value={**status,"effective_plan_digest":effective,"candidate":None,"committed":candidate}
            relay._next_port_finalization_review=0
            relay.observe_port_finalization()
        self.assertEqual(relay.effective_plan_digest,effective)
        review={"state":"RETIRE_REQUIRED","retained_lease":lease,"managed_lifecycle":True,
                "server_epoch":relay.epoch,"plan_digest":effective,"managed_next_sequence":2}
        observed={**lease,"ingress_state":"INGRESS_READY","authority_current":True}
        with mock.patch.object(lifecycle,"load_lifecycle_intent",return_value="running"), \
             mock.patch.object(mgmt,"request_private_web_relay_lease_action",return_value=observed), \
             mock.patch.object(mgmt,"request_private_web_relay_review",return_value=review), \
             mock.patch.object(mgmt,"request_private_web_relay_reservation",
                side_effect=mgmt.MgmtAmbiguousWriteError("lost")) as reserve:
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                relay.reserve_successor()
            self.assertEqual(reserve.call_args.kwargs["plan_digest"],effective)
        intent=lifecycle._managed_receipt(workspace/"relay-replacement-intent.json")
        self.assertEqual(intent["certificate_selection"],certificate)
        self.assertEqual(intent["port_finalization_selection"],relay._port_finalization_selection)
        self.assertEqual(lifecycle._validate_relay_replacement_intent(intent,lease,relay.epoch,original,
            relay.managed_attempt),intent["replacement"])
        tampered={k:v for k,v in intent.items() if k!="certificate_selection"}
        with self.assertRaisesRegex(ValueError,"Port finalization selection changed"):
            lifecycle._validate_relay_replacement_intent(tampered,lease,relay.epoch,original,relay.managed_attempt)

    def test_certificate_selection_binds_new_attempt_and_cancellation_to_effective_plan(self):
        import drlink_mgmt_sync as mgmt
        import time
        relay,agent,_,workspace=self._shared_fixture()
        relay.managed=True;relay.renewable=True
        relay.reserve_started=True;relay.attempted=True
        relay.managed_attempt={'attempt_id':'a'*32,'sequence':1}
        original=relay.digest
        effective='9'*64
        lease={'lease_id':'b'*32,'owner_id':'c'*32,'server_epoch':relay.epoch,
               'scope_digest':'d'*64,'expires_at':int(time.time())+3600}
        relay.lease=lease
        selection={'original_plan_digest':original,'effective_plan_digest':effective,
            'committed':dict(certificate_review_digest='1'*64,lease_set_digest='2'*64,
                             successor_plan_digest=effective,candidate_sha256='4'*64)}
        relay.effective_plan_digest=effective;relay._certificate_selection=selection
        review={'state':'RETIRE_REQUIRED','retained_lease':lease,'managed_lifecycle':True,
                'server_epoch':relay.epoch,'plan_digest':effective,'managed_next_sequence':2}
        status={**lease,'ingress_state':'INGRESS_READY','authority_current':True}
        with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='running'), \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action',return_value=status), \
                mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), \
                mock.patch.object(mgmt,'request_private_web_relay_reservation',side_effect=mgmt.MgmtAmbiguousWriteError('lost')) as reserve:
            relay._certificate_pending=True
            with self.assertRaisesRegex(ValueError,'successor unavailable'):
                relay.reserve_successor()
            reserve.assert_not_called()
            relay._certificate_pending=False
            with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                relay.reserve_successor()
            self.assertEqual(reserve.call_args.kwargs['plan_digest'],effective)
            self.assertEqual(relay.digest,original)
        intent=lifecycle._managed_receipt(workspace/'relay-replacement-intent.json')
        self.assertEqual(intent['certificate_selection'],selection)
        self.assertEqual(intent['plan_digest'],effective)
        link=intent['replacement']
        reply={'protocol_version':3,'owner_id':lease['owner_id'],'server_epoch':relay.epoch,
               'plan_digest':effective,'managed_attempt':link['attempt'],'replacement':link,
               'state':'CANCELLED','activation':'NOT_ACTIVE','lease_id':None,'lease_retained':False}
        args=(self.root,workspace,lease,relay.epoch,original,relay.managed_attempt)
        with mock.patch.object(mgmt,'cancel_managed_web_relay_attempt',return_value=reply) as cancel:
            self.assertTrue(lifecycle._cancel_unissued_relay_successor(*args))
            self.assertEqual(cancel.call_args.kwargs['plan_digest'],effective)
            self.assertEqual(cancel.call_args.kwargs['replacement'],link)
        tampered={**intent,'certificate_selection':{**selection,'original_plan_digest':'0'*64}}
        with self.assertRaisesRegex(ValueError,'certificate selection changed'):
            lifecycle._validate_relay_replacement_intent(tampered,lease,relay.epoch,original,relay.managed_attempt)
        self.assertEqual(relay.digest,original)

    def test_promotion_client_binds_pair_routes_and_state(self):
        import drlink_mgmt_sync as mgmt
        import time
        now=int(time.time())
        owner='a'*32
        link=dict(predecessor_lease_id='c'*32,predecessor_scope_digest='d'*64,
            predecessor_attempt=dict(attempt_id='e'*32,sequence=1),attempt=dict(attempt_id='f'*32,sequence=2))
        lease=dict(lease_id='b'*32,owner_id=owner,server_epoch='epoch',
            scope_digest='1'*64,expires_at=now+1800,renew_until=now+600,replacement=link)
        reply={**lease,'protocol_version':4,'phase':'RESERVED','promotion_state':'SERVING',
            'selection_digest':'2'*64,'ready_routes':[{'publication_id':'pub','generation':1}],
            'activation':'NOT_ACTIVE'}
        with mock.patch.object(mgmt,'resolve_mgmt_base_url',return_value='https://control.example.com'), \
                mock.patch.object(mgmt,'_agent_identity',return_value={'machine_id':owner}), \
                mock.patch.object(mgmt,'_request_json',return_value=reply) as request:
            self.assertEqual(mgmt.request_private_web_relay_promotion(root=self.root,lease=lease,promote=True),reply)
            self.assertTrue(request.call_args.args[1].endswith('/promote'))
            self.assertEqual(request.call_args.args[2]['replacement'],link)
            self.assertEqual(mgmt.request_private_web_relay_promotion(root=self.root,lease=lease),reply)
            self.assertTrue(request.call_args.args[1].endswith('/status'))
            for altered in ({'replacement':{**link,'predecessor_scope_digest':'0'*64}},
                {'phase':'RETIRING'},{'selection_digest':None},{'ready_routes':[]},
                {'promotion_state':'UNVERIFIED'},{'renew_until':lease['renew_until']-1},
                {'ready_routes':[{'publication_id':'pub','generation':True}]}):
                request.return_value={**reply,**altered}
                with self.assertRaises(mgmt.MgmtSyncError):
                    mgmt.request_private_web_relay_promotion(root=self.root,lease=lease)

    def test_renewal_receipt_is_exact_and_agent_preserves_live_child(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        import time
        now=int(time.time())
        owner="a"*32
        lease={"lease_id":"b"*32,"owner_id":owner,"server_epoch":"epoch",
               "scope_digest":"c"*64,"expires_at":now+2800,"renew_until":now+250}
        reply={k:lease[k] for k in ("lease_id","owner_id","server_epoch","scope_digest","expires_at")}
        reply.update(previous_until=lease["renew_until"],renew_until=now+900,
                     state="RENEWED",activation="NOT_ACTIVE")
        with mock.patch.object(mgmt,"resolve_mgmt_base_url",return_value="https://control.example.com"), \
                mock.patch.object(mgmt,"_agent_identity",return_value={"machine_id":owner}), \
                mock.patch.object(mgmt,"_request_json",return_value=reply) as request:
            renewed=mgmt.request_private_web_relay_renewal(root=self.root,lease=lease)
            self.assertEqual(renewed,{**lease,"renew_until":now+900})
            self.assertEqual(request.call_args.args[1],"https://control.example.com/v1/web-relay/renew")
            self.assertEqual(request.call_args.args[2]["expected_until"],lease["renew_until"])
            for bad in ({"previous_until":0},{"renew_until":now+1000},
                        {"expires_at":now+2801},{"owner_id":"d"*32}):
                request.return_value={**reply,**bad}
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError):
                    mgmt.request_private_web_relay_renewal(root=self.root,lease=lease)
        agent=object.__new__(PrivateWebRelayAgent)
        agent.root=Path(self.root)
        agent._attempted=True
        agent._retired=False
        agent._process=mock.Mock()
        agent._process.poll.return_value=None
        agent._lease_id=lease["lease_id"]
        agent._lease_receipt=lease
        agent._expires_at=lease["expires_at"]
        agent._deadline=time.monotonic()+2800
        agent._operational_deadline=time.monotonic()+250
        child=agent._process
        with mock.patch.object(mgmt,"request_private_web_relay_renewal",return_value=renewed) as renew, \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action",
                    return_value={"authority_current":True,"runtime_claimed":True}), \
                mock.patch.object(agent,"stop",return_value={"state":"RETIRE_REQUIRED"}) as stop:
            self.assertEqual(agent.reconcile()["state"],"CHILD_STARTED")
            self.assertIs(agent._process,child)
            self.assertEqual(agent._lease_receipt,renewed)
            stop.assert_not_called()
            renew.assert_called_once_with(root=self.root,lease=lease)
            agent.reconcile()
            renew.assert_called_once()
            agent._lease_receipt=lease
            agent._operational_deadline=time.monotonic()+250
            renew.side_effect=mgmt.MgmtAmbiguousWriteError("lost receipt")
            self.assertEqual(agent.reconcile()["state"],"RETIRE_REQUIRED")
            stop.assert_called_once()

    def test_normal_worker_and_recovery_cli_preserve_suspect_retired_history(self):
        import io
        import json
        from contextlib import redirect_stdout
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        base,attempt,lease,_=self._stopped_managed_fixture(fenced=True)
        lifecycle._record_managed_relay_retirement(attempt,lease["lease_id"])
        extra=attempt/"unverified-metadata"
        extra.symlink_to(attempt/"relay-receipt.json")
        state=Path(self.root)/"etc/frp/client-state.json"
        state.parent.mkdir(parents=True,exist_ok=True)
        state.write_text("{}")
        with mock.patch.object(lifecycle,"_normal_installed_managed_state",return_value=state), \
                mock.patch.object(PrivateWebRelayAgent,"INSTALLED_WORKSPACE",base), \
                mock.patch.object(PrivateWebRelayAgent,"provision_installed_attempt") as provision, \
                mock.patch.object(mgmt,"request_private_web_relay_review") as review, \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action") as action:
            relay=lifecycle._normal_installed_managed_relay(self.root)
            relay.resume()
            relay.tick()
            self.assertIsNone(relay.session)
            with mock.patch.object(lifecycle,"installed_managed_relay_recover",
                    side_effect=lambda:lifecycle.reconcile_stopped_managed_relay(self.root,base)), \
                    redirect_stdout(io.StringIO()) as output:
                self.assertEqual(lifecycle.main(["private-relay-recover"]),1)
            self.assertEqual(json.loads(output.getvalue()),{"state":"RECOVERY_REQUIRED","remaining":None})
            self.assertFalse(str(attempt) in output.getvalue())
            provision.assert_not_called()
            review.assert_not_called()
            action.assert_not_called()
            self.assertTrue(extra.is_symlink())

    def test_normal_worker_recovers_fenced_stopped_attempt_before_fresh_review(self):
        import drlink_mgmt_sync as mgmt
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        from frp_control_locks import ExclusiveFileLock
        base,attempt,lease,prior=self._stopped_managed_fixture(known=False,fenced=True)
        root=Path(self.root)
        state=root/"etc/frp/client-state.json"
        state.parent.mkdir(parents=True,exist_ok=True)
        state.write_text("{}")
        owner_lock=state.with_name("client-private-relay-owner.lock")
        new_attempt=base/("attempt-"+"f"*32)
        def provision(_):
            new_attempt.mkdir(mode=0o700)
            return new_attempt
        agent=mock.Mock(root=root,workspace=new_attempt,installed=False)
        agent.reconcile.return_value={"state":"CHILD_STARTED"}
        review=dict(prior,managed_next_sequence=2)
        cancelled={"owner_id":prior["owner_id"],"lease_id":lease["lease_id"],"lease_retained":True}
        with mock.patch.object(lifecycle,"_normal_installed_managed_state",return_value=state), \
                mock.patch("drlink_frpc_supervisor.PrivateWebRelayAgent") as factory, \
                mock.patch.object(mgmt,"cancel_managed_web_relay_attempt",
                    side_effect=[cancelled,dict(cancelled,lease_retained=False)]) as cancel, \
                mock.patch.object(mgmt,"request_private_web_relay_review",return_value=review) as inspect, \
                mock.patch.object(mgmt,"request_private_web_relay_reservation",
                                  return_value={**lease,"lease_id":"f"*32}) as reserve, \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action"):
            factory.INSTALLED_WORKSPACE=base
            factory.INSTALLED_BINARY=PrivateWebRelayAgent.INSTALLED_BINARY
            factory.provision_installed_attempt.side_effect=provision
            factory.return_value=agent
            relay=lifecycle._normal_installed_managed_relay(self.root)
            relay.root=self.root
            relay.retry_seconds=0
            relay.resume()
            with ExclusiveFileLock(owner_lock,timeout=0):
                relay.tick()
                cancel.assert_not_called()
            relay.tick()
            cancel.assert_called_once()
            inspect.assert_not_called()
            reserve.assert_not_called()
            self.assertFalse((attempt/"relay-retired.json").exists())
            relay.tick()
            self.assertEqual(cancel.call_count,2)
            self.assertTrue((attempt/"relay-retired.json").is_file())
            self.assertEqual(inspect.call_count,2)
            reserve.assert_called_once()
            self.assertEqual(reserve.call_args.kwargs["managed_attempt"],
                             {"attempt_id":"f"*32,"sequence":2})
            self.assertEqual(relay.session.lease["lease_id"],"f"*32)
            relay.retire()
            self.assertTrue(relay.finished)

    def test_normal_managed_lost_revoke_detaches_only_stopped_session(self):
        import drlink_mgmt_sync as mgmt
        root=Path(self.root)
        (root/"etc/frp").mkdir(parents=True,exist_ok=True)
        base=root/"private"
        base.mkdir(mode=0o700)
        workspace=base/("attempt-"+"a"*32)
        workspace.mkdir(mode=0o700)
        agent=mock.Mock(root=root,workspace=workspace,installed=False)
        agent.reconcile.return_value={"state":"RETIRE_REQUIRED"}
        release=mock.Mock()
        prepare=mock.Mock(return_value=release)
        relay=lifecycle.ManagedPrivateRelayLifecycle(self.root,lambda:agent,retry_seconds=0,
            prepare_owner=prepare,require_hint=True,recover_stopped=True)
        review={"protocol_version":3,"state":"REVIEWED_INTENT","managed_lifecycle":True,
                "retained_lease":None,"server_epoch":"epoch","owner_id":"c"*32,
                "plan_digest":"e"*64,"managed_next_sequence":1}
        lease={"lease_id":"b"*32,"owner_id":"c"*32,"server_epoch":"epoch",
               "scope_digest":"d"*64,"expires_at":123456}
        relay.resume()
        with mock.patch.object(mgmt,"request_private_web_relay_review",return_value=review), \
                mock.patch.object(mgmt,"request_private_web_relay_reservation",return_value=lease) as reserve, \
                mock.patch.object(mgmt,"request_private_web_relay_lease_action",side_effect=OSError("lost revoke")):
            relay.tick()
            self.assertFalse(relay.finished)
            self.assertIsNone(relay.session)
            self.assertTrue((workspace/"relay-local-stopped.json").is_file())
            self.assertFalse((workspace/"relay-retired.json").exists())
            release.assert_called_once()
            prepare.return_value=None  # durable retirement not yet confirmed
            relay.tick()
            reserve.assert_called_once()
            agent.start.assert_called_once()
            relay.retire()
            self.assertTrue(relay.finished)
            relay.tick()
            reserve.assert_called_once()

    def test_managed_recovery_fences_lost_reservation_without_replay(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture(known=False,fenced=True)
        cancelled={'owner_id':prior['owner_id'],'lease_id':lease['lease_id'],'lease_retained':True}
        with mock.patch.object(mgmt,'cancel_managed_web_relay_attempt',
                side_effect=[cancelled,dict(cancelled,lease_retained=False)]) as cancel, \
                mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                             'WAITING_SERVER_RETIREMENT')
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],'CLEAR')
            self.assertTrue(lifecycle._managed_relay_history_clear(base))
            self.assertEqual(cancel.call_count,2)
            cancel.assert_called_with(root=self.root,server_epoch='epoch',plan_digest='e'*64,
                managed_attempt={'attempt_id':'a'*32,'sequence':1},expected_owner=prior['owner_id'])
            reserve.assert_not_called()

    def test_managed_recovery_rejects_changed_authority_or_foreign_lease(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture()
        with mock.patch.object(mgmt,'request_private_web_relay_review',
                side_effect=[dict(prior,server_epoch='new'),
                    dict(prior,state='RETIRE_REQUIRED',retained_lease=dict(lease,lease_id='f'*32))]), \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            for _ in range(2):
                self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                                 'RECOVERY_REQUIRED')
                self.assertFalse(lifecycle._managed_relay_history_clear(base))
            revoke.assert_not_called()

    def test_managed_recovery_rejects_unknown_child_or_material(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture(stopped=False)
        with mock.patch.object(mgmt,'request_private_web_relay_review') as review, \
                mock.patch.object(mgmt,'request_private_web_relay_lease_action') as revoke:
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                             'RECOVERY_REQUIRED')
            lifecycle._store_relay_receipt(attempt,{'state':'LOCAL_STOPPED','reserve_started':True,
                'lease_id':lease['lease_id']},marker='relay-local-stopped.json')
            (attempt/'unknown-material').mkdir()
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                             'RECOVERY_REQUIRED')
            self.assertFalse(lifecycle._managed_relay_history_clear(base))
            review.assert_not_called()
            revoke.assert_not_called()

    def test_managed_recovery_rejects_replaced_or_untrusted_stop_receipt(self):
        import drlink_mgmt_sync as mgmt
        base,attempt,lease,prior=self._stopped_managed_fixture(stopped=False)
        (attempt/'relay-local-stopped.json').symlink_to(attempt/'relay-attempt.json')
        with mock.patch.object(mgmt,'request_private_web_relay_review') as review:
            self.assertEqual(lifecycle.reconcile_stopped_managed_relay(self.root,base)['state'],
                             'RECOVERY_REQUIRED')
            review.assert_not_called()

    def test_managed_relay_requires_selected_signed_public_review(self):
        import drlink_mgmt_sync as mgmt
        create=mock.Mock()
        relay=lifecycle.ManagedPrivateRelayLifecycle(self.root,create,retry_seconds=0)
        relay.resume()
        for receipt in ({'managed_lifecycle':False,'state':'NOT_READY'},
                        {'managed_lifecycle':True,'state':'RETIRE_REQUIRED','retained_lease':{'lease_id':'old'}},
                        {'managed_lifecycle':True,'state':'NOT_READY'}):
            with mock.patch.object(mgmt,'request_private_web_relay_review',return_value=receipt):
                relay.tick()
        create.assert_not_called()
        with mock.patch.object(lifecycle,'installed_managed_relay_start',return_value=0) as managed:
            self.assertEqual(lifecycle.main(['worker','--private-relay-managed']),0)
            managed.assert_called_once()
            with self.assertRaises(SystemExit):
                lifecycle.main(['worker','--private-relay-managed','--private-relay-attempt','a'*32])

    def test_shared_relay_pending_enrollment_and_pause_do_not_reserve(self):
        import drlink_mgmt_sync as mgmt
        relay,agent,state,workspace=self._shared_fixture()
        (state/'enroll-pending.json').write_text('retained')
        with mock.patch.object(mgmt,'request_private_web_relay_review') as review, \
                mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            relay.tick()
            review.assert_not_called()
            reserve.assert_not_called()
            self.assertTrue(relay.finished)
            self.assertEqual((state/'enroll-pending.json').read_text(),'retained')
        (state/'enroll-pending.json').unlink()
        relay=lifecycle.SharedPrivateRelaySession(agent,epoch='epoch',digest='a'*64)
        with mock.patch.object(lifecycle,'load_lifecycle_intent',return_value='paused'), \
                mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            relay.tick()
            reserve.assert_not_called()
            self.assertTrue(relay.finished)

    def test_shared_worker_keeps_ordinary_reconciliation_after_relay_retirement(self):
        import drlink_mcp_runtime as runtime
        relay=mock.Mock(finished=False)
        events=[]
        def tick(**kwargs):
            events.append('relay')
            relay.finished=True
        relay.tick.side_effect=tick
        def heartbeat(root):
            events.append('heartbeat')
            if len(events)>2:
                raise KeyboardInterrupt
            return {'status':'HEARTBEAT'}
        with mock.patch.object(lifecycle,'reconcile_once',side_effect=heartbeat), \
                mock.patch.object(runtime,'publish_runtime_metrics'), \
                mock.patch.object(lifecycle.time,'monotonic',side_effect=range(0,10000,60)), \
                mock.patch.object(lifecycle.time,'sleep'):
            self.assertEqual(lifecycle._worker_loop(self.root,relay=relay),0)
        self.assertEqual(events,['heartbeat','relay','heartbeat'])
        relay.retire.assert_called_once()

    @unittest.skipUnless(sys.platform=='linux','Linux installed runtime only')
    def test_installed_relay_attempt_provisioning_never_reuses_or_repairs(self):
        import stat
        import drlink_frpc_supervisor as supervisor
        from types import SimpleNamespace
        cls=supervisor.PrivateWebRelayAgent
        base=Path(self.root)/'runtime'/'private-web-relay'
        original=Path.lstat
        def fixture_lstat(path):
            info=original(path)
            mode=info.st_mode
            # Simulate the canonical root-owned ancestry in a real temporary
            # fixture, without changing host users, ACLs or /var/lib/drlink.
            if path in base.parents:
                mode &= ~0o022
            return SimpleNamespace(st_mode=mode,st_uid=0)
        with mock.patch.object(cls,'INSTALLED_WORKSPACE',base), \
                mock.patch.object(supervisor.os,'geteuid',return_value=0), \
                mock.patch.object(Path,'lstat',autospec=True,side_effect=fixture_lstat):
            attempt=cls.provision_installed_attempt('a'*32)
            self.assertEqual(stat.S_IMODE(original(attempt).st_mode),0o700)
            self.assertEqual(stat.S_IMODE(original(base).st_mode),0o700)
            with self.assertRaises(FileExistsError):
                cls.provision_installed_attempt('a'*32)
            with self.assertRaisesRegex(ValueError,'attempt identity'):
                cls.provision_installed_attempt('../foreign')
            base.chmod(0o755)
            with self.assertRaisesRegex(ValueError,'owner-only'):
                cls.provision_installed_attempt('b'*32)
            self.assertEqual(stat.S_IMODE(original(base).st_mode),0o755)
            self.assertFalse((base/('attempt-'+'b'*32)).exists())

    def test_private_relay_excludes_existing_agent_writers_until_teardown(self):
        import drlink_frpc_supervisor as supervisor
        import drlink_mgmt_sync as mgmt
        from frp_control_locks import ExclusiveFileLock, LockTimeout
        root=Path(self.root)
        state=root/'etc/frp'
        state.mkdir(parents=True)
        workspace=root/'private'
        workspace.mkdir()
        agent=mock.Mock(root=root,workspace=workspace)
        review={'state':'REVIEWED_INTENT','server_epoch':'epoch','plan_digest':'a'*64}
        lease={'lease_id':'b'*32}
        locks=[state/'client-software-upgrade.lock',state/'client-synchronize.lock',
               workspace/'relay-owner.lock']
        def assert_owned(*args,**kwargs):
            for lock in locks:
                with self.assertRaises(LockTimeout):
                    with ExclusiveFileLock(lock,timeout=0):
                        self.fail('private relay lost Agent writer barrier')
        agent.start.side_effect=assert_owned
        agent.reconcile.return_value={'state':'RETIRE_REQUIRED'}
        agent.stop.side_effect=assert_owned
        with mock.patch.object(supervisor,'PrivateWebRelayAgent',return_value=agent), mock.patch.object(mgmt,'request_private_web_relay_review',return_value=review), mock.patch.object(mgmt,'request_private_web_relay_reservation',return_value=lease), mock.patch.object(mgmt,'request_private_web_relay_lease_action',side_effect=assert_owned) as revoke:
            result=lifecycle.private_relay_worker(self.root,workspace=workspace,binary='/fixture/frpc',
                epoch='epoch',digest='a'*64)
        self.assertEqual(result['state'],'RETIRE_REQUIRED')
        agent.stop.assert_called_once()
        revoke.assert_called_once_with(root=self.root,lease=lease,action='revoke')
        for lock in locks:
            with ExclusiveFileLock(lock,timeout=0):
                pass

    def test_private_relay_refuses_busy_or_pending_agent_before_reservation(self):
        import drlink_frpc_supervisor as supervisor
        import drlink_mgmt_sync as mgmt
        from frp_control_locks import ExclusiveFileLock, LockTimeout
        root=Path(self.root)
        state=root/'etc/frp'
        state.mkdir(parents=True)
        workspace=root/'private'
        workspace.mkdir()
        agent=mock.Mock(root=root,workspace=workspace)
        args=dict(workspace=workspace,binary='/fixture/frpc',epoch='epoch',digest='a'*64)
        with mock.patch.object(supervisor,'PrivateWebRelayAgent',return_value=agent), mock.patch.object(mgmt,'request_private_web_relay_review',return_value={'retained_lease':None}) as review, mock.patch.object(mgmt,'request_private_web_relay_reservation') as reserve:
            for name in ('client-software-upgrade.lock','client-synchronize.lock'):
                with ExclusiveFileLock(state/name,timeout=0), self.assertRaises(LockTimeout):
                    lifecycle.private_relay_worker(self.root,**args)
            for name in ('apply-pending.json','enroll-pending.json'):
                pending=state/name
                pending.write_text('unresolved')
                with self.assertRaisesRegex(ValueError,'pending Agent transaction'):
                    lifecycle.private_relay_worker(self.root,**args)
                self.assertEqual(pending.read_text(),'unresolved')
                pending.unlink()
            review.assert_not_called()
            reserve.assert_not_called()
            # Recovery of a retained lease is not a new start.
            (state/'apply-pending.json').write_text('unresolved')
            result=lifecycle.private_relay_worker(self.root,retire_only=True,**args)
            self.assertEqual(result['state'],'NO_RETAINED_LEASE')
            reserve.assert_not_called()
        self.assertFalse((workspace/'relay-attempt.json').exists())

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
