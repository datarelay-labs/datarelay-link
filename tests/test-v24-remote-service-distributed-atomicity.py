#!/usr/bin/env python3
"""P0: Agent↔Server Remote Service distributed atomicity / inverse-state compensation."""
from __future__ import annotations

import os
import io
import json
import ssl
import urllib.error
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_mgmt_sync as mgmt
import product_fixtures  # noqa: E402,F401
import drlink_v24 as v24
from drlink_v24_bundle import apply_v24_plan, prepare_v24_plan
import frp_mgmt_auth as MGMT


MACHINE = "aabbccddeeff00112233445566778899"
HOST = "branch-gateway"


def patched_opener(handler):
    """Intercept the Agent's management HTTPS call.

    _request_json carries every call through AGENT_PROXY.build_opener (the
    customer-proxy-aware opener), not urllib.request.urlopen, so this is the
    seam that decides what the "network" returns.  handler(req, real_open)
    may raise or call real_open(req) to reach the real in-process Server.
    """
    real_build = mgmt.AGENT_PROXY.build_opener

    def build(cfg, context=None):
        real = real_build(cfg, context)

        class _Opener:
            def open(self, req, timeout=None):
                return handler(req, lambda r: real.open(r, timeout=timeout))
        return _Opener()
    return mock.patch.object(mgmt.AGENT_PROXY, 'build_opener', side_effect=build)


# The fixture publishes loopback services (ssh/https/fixed-tcp) that do not
# exist on a disposable root. Target-health probes must therefore not depend on
# whether the host running the test happens to listen on 22/443/1521.
# Every other endpoint (for example this test's own management server on an
# ephemeral port) keeps using the real probe.
FIXTURE_SERVICE_PORTS = {22, 443, 1521}
_REAL_PROBE_TCP = v24._probe_tcp


def _fixture_probe_tcp(host, port, timeout=0.2):
    if str(host) in ("127.0.0.1", "::1", "localhost") and int(port) in FIXTURE_SERVICE_PORTS:
        return True
    return _REAL_PROBE_TCP(host, port, timeout=timeout)


class RemoteServiceDistributedAtomicity(unittest.TestCase):
    def test_managed_request_applies_and_receipts_public_hostname(self):
        with self.assertRaisesRegex(ControlPlaneError, "not advertised"):
            v24.queue_managed_remote_service(
                self.server, MACHINE, "managed-hostname", destination="this-host", service="https",
                enabled=False, public_hostname="managed.example.com")
        negotiated = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        self.assertIn("hostname_v1", negotiated["remote_service_negotiated"])
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, "managed-hostname", destination="this-host", service="https",
            enabled=False, public_hostname="MANAGED.Example.com.")
        request = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)["remote_service_requests"][0]
        self.assertEqual(request["id"], queued["id"])
        self.assertEqual(request["desired"]["public_hostname"], "managed.example.com")
        applied = v24.apply_managed_remote_service_requests(self.agent, [request], root=self.agent_tmp)
        self.assertEqual(applied["results"][0]["status"], "APPLIED", applied["results"])
        agent_row = self.agent.conn.execute(
            "SELECT public_hostname, endpoint_port FROM agent_remote_services WHERE name=?",
            ("managed-hostname",)).fetchone()
        server_row = self.server.conn.execute(
            "SELECT public_hostname, public_port FROM published_services WHERE client_id=? AND name=?",
            (MACHINE, "managed-hostname")).fetchone()
        self.assertEqual(agent_row["public_hostname"], "managed.example.com")
        self.assertIsNotNone(agent_row["endpoint_port"])
        self.assertEqual(server_row["public_hostname"], "managed.example.com")
        self.assertEqual(server_row["public_port"], agent_row["endpoint_port"])
        history = v24.managed_remote_service_requests(self.server, MACHINE)
        self.assertEqual(history[0]["status"], "APPLIED")

        existing = v24._managed_remote_service_definition(self.server, MACHINE, "managed-hostname")
        clear = v24.queue_managed_remote_service(
            self.server, MACHINE, "managed-hostname", destination="this-host", service="https",
            enabled=False, public_hostname="", expected_definition=existing)
        clear_request = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)["remote_service_requests"][0]
        self.assertEqual(clear_request["id"], clear["id"])
        cleared = v24.apply_managed_remote_service_requests(self.agent, [clear_request], root=self.agent_tmp)
        self.assertEqual(cleared["results"][0]["status"], "APPLIED", cleared["results"])
        self.assertIsNone(self.agent.conn.execute(
            "SELECT public_hostname FROM agent_remote_services WHERE name=?", ("managed-hostname",)
        ).fetchone()[0])
        self.assertIsNone(self.server.conn.execute(
            "SELECT public_hostname FROM published_services WHERE client_id=? AND name=?",
            (MACHINE, "managed-hostname")).fetchone()[0])

    def test_lifecycle_negotiates_capabilities_and_discloses_legacy_agent(self):
        import contextlib
        import drlink_control_cli as cli
        before = self.server.current_revision()
        legacy = mgmt._request_json("POST", self.base_url + "/v1/agent-lifecycle",
                                    {"state": "connected"}, root=self.agent_tmp)
        self.assertEqual(legacy["remote_service_negotiated"], [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.dispatch(["show", "managed-host", MACHINE, "remote-services"],
                                          plane=self.server), 0)
        self.assertIn("epoch protection not guaranteed", out.getvalue())
        modern = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        self.assertEqual(set(modern["remote_service_negotiated"]),
                         {"ack_v1", "cancel_v1", "epoch_v1", "hostname_v1", "move_v1"})
        self.assertEqual(modern["server_epoch"], v24.current_server_epoch(self.server))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.dispatch(["show", "managed-host", MACHINE, "remote-services"],
                                          plane=self.server), 0)
        self.assertIn("epoch_v1", out.getvalue())
        self.assertEqual(self.server.current_revision(), before)

    def test_negotiated_epoch_rejects_inconsistent_delivery_envelope(self):
        from unittest import mock
        response = {"remote_service_negotiated": ["epoch_v1"], "server_epoch": "current",
                    "remote_service_requests": [{"epoch": "old"}]}
        with mock.patch.object(mgmt, "_request_json", return_value=response):
            with self.assertRaises(ControlPlaneError):
                mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)

    def test_agent_receipt_echoes_the_epoch_the_request_was_delivered_in(self):
        # O9: the receipt names the Server epoch of the delivery, so the Server can recognise a
        # receipt that belongs to an earlier lifetime of its database.
        v24.queue_managed_remote_service(
            self.server, MACHINE, 'epoch-https', destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        self.assertEqual(requests[0]['epoch'], v24.current_server_epoch(self.server))
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['epoch'], requests[0]['epoch'])
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]['status'], 'APPLIED')

    def test_receipt_replay_keeps_original_epoch_not_redelivery_epoch(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'epoch-replay',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        original = requests[0]['epoch']
        v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        replacement = v24.rotate_server_epoch(self.server)
        requests[0]['epoch'] = replacement
        with mock.patch.object(v24, 'set_remote_service_agent', side_effect=AssertionError('replay')):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['epoch'], original)

    def test_lost_ack_response_is_reconciled_without_request_redelivery(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'lost-ack',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        original_report = mgmt.report_agent_lifecycle_on_server
        def lose_ack(*args, **kwargs):
            response = original_report(*args, **kwargs)
            if kwargs.get('remote_service_results'):
                raise OSError('lost response after Server commit')
            return response
        with mock.patch.object(mgmt, 'report_agent_lifecycle_on_server', side_effect=lose_ack):
            with self.assertRaises(OSError):
                v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]['status'], 'APPLIED')
        before = self.agent.conn.execute(
            'SELECT acked_at FROM agent_remote_service_request_receipts WHERE id=?', (requests[0]['id'],)).fetchone()
        self.assertIsNone(before[0])
        with mock.patch.object(v24, 'set_remote_service_agent', side_effect=AssertionError('replay')):
            response = v24.retry_managed_remote_service_receipts(self.agent, root=self.agent_tmp)
        self.assertEqual(response['remote_service_requests'], [])
        self.assertEqual(response['remote_service_acks'][0]['disposition'], 'ALREADY_FINAL')
        after = self.agent.conn.execute(
            'SELECT acked_at FROM agent_remote_service_request_receipts WHERE id=?', (requests[0]['id'],)).fetchone()
        self.assertTrue(after[0])

    def test_stale_delivered_request_cannot_publish_after_epoch_rotation(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'stale-epoch',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        v24.rotate_server_epoch(self.server)
        self.server.terminalize_restored_remote_service_requests()
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'FAILED')
        self.assertIsNone(self._server_pub('stale-epoch'))
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='stale-epoch'").fetchone())

    def test_cancel_after_delivery_before_publication_blocks_stale_copy(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'cancel-before-publish',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        v24.cancel_managed_remote_service_request(self.server, MACHINE, 'cancel-before-publish')
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'FAILED')
        self.assertIsNone(self._server_pub('cancel-before-publish'))
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='cancel-before-publish'").fetchone())

    def test_cancel_during_runtime_apply_preserves_committed_effect_and_result(self):
        import drlink_v24_runtime as runtime
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'cancel-after-effect', destination='this-host',
            service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        original = runtime.apply_agent_runtime
        cancelled = []

        def cancel_after_publication(*args, **kwargs):
            if not cancelled:
                effect = self.server.conn.execute(
                    "SELECT effect_applied_at FROM managed_remote_service_requests WHERE id=?",
                    (queued["id"],)).fetchone()[0]
                self.assertTrue(effect)
                outcome = v24.cancel_managed_remote_service_request(
                    self.server, MACHINE, 'cancel-after-effect')
                self.assertEqual(outcome["status"], "PENDING")
                cancelled.append(outcome)
            return original(*args, **kwargs)

        with mock.patch.object(runtime, "apply_agent_runtime", side_effect=cancel_after_publication):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(len(cancelled), 1)
        self.assertEqual((result["results"][0]["status"], result["results"][0]["reason"]), ("APPLIED", ""))
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row["id"], row["status"], row["reason"]), (queued["id"], "APPLIED", ""))
        self.assertTrue(row["cancel_requested"])
        self.assertEqual(self._server_pub('cancel-after-effect')["status"], "HEALTHY")

    def test_cancelled_receipt_cannot_claim_no_effect_after_server_publication(self):
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'cancel-contradiction', destination='this-host',
            service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        # Preserve the successful publication but lose the receipt delivery.
        with mock.patch.object(mgmt, 'report_agent_lifecycle_on_server', return_value={}):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'APPLIED')
        v24.cancel_managed_remote_service_request(self.server, MACHINE, 'cancel-contradiction')
        receipt = dict(result['results'][0], status='FAILED', reason='CANCELLED')
        v24.acknowledge_managed_remote_service_requests(self.server, MACHINE, [receipt])
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['status'], row['reason']), ('FAILED', 'CANCEL_AFTER_EFFECT'))
        self.assertEqual(self._server_pub('cancel-contradiction')['status'], 'HEALTHY')
        self.assertIn('verify', v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, row).lower())
        history = self.server.conn.execute(
            "SELECT agent_history FROM managed_remote_service_requests WHERE id=?", (queued['id'],)).fetchone()[0]
        self.assertEqual(json.loads(history)[-1]['reason'], 'CANCELLED')

    def test_reference_edit_after_delivery_blocks_stale_request(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'stale-ref',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        v24.set_service_object(self.server, 'https', type='tcp', port=8443, oneshot=True)
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'FAILED')
        self.assertIsNone(self._server_pub('stale-ref'))
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='stale-ref'").fetchone())

    def test_reference_edit_at_publication_boundary_blocks_stale_request(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'publication-stale-ref',
            destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        original = v24.managed_request_reference_versions
        changed = False

        def edit_reference_before_revalidation(plane, client_id, desired):
            nonlocal changed
            if plane is self.server and not changed:
                changed = True
                plane.conn.execute(
                    "UPDATE service_objects SET row_version=row_version+1 WHERE name='https'")
                plane.conn.commit()
            return original(plane, client_id, desired)

        with mock.patch.object(v24, 'managed_request_reference_versions',
                               side_effect=edit_reference_before_revalidation):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertTrue(changed, 'publication must re-read reference identity/version')
        self.assertEqual((result['results'][0]['status'], result['results'][0]['reason']),
                         ('FAILED', 'APPLY_FAILED'))
        self.assertIsNone(self._server_pub('publication-stale-ref'))

    def test_server_managed_remote_service_create_edit_delete(self):
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'central-https', destination='this-host',
            service='https', enabled=True)
        self.assertEqual(queued['status'], 'PENDING')
        self.assertIsNone(self._server_pub('central-https'))
        response = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        requests = response['remote_service_requests']
        self.assertEqual([r['id'] for r in requests], [queued['id']])
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'APPLIED')
        pub = self._server_pub('central-https')
        self.assertEqual(pub['target_port'], 443)
        port = pub['public_port']
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]['status'], 'APPLIED')
        # A replay only acknowledges the stored result and never re-applies.
        with mock.patch.object(v24, 'set_remote_service_agent', side_effect=AssertionError('replay')):
            v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        edit = v24.queue_managed_remote_service(self.server, MACHINE, 'central-https', enabled=False)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        self.assertEqual(requests[0]['id'], edit['id'])
        v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        pub = self._server_pub('central-https')
        self.assertEqual(pub['public_port'], port)
        self.assertEqual(pub['enabled'], 0)
        v24.queue_managed_remote_service(self.server, MACHINE, 'central-https', delete=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        pub = self._server_pub('central-https')
        self.assertTrue(pub is None or pub['released'])
        self.assertIsNone(self.agent.conn.execute("SELECT 1 FROM agent_remote_services WHERE name='central-https'").fetchone())

    def test_server_managed_remote_service_rejects_conflict_and_invalid_target(self):
        with self.assertRaises(ControlPlaneError):
            v24.queue_managed_remote_service(self.server, MACHINE, 'invalid',
                                            destination='this-host', service='not-a-service', enabled=True)
        request = v24.queue_managed_remote_service(self.server, MACHINE, 'conflict',
                                                   destination='this-host', service='https', enabled=True)
        with self.assertRaises(ControlPlaneError):
            v24.queue_managed_remote_service(self.server, MACHINE, 'conflict',
                                            destination='this-host', service='ssh', enabled=True)
        # Receive the request before the local edit to exercise the Agent's
        # independent conflict guard; earlier edits are rejected at delivery.
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        self.assertEqual(len(requests), 1)
        v24.set_remote_service_agent(self.agent, 'conflict', destination='this-host',
                                    service='ssh', enabled=True, oneshot=True, root=self.agent_tmp)
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'FAILED')
        self.assertEqual(self._server_pub('conflict')['target_port'], 22)
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]['status'], 'FAILED')
        self.assertEqual(request['status'], 'PENDING')

    def test_conflict_before_delivery_is_rejected_without_agent_mutation(self):
        queued = v24.queue_managed_remote_service(self.server, MACHINE, 'early-conflict',
            destination='this-host', service='https', enabled=True)
        v24.set_remote_service_agent(self.agent, 'early-conflict', destination='this-host',
            service='ssh', enabled=True, oneshot=True, root=self.agent_tmp)
        revision = self.server.current_revision()
        response = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        self.assertEqual(response['remote_service_requests'], [])
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['id'], row['status'], row['reason']), (queued['id'], 'FAILED', 'CONFLICT'))
        self.assertEqual(self._server_pub('early-conflict')['target_port'], 22)
        self.assertEqual(self.server.current_revision(), revision)

    def _apply_pending(self):
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        return v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)

    def _publish_central_https(self):
        v24.queue_managed_remote_service(self.server, MACHINE, 'central-https',
                                         destination='this-host', service='https', enabled=True)
        self.assertEqual(self._apply_pending()['results'][0]['status'], 'APPLIED')

    def test_runtime_activation_failure_is_pending_not_hard_failure_and_is_promoted(self):
        """IA-06/AUD-01: a saved-but-inactive request must not stay FAILED once the Agent heals."""
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'late-https', destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        with mock.patch('drlink_v24_runtime.apply_agent_runtime',
                        return_value={'ok': False, 'error': 'controlled runtime failure'}):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual((result['results'][0]['status'], result['results'][0]['reason']),
                         ('FAILED', 'ACTIVATION_PENDING'))
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['id'], row['status'], row['reason']),
                         (queued['id'], 'FAILED', 'ACTIVATION_PENDING'))
        self.assertIn('retr', v24.managed_remote_service_failure_explanation(self.server, MACHINE, row).lower())
        # The Agent keeps its saved definition and later reconciles it to HEALTHY.
        v24.synchronize_agent_remote_services(self.agent, root=self.agent_tmp, force_runtime=True)
        mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['status'], row['reason']), ('APPLIED', ''))
        self.assertEqual(self._server_pub('late-https')['target_port'], 443)

    def test_applied_receipt_requires_current_server_runtime_verification(self):
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'proof-https', destination='this-host', service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        # Lose the receipt transmission, not the Agent's successful service activation.
        with mock.patch.object(mgmt, 'report_agent_lifecycle_on_server', return_value={}):
            result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        self.assertEqual(result['results'][0]['status'], 'APPLIED')
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]['status'], 'PENDING')
        service_id = self.server.conn.execute(
            "SELECT id FROM published_services WHERE client_id=? AND name='proof-https'", (MACHINE,)).fetchone()[0]
        # Server runtime evidence was invalidated before the delayed receipt arrived.
        self.server.conn.execute(
            "UPDATE remote_service_meta SET runtime_verified=0,status='DEGRADED' WHERE service_id=?",
            (service_id,))
        self.server.conn.commit()
        self.assertEqual(v24.acknowledge_managed_remote_service_requests(
            self.server, MACHINE, result['results'])[0]['disposition'], 'RECORDED')
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['id'], row['status'], row['reason']),
                         (queued['id'], 'FAILED', 'ACTIVATION_PENDING'))
        self.assertEqual(v24.promote_activation_pending_requests(self.server, MACHINE), 0)
        v24.synchronize_agent_remote_services(self.agent, root=self.agent_tmp, force_runtime=True)
        mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        row = v24.managed_remote_service_requests(self.server, MACHINE)[0]
        self.assertEqual((row['status'], row['reason']), ('APPLIED', ''))

    def test_server_rejects_duplicate_destination_service_with_actionable_error(self):
        self._publish_central_https()
        before = len(v24.managed_remote_service_requests(self.server, MACHINE))
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.queue_managed_remote_service(self.server, MACHINE, 'second-https',
                                             destination='this-host', service='https', enabled=True)
        text = str(ctx.exception)
        for needle in ('already exists', 'Destination : this-host', 'Service     : https',
                       'central-https', 'unset managed-host', 'No changes were applied'):
            self.assertIn(needle, text)
        self.assertNotIn('APPLY_FAILED', text)
        self.assertEqual(len(v24.managed_remote_service_requests(self.server, MACHINE)), before)
        # Editing the existing owner of the mapping is not a duplicate.
        v24.queue_managed_remote_service(self.server, MACHINE, 'central-https', enabled=False)

    def test_duplicate_check_is_per_owning_host(self):
        self._publish_central_https()
        other = "11223344556677889900aabbccddeeff"
        self.server.upsert_client(other, label="other", hostname="other")
        queued = v24.queue_managed_remote_service(self.server, other, 'other-https',
                                                  destination='this-host', service='https', enabled=True)
        self.assertEqual(queued['status'], 'PENDING')

    def test_failed_request_explanation_names_cause_and_existing_service(self):
        self._publish_central_https()
        base = {'id': 'rsreq_0123456789abcdef', 'name': 'second-https', 'operation': 'set',
                'status': 'FAILED', 'reason': 'APPLY_FAILED',
                'desired': {'destination': 'this-host', 'service': 'https', 'enabled': True}}
        text = v24.managed_remote_service_failure_explanation(self.server, MACHINE, base)
        self.assertIn('central-https', text)
        self.assertIn('already used', text)
        other = dict(base, desired={'destination': 'this-host', 'service': 'ssh', 'enabled': True})
        text = v24.managed_remote_service_failure_explanation(self.server, MACHINE, other)
        self.assertNotIn('central-https', text)
        self.assertIn('show remote-service second-https', text)
        self.assertIn('changed', v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, dict(base, reason='CONFLICT')))
        self.assertIn('stopped', v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, dict(base, reason='INTERRUPTED')))
        # IA-11: an Agent-applied request the Server cannot verify was not "rejected".
        mismatch = v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, dict(base, reason='PUBLICATION_MISMATCH'))
        self.assertIn('reported this request as applied', mismatch)
        self.assertIn('show managed-host %s remote-services' % MACHINE, mismatch, 'the Server has no show remote-service')
        self.assertNotIn('rejected', mismatch)
        self.assertNotIn('central-https', mismatch)
        self.assertIsNone(v24.managed_remote_service_failure_explanation(
            self.server, MACHINE, dict(base, status='APPLIED', reason='')))

    def test_show_managed_host_explains_failed_request(self):
        import contextlib
        import json as _json
        import drlink_control_cli as cli
        self._publish_central_https()
        self.server.conn.execute(
            "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,desired_json,"
            "expected_json,status,reason,created_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            ('rsreq_0123456789abcdef', MACHINE, 'second-https', 'set',
             _json.dumps({'destination': 'this-host', 'service': 'https', 'enabled': True}),
             'null', 'FAILED', 'APPLY_FAILED', '2026-12-03T00:00:00Z', '2026-12-03T00:00:01Z'))
        self.server.conn.commit()
        out = io.StringIO()
        import drlink_v24_cli
        from unittest import mock
        with contextlib.redirect_stdout(out), mock.patch.object(
                drlink_v24_cli, "_public_endpoint_host", lambda *_a, **_k: "203.0.113.10"):
            self.assertEqual(cli.dispatch(["show", "managed-host", MACHINE, "remote-services"],
                                          plane=self.server), 0)
        text = out.getvalue()
        self.assertIn('second-https  set  FAILED (APPLY_FAILED)', text)
        self.assertIn('already used by Remote Service', text)
        self.assertIn('central-https', text)

    def test_server_managed_cli_and_tab(self):
        import contextlib
        import drlink_control_cli as cli
        import frp_ctl_grammar as grammar
        prefix = "set managed-host " + MACHINE
        candidates = grammar.completion_candidates(prefix + " ", "server", [MACHINE],
                                                   {MACHINE: ["central-https"]}, [], trailing=True)
        self.assertIn("group", candidates)
        self.assertIn("remote-service", candidates)
        args = prefix.split() + ["remote-service", "central-https", "destination", "this-host",
                                "service", "https", "enabled"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.dispatch(args, plane=self.server), 0)
            self.assertEqual(cli.dispatch(["show", "managed-host", MACHINE, "remote-services"],
                                          plane=self.server), 0)
        self.assertIn("PENDING", out.getvalue())
        reqs = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)["remote_service_requests"]
        v24.apply_managed_remote_service_requests(self.agent, reqs, root=self.agent_tmp)
        before = len(v24.managed_remote_service_requests(self.server, MACHINE))
        with mock.patch.object(cli, "_confirm_from_stdin", return_value=False):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.dispatch(["unset", "managed-host", MACHINE, "remote-service",
                                               "central-https"], plane=self.server), 1)
        self.assertEqual(len(v24.managed_remote_service_requests(self.server, MACHINE)), before)
        self.assertEqual(self._server_pub("central-https")["target_port"], 443)

    def test_server_managed_request_host_binding(self):
        other = "11223344556677889900aabbccddeeff"
        self.server.upsert_client(other, label="other", hostname="other")
        queued = v24.queue_managed_remote_service(self.server, other, "other-https",
                                                   destination="this-host", service="https", enabled=True)
        response = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        self.assertFalse(response.get("remote_service_requests"))
        with self.assertRaises(ControlPlaneError):
            v24.acknowledge_managed_remote_service_requests(self.server, MACHINE,
                [{"id": queued["id"], "status": "APPLIED", "reason": ""}])
        with self.assertRaises(ControlPlaneError):
            v24.apply_managed_remote_service_requests(self.agent,
                v24.managed_remote_service_requests(self.server, other), root=self.agent_tmp)
        self.assertEqual(v24.managed_remote_service_requests(self.server, other)[0]["status"], "PENDING")

    def test_backend_unavailable_before_mutation_queues_create_and_delete(self):
        def unavailable(req, real_open):
            raise urllib.error.HTTPError(req.full_url, 502, 'Bad Gateway', {},
                                         io.BytesIO(b'<html>Bad Gateway</html>'))
        with patched_opener(unavailable), \
                mock.patch.object(mgmt, 'upsert_remote_service_on_server', wraps=mgmt.upsert_remote_service_on_server) as upsert, \
                mock.patch.object(mgmt, 'delete_remote_service_on_server', wraps=mgmt.delete_remote_service_on_server) as delete:
            v24.set_remote_service_agent(self.agent, 'queued-ssh', destination='this-host',
                                         service='ssh', enabled=True, oneshot=True,
                                         root=self.agent_tmp, server_reachable=True)
            row = self.agent.conn.execute("SELECT * FROM agent_remote_services WHERE name='queued-ssh'").fetchone()
            self.assertEqual(row['pending_allocation'], 1)
            self.assertEqual(row['status'], 'DEGRADED')
            upsert.assert_not_called()
            v24.unset_remote_service_agent(self.agent, 'queued-ssh', root=self.agent_tmp,
                                           server_reachable=True)
            row = self.agent.conn.execute("SELECT * FROM agent_remote_services WHERE name='queued-ssh'").fetchone()
            self.assertEqual(row['delete_pending'], 1)
            delete.assert_not_called()

    def test_authentication_and_tls_failures_do_not_become_offline_intent(self):
        errors = [urllib.error.HTTPError(self.base_url, 401, 'Unauthorized', {}, io.BytesIO(b'{}')),
                  urllib.error.URLError(ssl.SSLCertVerificationError('certificate verification failed'))]
        for error in errors:
            def raising(req, real_open, error=error):
                raise error
            with self.subTest(error=type(error).__name__), \
                    patched_opener(raising):
                before = self.agent.current_revision()
                with self.assertRaises(ControlPlaneError):
                    v24.set_remote_service_agent(self.agent, 'unsafe-ssh', destination='this-host',
                                                 service='ssh', enabled=True, oneshot=True,
                                                 root=self.agent_tmp, server_reachable=True)
                self.assertIsNone(self.agent.conn.execute("SELECT name FROM agent_remote_services WHERE name='unsafe-ssh'").fetchone())
                self.assertEqual(self.agent.current_revision(), before)

    def test_unavailable_mutating_response_is_not_reclassified_as_offline(self):
        def response_failure(req, real_open):
            if req.get_method() == 'POST':
                raise urllib.error.HTTPError(req.full_url, 503, 'Unavailable', {}, io.BytesIO(b'{}'))
            return real_open(req)
        before = self.agent.current_revision()
        with patched_opener(response_failure):
            with self.assertRaises(ControlPlaneError):
                v24.set_remote_service_agent(self.agent, 'ambiguous-ssh', destination='this-host',
                                             service='ssh', enabled=True, oneshot=True,
                                             root=self.agent_tmp, server_reachable=True)
        self.assertIsNone(self.agent.conn.execute("SELECT name FROM agent_remote_services WHERE name='ambiguous-ssh'").fetchone())
        self.assertEqual(self.agent.current_revision(), before)

    def _queue_and_apply(self, name, **kwargs):
        queued = v24.queue_managed_remote_service(self.server, MACHINE, name, **kwargs)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        self.assertEqual([r['id'] for r in requests], [queued['id']])
        result = v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)
        return queued, requests, result

    def _receipt(self, rid):
        return self.agent.conn.execute(
            "SELECT status,reason FROM agent_remote_service_request_receipts WHERE id=?", (rid,)).fetchone()

    def _redeliver_as_started(self, rid):
        """A crash after the effect was saved but before the result was recorded."""
        self.agent.conn.execute(
            "UPDATE agent_remote_service_request_receipts SET status='STARTED',reason='' WHERE id=?", (rid,))
        self.agent.conn.commit()

    def _recover(self, requests):
        with mock.patch.object(v24, 'set_remote_service_agent', side_effect=AssertionError('never re-applied')), \
                mock.patch.object(v24, 'unset_remote_service_agent', side_effect=AssertionError('never re-applied')):
            return v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)

    def test_started_receipt_with_set_effect_in_place_is_not_reported_interrupted(self):
        queued, requests, result = self._queue_and_apply('recover-https', destination='this-host',
                                                         service='https', enabled=True)
        self.assertEqual(result['results'][0]['status'], 'APPLIED')
        self._redeliver_as_started(queued['id'])
        recovered = self._recover(requests)['results'][0]
        self.assertNotEqual(recovered['reason'], 'INTERRUPTED')
        self.assertEqual((recovered['status'], recovered['reason']), ('FAILED', 'ACTIVATION_PENDING'))
        self.assertEqual(tuple(self._receipt(queued['id'])), ('FAILED', 'ACTIVATION_PENDING'))
        self.assertIsNotNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='recover-https'").fetchone())

    def test_started_receipt_with_delete_effect_in_place_is_reported_applied(self):
        self._queue_and_apply('recover-gone', destination='this-host', service='https', enabled=True)
        queued, requests, result = self._queue_and_apply('recover-gone', delete=True)
        self.assertEqual(result['results'][0]['status'], 'APPLIED')
        self._redeliver_as_started(queued['id'])
        recovered = self._recover(requests)['results'][0]
        self.assertEqual((recovered['status'], recovered['reason']), ('APPLIED', ''))
        self.assertEqual(tuple(self._receipt(queued['id'])), ('APPLIED', ''))

    def test_started_receipt_without_effect_is_still_interrupted_and_not_retried(self):
        queued = v24.queue_managed_remote_service(self.server, MACHINE, 'recover-none', destination='this-host',
                                                  service='https', enabled=True)
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)['remote_service_requests']
        self.agent.conn.execute(
            "INSERT INTO agent_remote_service_request_receipts(id,status) VALUES(?,'STARTED')", (queued['id'],))
        self.agent.conn.commit()
        recovered = self._recover(requests)['results'][0]
        self.assertEqual((recovered['status'], recovered['reason']), ('FAILED', 'INTERRUPTED'))
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='recover-none'").fetchone())

    def test_started_receipt_with_a_different_local_definition_is_interrupted(self):
        queued, requests, _ = self._queue_and_apply('recover-edit', destination='this-host',
                                                    service='https', enabled=True)
        self.agent.conn.execute("UPDATE agent_remote_services SET enabled=0 WHERE name='recover-edit'")
        self.agent.conn.commit()
        self._redeliver_as_started(queued['id'])
        recovered = self._recover(requests)['results'][0]
        self.assertEqual((recovered['status'], recovered['reason']), ('FAILED', 'INTERRUPTED'))

    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-rs-atom-srv-")
        self.agent_tmp = tempfile.mkdtemp(prefix="drlink-rs-atom-agt-")
        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        Path(self.agent_tmp, "etc/frp").mkdir(parents=True, exist_ok=True)
        Path(self.agent_tmp, "etc/frp/client-state.json").write_text(
            '{"machine_id":"%s","hostname":"%s","label":"%s"}\n' % (MACHINE, HOST, HOST),
            encoding="utf-8",
        )
        key = Path(self.agent_tmp, "etc/frp/client-identity.key")
        pub = Path(self.agent_tmp, "etc/frp/client-identity.pub")
        MGMT.generate_keypair(key, pub)
        os.chmod(key, 0o600)
        mac = MGMT.new_mac_key()
        mac_path = Path(self.agent_tmp, "etc/frp/client-identity.mac")
        mac_path.write_text(mac, encoding="utf-8")
        os.chmod(mac_path, 0o600)
        Path(self.agent_tmp, "etc/frp/frpc.toml").write_text("[common]\n", encoding="utf-8")
        # Simulated activation belongs only to this disposable Agent root;
        # production must not accept an unbound skip as proxy verification.
        self._prior_deploy_root = os.environ.get("FRP_DEPLOY_TEST_ROOT")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.agent_tmp
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ.pop("DRLINK_FAULT_ACTIVATION", None)
        os.environ.pop("DRLINK_MGMT_TOKEN", None)
        os.environ.pop("DRLINK_SERVER_REACHABLE", None)
        probe = mock.patch.object(v24, "_probe_tcp", side_effect=_fixture_probe_tcp)
        probe.start()
        self.addCleanup(probe.stop)
        self.server = ControlPlane(self.server_tmp)
        v24.ensure_v2_schema(self.server.conn)
        self.agent = ControlPlane(self.agent_tmp)
        v24.ensure_v2_schema(self.agent.conn)
        for plane in (self.server, self.agent):
            v24.set_service_object(plane, "ssh", type="tcp", port=22, oneshot=True)
            v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
            v24.set_service_object(plane, "db-fixed", type="fixed-tcp", port=1521, oneshot=True)
        self.server.upsert_client(MACHINE, label=HOST, hostname=HOST)
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(
            MACHINE, pub.read_text(encoding="utf-8"), mac_key=mac, hostname=HOST
        )
        self.httpd, self.base_url, _ = mgmt.start_mgmt_server(
            self.server, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.base_url
        Path(self.agent_tmp, "etc/frp/server-endpoint.json").write_text(
            '{"mgmt_url":"%s"}\n' % self.base_url, encoding="utf-8"
        )

    def tearDown(self):
        mgmt.stop_mgmt_server(self.httpd)
        self.server.close()
        self.agent.close()
        for key in (
            "DRLINK_SKIP_ACTIVATION",
            "DRLINK_CONFIRM",
            "DRLINK_FAULT_ACTIVATION",
            "DRLINK_MGMT_URL",
            "DRLINK_MGMT_TOKEN",
            "DRLINK_SERVER_REACHABLE",
        ):
            os.environ.pop(key, None)

        if self._prior_deploy_root is None:
            os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
        else:
            os.environ["FRP_DEPLOY_TEST_ROOT"] = self._prior_deploy_root

    def _server_pub(self, name: str):
        return self.server.conn.execute(
            "SELECT s.name, s.target_port, s.enabled, s.released, s.public_port, "
            "m.status, m.destination_name, so.name AS service_name "
            "FROM published_services s "
            "LEFT JOIN remote_service_meta m ON m.service_id = s.id "
            "LEFT JOIN service_objects so ON so.id = m.service_object_id "
            "WHERE s.client_id = ? AND s.name = ? COLLATE NOCASE "
            "ORDER BY s.released ASC, s.updated_at DESC",
            (MACHINE, name),
        ).fetchone()

    def _create(self, name="svc", service="ssh"):
        return v24.set_remote_service_agent(
            self.agent,
            name,
            destination="this-host",
            service=service,
            enabled=True,
            oneshot=True,
            root=self.agent_tmp,
            server_reachable=True,
        )

    def _hostname_service(self):
        """portal, published by hostname only, on a Server that knows what this Agent can do."""
        Path(self.server_tmp, "etc/drlink/config.json").write_text(json.dumps({
            "role": "server", "control_plane_root": self.server_tmp, "public_ip": "192.0.2.8",
            "publication_domain": "web.example.com", "web_publishing": True}), encoding="utf-8")
        for plane in (self.server, self.agent):
            v24.set_service_object(plane, "web", type="tcp", port=443, application="http", oneshot=True)
        self.server.reserve_pending_web_publication(
            MACHINE, "portal", destination="this-host", service="web", enabled=True, hostname="portal.example.com")
        mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        v24.sync_agent_catalog_from_server(self.agent, root=self.agent_tmp)
        self.assertEqual(v24.pending_web_agent_record(self.agent, "portal")["public_hostname"], "portal.example.com")

    def _agent_answers(self):
        requests = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)["remote_service_requests"]
        return v24.apply_managed_remote_service_requests(self.agent, requests, root=self.agent_tmp)["results"]

    def test_a_hostname_service_moves_to_a_port_and_back_with_its_agent(self):
        import drlink_web_publication as publication

        self._hostname_service()
        sid = self.server.conn.execute("SELECT id FROM published_services WHERE name='portal'").fetchone()[0]
        publication.start_move_to_port(self.server, MACHINE, "portal")
        self.assertEqual([r["status"] for r in self._agent_answers()], ["APPLIED"])
        state = publication.move_state(self.server, MACHINE, "portal")
        self.assertEqual((state["id"], state["state"], state["hostname"]), (sid, "BOTH", "portal.example.com"))
        row = self.agent.conn.execute("SELECT endpoint_port,status FROM agent_remote_services WHERE name='portal'").fetchone()
        self.assertEqual((row["endpoint_port"], row["status"]), (state["port"], "HEALTHY"))
        publication.cancel_move(self.server, MACHINE, "portal")
        self.assertEqual([r["status"] for r in self._agent_answers()], ["APPLIED"])
        self.assertEqual(v24.managed_remote_service_requests(self.server, MACHINE)[0]["status"], "APPLIED")
        row = self.server.conn.execute("SELECT * FROM published_services WHERE name='portal'").fetchone()
        self.assertEqual((row["id"], row["publication_mode"], row["public_hostname"], row["public_port"]),
                         (sid, "fqdn", "portal.example.com", None))
        self.assertIsNone(self.agent.conn.execute("SELECT 1 FROM agent_remote_services WHERE name='portal'").fetchone())

    def test_a_port_that_does_not_come_up_leaves_the_hostname_alone_on_both_sides(self):
        import drlink_v24_runtime as runtime
        import drlink_web_publication as publication

        self._hostname_service()
        publication.start_move_to_port(self.server, MACHINE, "portal")
        with mock.patch.object(runtime, "apply_agent_runtime", side_effect=[{"ok": False, "error": "frpc did not start"}, {"ok": True}, {"ok": True}]):
            (result,) = self._agent_answers()
        self.assertEqual((result["status"], result["reason"]), ("FAILED", "APPLY_FAILED"))
        self.assertIsNone(self.agent.conn.execute("SELECT 1 FROM agent_remote_services WHERE name='portal'").fetchone())
        row = self.server.conn.execute("SELECT * FROM published_services WHERE name='portal'").fetchone()
        self.assertEqual((row["publication_mode"], row["public_hostname"], row["released"]), ("fqdn", "portal.example.com", 0))
        self.assertEqual(publication.move_state(self.server, MACHINE, "portal")["state"], "OPENING")
        publication.start_move_to_port(self.server, MACHINE, "portal")
        self.assertEqual([r["status"] for r in self._agent_answers()], ["APPLIED"])
        self.assertEqual(publication.move_state(self.server, MACHINE, "portal")["state"], "BOTH")

    def _rows(self, name):
        return [tuple(r) for plane, table in ((self.server, "published_services WHERE released=0 AND"), (self.agent, "agent_remote_services WHERE"))
                for r in plane.conn.execute("SELECT name FROM %s name=? COLLATE NOCASE" % table, (name,))]

    def test_another_letter_case_is_the_same_service_on_both_sides(self):
        port = self._create("shell")["view"]["endpoint_port"]
        mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        v24.queue_managed_remote_service(self.server, MACHINE, "SHELL", enabled=False)
        self.assertEqual([r["status"] for r in self._agent_answers()], ["APPLIED"])
        self.assertEqual(self._rows("shell"), [("shell",), ("shell",)])
        mgmt.server_upsert_remote_service(self.server, mock.Mock(machine_id=MACHINE, allocator=None), {
            "name": "Shell", "destination": HOST, "destination_client_id": MACHINE, "service": "ssh", "enabled": True})
        self.assertEqual(self._rows("shell")[0], ("shell",))
        self.assertEqual((self._server_pub("shell")["public_port"], self._server_pub("shell")["enabled"]), (port, 1))

    def test_a_second_row_of_an_earlier_release_goes_with_the_next_change(self):
        port = self._create("shell")["view"]["endpoint_port"]
        for conn, table, key in ((self.server.conn, "published_services", "id"), (self.agent.conn, "agent_remote_services", None)):
            row = dict(conn.execute("SELECT * FROM %s WHERE name='shell'" % table).fetchone(), name="SHELL")
            if key:
                row[key] = "svc_twin"
            conn.execute("INSERT INTO %s(%s) VALUES(%s)" % (table, ",".join(row), ",".join("?" * len(row))), tuple(row.values()))
            conn.commit()
        self.assertEqual(len(self._rows("shell")), 4)
        self._create("shell")
        self.assertEqual(self._rows("shell"), [("shell",), ("shell",)])
        self.assertEqual(self._server_pub("shell")["public_port"], port)
        self.assertEqual([tuple(r) for r in self.server.conn.execute(
            "SELECT service_name FROM port_reservations WHERE public_port=? AND released=0", (port,))], [("shell",)])

    def test_a_request_for_a_service_that_waited_for_its_port_is_applied(self):
        self._create("waits")
        self.server.conn.execute("UPDATE port_reservations SET released=1 WHERE service_name='waits'")
        self.server.conn.execute("UPDATE published_services SET public_port=NULL WHERE name='waits'")
        self.server.conn.commit()
        self.agent.conn.execute("UPDATE agent_remote_services SET endpoint_port=NULL, pending_allocation=1 WHERE name='waits'")
        self.agent.conn.commit()
        v24.queue_managed_remote_service(self.server, MACHINE, "waits", service="https")
        self.assertEqual([r["status"] for r in self._agent_answers()], ["APPLIED"])
        history = v24.managed_remote_service_requests(self.server, MACHINE)
        self.assertEqual((history[0]["status"], history[0]["reason"] or ""), ("APPLIED", ""))

    def test_new_objects_are_stored_with_the_service_or_not_at_all(self):
        new = [{"kind": "service-object", "name": "metrics", "type": "tcp", "port": 443}]
        create = lambda: v24.set_remote_service_agent(
            self.agent, "metrics-rs", destination="this-host", service="metrics", enabled=True, oneshot=True,
            root=self.agent_tmp, server_reachable=True, new_objects=new)
        with self.assertRaises(ControlPlaneError):
            create()        # the Server has no such Service Object
        self.assertIsNone(v24.get_service_object(self.agent, "metrics"))
        with mock.patch.dict(os.environ, {"DRLINK_SYNCHRONIZE_LOCK_TIMEOUT": "0.1"}):
            import drlink_v24_runtime as runtime
            from frp_control_locks import ExclusiveFileLock
            with ExclusiveFileLock(runtime._client_state_path(self.agent_tmp).with_name("client-synchronize.lock"), timeout=1):
                with self.assertRaisesRegex(ControlPlaneError, "already in progress"):
                    create()
        self.assertIsNone(v24.get_service_object(self.agent, "metrics"))
        v24.set_service_object(self.server, "metrics", type="tcp", port=443, oneshot=True)
        create()
        self.assertIsNotNone(v24.get_service_object(self.agent, "metrics"))
        with self.assertRaisesRegex(ControlPlaneError, "exists meanwhile"):
            create()

    def test_an_answer_about_an_earlier_definition_is_refused(self):
        self._create("svc")
        reviewed = v24.agent_service_definition(self.agent, "svc")
        self._create("svc", service="https")
        for change in (lambda: v24.unset_remote_service_agent(self.agent, "svc", root=self.agent_tmp, expected_definition=reviewed),
                       lambda: v24.set_remote_service_agent(self.agent, "svc", enabled=False, root=self.agent_tmp, expected_definition=reviewed)):
            with self.assertRaisesRegex(ControlPlaneError, "since you reviewed it"):
                change()
        self.assertEqual(v24.agent_service_definition(self.agent, "svc")["enabled"], 1)

    def test_direct_create_activation_failure_no_orphan_server(self):
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        with self.assertRaises(ControlPlaneError) as ctx:
            self._create("svc-create")
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertIn("No configuration changes remain active", msg)
        self.assertNotIn("RECOVERY_REQUIRED", msg)
        self.assertIsNone(
            self.agent.conn.execute(
                "SELECT 1 FROM agent_remote_services WHERE name = 'svc-create'"
            ).fetchone()
        )
        pub = self._server_pub("svc-create")
        self.assertTrue(pub is None or int(pub["released"] or 0) == 1)

    def test_ctrl_c_after_the_server_wrote_takes_the_server_change_back(self):
        created = self._create("svc")
        real = mgmt.upsert_remote_service_on_server

        def interrupted_once():
            calls = []

            def upsert(*args, **kwargs):
                calls.append(1)
                answer = real(*args, **kwargs)
                if len(calls) == 1:
                    raise KeyboardInterrupt()
                return answer
            return upsert

        for name, service in (("svc-new", "https"), ("svc", "https")):
            with self.subTest(name=name), mock.patch.object(mgmt, "upsert_remote_service_on_server", side_effect=interrupted_once()):
                with self.assertRaisesRegex(ControlPlaneError, r"(?s)Previous configuration was restored.*interrupted from the keyboard"):
                    v24.set_remote_service_agent(self.agent, name, destination="this-host", service=service, enabled=True,
                                                 oneshot=True, root=self.agent_tmp, server_reachable=True)
        pub = self._server_pub("svc-new")
        self.assertTrue(pub is None or int(pub["released"] or 0) == 1)
        self.assertEqual(int(self._server_pub("svc")["target_port"]), 22)
        self.assertEqual(int(self._server_pub("svc")["public_port"]), int(created["view"]["endpoint_port"]))

    def test_direct_update_activation_failure_restores_prior_server(self):
        created = self._create("svc")
        prior_port = int(created["view"]["endpoint_port"])
        before = self._server_pub("svc")
        self.assertEqual(int(before["target_port"]), 22)
        self.assertEqual(int(before["public_port"]), prior_port)

        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.set_remote_service_agent(
                self.agent,
                "svc",
                destination="this-host",
                service="https",
                enabled=True,
                oneshot=True,
                root=self.agent_tmp,
                server_reachable=True,
            )
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertIn("No configuration changes remain active", msg)
        self.assertNotIn("RECOVERY_REQUIRED", msg)

        local = self.agent.conn.execute(
            "SELECT service_object, endpoint_port, status FROM agent_remote_services WHERE name = 'svc'"
        ).fetchone()
        self.assertEqual(local["service_object"], "ssh")
        self.assertEqual(int(local["endpoint_port"]), prior_port)

        after = self._server_pub("svc")
        self.assertEqual(int(after["released"] or 0), 0)
        self.assertEqual(int(after["target_port"]), 22)
        self.assertEqual(after["service_name"], "ssh")
        self.assertEqual(int(after["public_port"]), prior_port)

    def test_direct_delete_activation_failure_restores_server(self):
        created = self._create("svc-del")
        prior_port = int(created["view"]["endpoint_port"])
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.unset_remote_service_agent(
                self.agent, "svc-del", root=self.agent_tmp, server_reachable=True
            )
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertIn("No configuration changes remain active", msg)

        local = self.agent.conn.execute(
            "SELECT service_object, endpoint_port FROM agent_remote_services WHERE name = 'svc-del'"
        ).fetchone()
        self.assertIsNotNone(local)
        self.assertEqual(local["service_object"], "ssh")
        self.assertEqual(int(local["endpoint_port"]), prior_port)

        after = self._server_pub("svc-del")
        self.assertEqual(int(after["released"] or 0), 0)
        self.assertEqual(int(after["target_port"]), 22)
        self.assertEqual(int(after["public_port"]), prior_port)

    def test_direct_delete_runtime_deactivation_failure_is_reported_after_saved_delete(self):
        self._create("svc-deactivate")
        import drlink_v24_runtime as runtime
        with mock.patch.object(runtime, "apply_agent_runtime",
                               return_value={"ok": False, "error": "injected stop failure"}):
            with self.assertRaisesRegex(ControlPlaneError, "deactivation could not be verified"):
                v24.unset_remote_service_agent(
                    self.agent, "svc-deactivate", root=self.agent_tmp, server_reachable=True
                )
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='svc-deactivate'"
        ).fetchone())
        published = self._server_pub("svc-deactivate")
        self.assertTrue(published is None or int(published["released"] or 0) == 1)

    def test_bundle_update_activation_failure_restores_prior_server(self):
        created = self._create("svc")
        prior_port = int(created["view"]["endpoint_port"])
        yaml_text = """configurationBundle:
  context: agent
  remoteServices:
    - name: svc
      destination: this-host
      service: https
      enabled: true
"""
        plan = prepare_v24_plan(self.agent, yaml_text)
        with mock.patch(
            "drlink_v24_runtime.apply_agent_runtime",
            return_value={"ok": False, "error": "injected runtime failure"},
        ):
            os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
            with self.assertRaises(ControlPlaneError) as ctx:
                apply_v24_plan(self.agent, plan, confirm=True)
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertIn("No configuration changes remain active", msg)

        local = self.agent.conn.execute(
            "SELECT service_object, endpoint_port FROM agent_remote_services WHERE name = 'svc'"
        ).fetchone()
        self.assertEqual(local["service_object"], "ssh")
        self.assertEqual(int(local["endpoint_port"]), prior_port)
        after = self._server_pub("svc")
        self.assertEqual(int(after["released"] or 0), 0)
        self.assertEqual(int(after["target_port"]), 22)
        self.assertEqual(int(after["public_port"]), prior_port)

    def test_bundle_delete_activation_failure_restores_server(self):
        created = self._create("svc")
        prior_port = int(created["view"]["endpoint_port"])
        yaml_text = """configurationBundle:
  context: agent
  remoteServices:
    - name: svc
      state: absent
"""
        plan = prepare_v24_plan(self.agent, yaml_text)
        with mock.patch(
            "drlink_v24_runtime.apply_agent_runtime",
            return_value={"ok": False, "error": "injected runtime failure"},
        ):
            os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
            with self.assertRaises(ControlPlaneError) as ctx:
                apply_v24_plan(self.agent, plan, confirm=True)
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertIn("No configuration changes remain active", msg)

        local = self.agent.conn.execute(
            "SELECT service_object, endpoint_port FROM agent_remote_services WHERE name = 'svc'"
        ).fetchone()
        self.assertIsNotNone(local)
        self.assertEqual(int(local["endpoint_port"]), prior_port)
        after = self._server_pub("svc")
        self.assertEqual(int(after["released"] or 0), 0)
        self.assertEqual(int(after["public_port"]), prior_port)

    def test_compensation_failure_reports_recovery_required(self):
        self._create("svc")
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        with mock.patch(
            "drlink_mgmt_sync.upsert_remote_service_on_server",
            side_effect=[
                # first call is the UPDATE mutation
                {
                    "endpoint_host": "127.0.0.1",
                    "endpoint_port": 6001,
                    "pending_allocation": 0,
                    "status": "DEGRADED",
                    "reason": "Runtime activation pending.",
                },
                # compensation upsert must fail
                Exception("injected compensation failure"),
            ],
        ):
            with self.assertRaises(ControlPlaneError) as ctx:
                v24.set_remote_service_agent(
                    self.agent,
                    "svc",
                    destination="this-host",
                    service="https",
                    enabled=True,
                    oneshot=True,
                    root=self.agent_tmp,
                    server_reachable=True,
                )
        msg = str(ctx.exception)
        self.assertIn("RECOVERY_REQUIRED", msg)
        self.assertIn("PARTIAL", msg)
        self.assertNotIn("No configuration changes remain active", msg)

    def test_direct_delete_runtime_failure_does_not_report_clean_success(self):
        # F020/F024 adjacent: a committed Server+Agent removal must not be
        # reported as fully applied if the local FRP generation may still
        # publish the deleted Remote Service.
        self._create("svc-stale-delete")
        with mock.patch(
            "drlink_v24_runtime.apply_agent_runtime",
            return_value={"ok": False, "error": "temporary transport restart failure"},
        ):
            with self.assertRaises(ControlPlaneError) as ctx:
                v24.unset_remote_service_agent(
                    self.agent, "svc-stale-delete", root=self.agent_tmp,
                    server_reachable=True,
                )
        error = str(ctx.exception)
        self.assertIn("PARTIAL", error)
        self.assertIn("system diagnostics", error)
        self.assertNotIn("No changes were applied", error)
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name = 'svc-stale-delete'"
        ).fetchone())
        pub = self._server_pub("svc-stale-delete")
        self.assertTrue(pub is None or int(pub["released"] or 0) == 1)

    def test_direct_delete_runtime_exception_is_redacted_and_partial(self):
        # Runtime exception text can include an endpoint or credential; the
        # operator gets the safe recovery contract, never the exception body.
        self._create("svc-runtime-exception")
        with mock.patch(
            "drlink_v24_runtime.apply_agent_runtime",
            side_effect=RuntimeError("private-runtime-token-should-not-appear"),
        ):
            with self.assertRaises(ControlPlaneError) as ctx:
                v24.unset_remote_service_agent(
                    self.agent, "svc-runtime-exception", root=self.agent_tmp,
                    server_reachable=True,
                )
        text = str(ctx.exception)
        self.assertIn("PARTIAL", text)
        self.assertIn("system diagnostics", text)
        self.assertNotIn("private-runtime-token-should-not-appear", text)
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name = 'svc-runtime-exception'"
        ).fetchone())
        pub = self._server_pub("svc-runtime-exception")
        self.assertTrue(pub is None or int(pub["released"] or 0) == 1)

    def test_direct_disable_runtime_failure_does_not_claim_success(self):
        # Disabling desired state is not proof that the previous local frpc
        # publication has stopped. Never report an unverified shutdown as done.
        self._create("svc-disable-stale")
        with mock.patch(
            "drlink_v24_runtime.apply_agent_runtime",
            return_value={"ok": False, "error": "transport failed to refresh"},
        ):
            with self.assertRaises(ControlPlaneError) as ctx:
                v24.set_remote_service_agent(
                    self.agent, "svc-disable-stale", destination="this-host",
                    service="ssh", enabled=False, oneshot=True,
                    root=self.agent_tmp, server_reachable=True,
                )
        self.assertIn("PARTIAL", str(ctx.exception))
        self.assertIn("system diagnostics", str(ctx.exception))
        row = self.agent.conn.execute(
            "SELECT enabled, status FROM agent_remote_services WHERE name = 'svc-disable-stale'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(int(row["enabled"]), 0)
        self.assertEqual(row["status"], "DEGRADED")
        pub = self._server_pub("svc-disable-stale")
        self.assertIsNotNone(pub)
        self.assertEqual(int(pub["enabled"]), 0)

    def test_successful_create_update_delete_unchanged(self):
        # Target reachability is hermetic (see _fixture_probe_tcp); target-health
        # behavior is covered separately.
        created = self._create("svc-ok")
        port = int(created["view"]["endpoint_port"])
        self.assertEqual(created["view"]["status"], "HEALTHY")
        self.assertEqual(int(self._server_pub("svc-ok")["target_port"]), 22)

        updated = v24.set_remote_service_agent(
            self.agent,
            "svc-ok",
            destination="this-host",
            service="https",
            enabled=True,
            oneshot=True,
            root=self.agent_tmp,
            server_reachable=True,
        )
        self.assertEqual(updated["view"]["status"], "HEALTHY")
        self.assertEqual(int(updated["view"]["endpoint_port"]), port)
        self.assertEqual(int(self._server_pub("svc-ok")["target_port"]), 443)

        v24.unset_remote_service_agent(
            self.agent, "svc-ok", root=self.agent_tmp, server_reachable=True
        )
        self.assertIsNone(
            self.agent.conn.execute(
                "SELECT 1 FROM agent_remote_services WHERE name = 'svc-ok'"
            ).fetchone()
        )
        pub = self._server_pub("svc-ok")
        self.assertTrue(pub is None or int(pub["released"] or 0) == 1)

    def test_offline_create_edit_delete_intact(self):
        os.environ.pop("DRLINK_MGMT_URL", None)
        result = v24.set_remote_service_agent(
            self.agent,
            "offline-svc",
            destination="this-host",
            service="ssh",
            enabled=True,
            oneshot=True,
            root=self.agent_tmp,
            server_reachable=False,
        )
        self.assertEqual(result["view"]["status"], "DEGRADED")
        self.assertIn("unreachable", (result["view"]["reason"] or "").lower())
        v24.set_remote_service_agent(
            self.agent,
            "offline-svc",
            destination="this-host",
            service="https",
            enabled=True,
            oneshot=True,
            root=self.agent_tmp,
            server_reachable=False,
        )
        local = self.agent.conn.execute(
            "SELECT service_object FROM agent_remote_services WHERE name = 'offline-svc'"
        ).fetchone()
        self.assertEqual(local["service_object"], "https")
        v24.unset_remote_service_agent(
            self.agent, "offline-svc", root=self.agent_tmp, server_reachable=False
        )
        tomb = self.agent.conn.execute(
            "SELECT delete_pending FROM agent_remote_services WHERE name = 'offline-svc'"
        ).fetchone()
        self.assertIsNotNone(tomb)
        self.assertEqual(int(tomb["delete_pending"]), 1)

    def test_offline_tombstone_replacement_releases_old_server_port_on_reconnect(self):
        """Deletion must sync before publishing replacement with same target/service."""
        original = self._create("old-ssh", service="ssh")
        old_port = int(original["view"]["endpoint_port"])
        self.assertEqual(int(self._server_pub("old-ssh")["released"]), 0)

        # Signed Server still holds the old publication, but the local Agent is
        # deliberately offline. Its delete_pending row cannot keep blocking
        # the replacement's desired mapping.
        os.environ.pop("DRLINK_MGMT_URL", None)
        v24.unset_remote_service_agent(
            self.agent, "old-ssh", root=self.agent_tmp, server_reachable=False
        )
        old_tomb = self.agent.conn.execute(
            "SELECT delete_pending FROM agent_remote_services WHERE name='old-ssh'"
        ).fetchone()
        self.assertEqual(int(old_tomb["delete_pending"]), 1)
        self.assertEqual(int(self._server_pub("old-ssh")["public_port"]), old_port)

        replacement = v24.set_remote_service_agent(
            self.agent, "new-ssh", destination="this-host", service="ssh",
            enabled=True, oneshot=True, root=self.agent_tmp, server_reachable=False,
        )
        self.assertEqual(replacement["view"]["status"], "DEGRADED")
        self.assertEqual(replacement["view"]["endpoint"], "Pending allocation")

        os.environ["DRLINK_MGMT_URL"] = self.base_url
        result = v24.synchronize_agent_remote_services(
            self.agent, root=self.agent_tmp, force_runtime=True,
        )
        self.assertIn(result["status"], {"SYNCHRONIZED", "DEGRADED"})
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='old-ssh'"
        ).fetchone())
        old = self._server_pub("old-ssh")
        self.assertTrue(old is None or int(old["released"]) == 1)
        new = self._server_pub("new-ssh")
        self.assertIsNotNone(new)
        self.assertEqual(int(new["released"]), 0)
        self.assertEqual(new["service_name"], "ssh")
        self.assertIsNotNone(new["public_port"])
        active = self.server.conn.execute(
            "SELECT COUNT(*) FROM published_services "
            "WHERE client_id=? AND name IN ('old-ssh','new-ssh') AND released=0",
            (MACHINE,),
        ).fetchone()[0]
        self.assertEqual(active, 1)

    def test_fixed_tcp_endpoint_pool_unchanged(self):
        created = self._create("fixed-svc", service="db-fixed")
        self.assertIsNotNone(created["view"]["endpoint_port"])
        pub = self._server_pub("fixed-svc")
        self.assertEqual(int(pub["released"] or 0), 0)
        self.assertEqual(int(pub["target_port"]), 1521)
        meta = self.server.conn.execute(
            "SELECT pool_class FROM remote_service_meta m "
            "JOIN published_services s ON s.id = m.service_id "
            "WHERE s.name = 'fixed-svc' AND s.released = 0"
        ).fetchone()
        self.assertEqual(meta["pool_class"], "fixed-tcp")

    def test_rejected_cross_pool_edit_preserves_enabled_publication(self):
        created = self._create('cross-pool')
        before = dict(self._server_pub('cross-pool'))
        with self.assertRaisesRegex(ControlPlaneError, 'cannot be changed'):
            self._create('cross-pool', service='db-fixed')
        row = self.agent.conn.execute(
            "SELECT enabled,service_object,endpoint_port FROM agent_remote_services WHERE name='cross-pool'"
        ).fetchone()
        self.assertEqual(int(row['enabled']), 1)
        self.assertEqual(row['service_object'], 'ssh')
        self.assertEqual(row['endpoint_port'], created['view']['endpoint_port'])
        self.assertEqual(dict(self._server_pub('cross-pool')), before)

    def test_offline_intent_survives_repeated_failed_runtime_synchronization(self):
        v24.set_remote_service_agent(
            self.agent, 'offline-recovery', destination='this-host', service='https',
            enabled=True, oneshot=True, root=self.agent_tmp, server_reachable=False,
        )
        with mock.patch('drlink_v24_runtime.apply_agent_runtime',
                        return_value={'ok': False, 'error': 'controlled runtime failure'}):
            for _ in range(2):
                result = v24.synchronize_agent_remote_services(
                    self.agent, root=self.agent_tmp, force_runtime=True)
                self.assertEqual(result['status'], 'DEGRADED')
                row = self.agent.conn.execute(
                    "SELECT enabled,service_object,delete_pending FROM agent_remote_services "
                    "WHERE name='offline-recovery'"
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(int(row['enabled']), 1)
                self.assertEqual(row['service_object'], 'https')
                self.assertEqual(int(row['delete_pending']), 0)

    def test_disabled_create_reserves_selected_pool_and_ownership(self):
        for service, pool in (("ssh", "normal"), ("db-fixed", "fixed-tcp")):
            with self.subTest(pool=pool):
                name = "disabled-" + pool
                created = v24.set_remote_service_agent(
                    self.agent, name, destination="this-host", service=service,
                    enabled=False, oneshot=True, root=self.agent_tmp,
                    server_reachable=True,
                )
                pub = self._server_pub(name)
                port = int(pub["public_port"])
                start, end = (6200, 6299) if pool == "fixed-tcp" else (6000, 6098)
                self.assertTrue(start <= port <= end, (pool, port))
                self.assertEqual(created["view"]["endpoint_port"], port)
                held = self.server.conn.execute(
                    "SELECT * FROM port_reservations WHERE public_port=? AND released=0",
                    (port,),
                ).fetchone()
                owner = self.server.conn.execute(
                    "SELECT id, client_id FROM published_services WHERE name=?", (name,),
                ).fetchone()
                self.assertEqual(held["client_id"], owner["client_id"])
                self.assertEqual(held["service_id"], owner["id"])
                self.assertEqual(held["service_name"], name)
                enabled = self._create(name, service=service)
                self.assertEqual(enabled["view"]["endpoint_port"], port)
                v24.unset_remote_service_agent(self.agent, name, root=self.agent_tmp,
                                               server_reachable=True)
                removed = self._server_pub(name)
                self.assertTrue(removed is None or int(removed["released"]) == 1)
                self.assertIsNone(self.server.conn.execute(
                    "SELECT 1 FROM port_reservations WHERE public_port=? AND released=0",
                    (port,),
                ).fetchone())


    def test_agent_does_not_apply_request_cancelled_after_delivery(self):
        # F-16: the Server marks cancel_requested on a delivered request; the
        # Agent must answer FAILED/CANCELLED and must not publish the service.
        queued = v24.queue_managed_remote_service(
            self.server, MACHINE, 'cancel-me', destination='this-host',
            service='https', enabled=True)
        response = mgmt.report_agent_lifecycle_on_server(root=self.agent_tmp)
        requests = response['remote_service_requests']
        self.assertEqual([r['id'] for r in requests], [queued['id']])
        cancelled = dict(requests[0], cancel_requested=True)
        result = v24.apply_managed_remote_service_requests(self.agent, [cancelled], root=self.agent_tmp)
        # The receipt also names the Server epoch of the delivery (O9, additive field).
        self.assertEqual([{k: v for k, v in r.items() if k != 'epoch'} for r in result['results']],
                         [{'id': queued['id'], 'status': 'FAILED', 'reason': 'CANCELLED'}])
        self.assertIsNone(self.agent.conn.execute(
            "SELECT 1 FROM agent_remote_services WHERE name='cancel-me'").fetchone())
        self.assertIsNone(self._server_pub('cancel-me'))
        row = self.server.conn.execute(
            "SELECT status,reason FROM managed_remote_service_requests WHERE id=?", (queued['id'],)).fetchone()
        self.assertEqual((row['status'], row['reason']), ('FAILED', 'CANCELLED'))


if __name__ == "__main__":
    unittest.main()
