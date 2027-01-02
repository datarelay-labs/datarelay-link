#!/usr/bin/env python3
"""Native control adapter completion must publish only verified durable output."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_plane as cp
import product_fixtures  # noqa: E402,F401
from drlink_control_db import ControlPlaneError
from drlink_mcp_bridge import MCPBridge
from drlink_mcp_control import _dispatch


class AgentCompletionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="umcp-agent-completion-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        env = mock.patch.dict(os.environ, {
            "DRLINK_TEST_ROOT": self.root, "FRP_DEPLOY_TEST_ROOT": self.root,
            "DRLINK_MCP_JOB_SWEEP_SECONDS": "0",
        })
        env.start()
        self.addCleanup(env.stop)
        self.plane = cp.ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        self.owner = "fixture-agent-owner-00000001"
        self.other = "fixture-agent-other-00000002"
        self.tokens = {}
        for client in (self.owner, self.other):
            self.plane.upsert_client(client, label=client)
            self.tokens[client] = self.plane.issue_agent_credential(client, rotate=True)
            self.assertTrue(self.tokens[client])
        self.plane.set_ai_principal("completion-fixture", enabled=True)
        self.principal = self.plane.get_principal("completion-fixture")
        self.bridge = MCPBridge(root=self.root, plane=self.plane, auto_agents=False)
        self.addCleanup(self.bridge.close)

    def dispatch(self, op, client, body):
        return _dispatch(self.bridge, {"op":op, "bearer":self.tokens[client], "body":body})

    def claimed_job(self):
        job_id = self.plane.enqueue_ai_job(
            principal_id=self.principal["id"], endpoint_object_id="completion-fixture",
            client_id=self.owner, capability="host-info", arguments={}, patterns=[], timeout=30,
        )
        response = self.dispatch("agent_claim", self.owner, {"limit":4, "wait_ms":0})
        self.assertTrue(response.get("ok"))
        job = next(j for j in response["jobs"] if j["id"] == job_id)
        return job_id, job

    def complete(self, client, job_id, job, payload, **overrides):
        body = {"id":job_id, "claim_token":job["claim_token"],
                "attempt_id":job["attempt_id"], "result":payload}
        body.update(overrides)
        return self.dispatch("agent_complete", client, body)

    def await_output(self, job_id):
        return self.bridge._await_job_result(job_id, self.owner, "host-info", {}, [], 1)

    def test_rejected_completions_never_publish_or_replace_result(self):
        job_id, job = self.claimed_job()
        for client, overrides in (
            (self.other, {}),
            (self.owner, {"claim_token":"invalid-fixture-claim"}),
            (self.owner, {"attempt_id":"invalid-fixture-attempt"}),
        ):
            with self.subTest(client=client, fields=sorted(overrides)):
                response = self.complete(client, job_id, job, {"result":"ALLOW","fixture":"rejected"}, **overrides)
                self.assertEqual(response.get("kind"), "denied")
                self.assertEqual(self.plane.get_ai_job(job_id)["status"], "running")
                self.assertNotIn(job_id, self.bridge._job_results)
        valid = {"result":"ALLOW","fixture":"verified-owner-output"}
        self.assertTrue(self.complete(self.owner, job_id, job, valid).get("ok"))
        replay = self.complete(self.owner, job_id, job, {"result":"ALLOW","fixture":"replay"})
        self.assertEqual(replay.get("kind"), "denied")
        self.assertEqual(self.await_output(job_id), valid)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")

    def test_successful_completion_uses_verified_durable_spool(self):
        job_id, job = self.claimed_job()
        payload = {"result":"ALLOW","content_b64":"Zml4dHVyZQ=="}
        self.assertTrue(self.complete(self.owner, job_id, job, payload).get("ok"))
        self.assertNotIn(job_id, self.bridge._job_results)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "available")
        self.assertEqual(self.await_output(job_id), payload)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")
        self.assertFalse(self.plane._ai_job_spool_path(job_id).exists())
        # The existing contract allows the sanitized summary after consumption,
        # but never a second delivery of the full file contents.
        summary = self.plane.consume_ai_job_result(job_id)
        self.assertEqual(summary["result"], "ALLOW")
        self.assertNotIn("content_b64", summary)

    def test_verified_result_wait_does_not_need_unrelated_bridge_lock(self):
        import concurrent.futures
        job_id, job = self.claimed_job()
        payload = {"result":"ALLOW","fixture":"durable-result"}
        self.assertTrue(self.complete(self.owner, job_id, job, payload).get("ok"))
        def wait():
            with self.plane.request_scope():
                return self.await_output(job_id)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            with self.bridge._lock:
                pending = pool.submit(wait)
                self.assertEqual(pending.result(timeout=2), payload)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")

    def test_repeated_authentication_keeps_second_resolution_activity_without_duplicate_write(self):
        token = self.plane.rotate_ai_credential("completion-fixture")["token"]
        first = "2026-12-14T12:00:00Z"
        second = "2026-12-14T12:00:01Z"
        statements = []
        def updates():
            return [sql for sql in statements if sql.startswith("UPDATE ai_principals SET last_seen")]
        self.plane.conn.set_trace_callback(statements.append)
        try:
            with mock.patch.object(cp, "utc_now_iso", return_value=first):
                self.assertIsNotNone(self.plane.authenticate_principal(token))
                self.assertIsNotNone(self.plane.authenticate_principal(token))
                self.assertIsNone(self.plane.authenticate_principal("invalid-fixture-bearer"))
            self.assertEqual(len(updates()), 1)
            self.assertEqual(self.plane.get_principal("completion-fixture")["last_seen"], first)
            with mock.patch.object(cp, "utc_now_iso", return_value=second):
                self.assertIsNotNone(self.plane.authenticate_principal(token))
                self.assertIsNotNone(self.plane.authenticate_principal(token))
            self.assertEqual(len(updates()), 2)
            self.assertEqual(self.plane.get_principal("completion-fixture")["last_seen"], second)
            self.plane.set_ai_principal("completion-fixture", enabled=False)
            with mock.patch.object(cp, "utc_now_iso", return_value=second):
                self.assertIsNone(self.plane.authenticate_principal(token))
            self.assertEqual(len(updates()), 2)
        finally:
            self.plane.conn.set_trace_callback(None)

    def test_corrupt_spool_fails_closed(self):
        job_id, job = self.claimed_job()
        payload = {"result":"ALLOW","fixture":"verified"}
        self.assertTrue(self.complete(self.owner, job_id, job, payload).get("ok"))
        self.plane._ai_job_spool_path(job_id).write_text('{"result":"ALLOW","fixture":"changed!"}')
        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
            self.await_output(job_id)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "output_lost")

    def test_expired_spool_cannot_be_returned_from_memory(self):
        job_id, job = self.claimed_job()
        with mock.patch.object(cp, "AI_JOB_SPOOL_RESULT_MAX_BYTES", 32):
            payload = {"result":"ALLOW","fixture":"x"*128}
            self.assertTrue(self.complete(self.owner, job_id, job, payload).get("ok"))
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "output_too_large")
        self.assertNotIn(job_id, self.bridge._job_results)
        answer = self.await_output(job_id)
        self.assertEqual((answer["result"], answer["output"], answer["operation_result"]), ("ERROR", "output_too_large", "ALLOW"))
        self.assertNotIn("fixture", answer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
