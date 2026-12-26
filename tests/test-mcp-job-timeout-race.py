#!/usr/bin/env python3
"""A job that finishes as the Server stops waiting keeps its own outcome."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ensure_ai_jobs_safety_schema  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_mcp_bridge import MCPBridge  # noqa: E402
import ai_rule_fixtures  # noqa: E402
import drlink_v24 as v24  # noqa: E402

MACHINE = "a1" * 16
HOST = "race-host"


class JobTimeoutRaceTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-job-race-")
        self.addCleanup(shutil.rmtree, self.root, True)
        env = mock.patch.dict(os.environ, {
            "DRLINK_TEST_ROOT": self.root,
            "FRP_DEPLOY_TEST_ROOT": self.root,
            "DRLINK_CONFIRM": "yes",
        })
        env.start()
        self.addCleanup(env.stop)
        for key in ("DRLINK_AI_TEST_LOCAL_EXEC", "DRLINK_AI_TEST_LOCAL_AGENTS", "DRLINK_AI_LOCAL_EXEC"):
            os.environ.pop(key, None)
        Path(self.root, "etc/drlink").mkdir(parents=True)
        Path(self.root, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.root)
        ensure_ai_jobs_safety_schema(self.plane.conn)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE, label=HOST, hostname=HOST)
        self.plane.set_ai_principal("ops", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        self.plane.commit_if_autonomous()
        v24.set_permission_object(self.plane, "full", permissions=["file-read"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane, "ops-race", mode="whitelist", source="ops", destination=HOST,
            permission="full", enabled=True, oneshot=True)
        self.patterns = [self.root + "/**"]
        ai_rule_fixtures.set_ai_policy_path_scopes(self.plane, "ops-race", self.patterns)
        self.arguments = {"path": self.root + "/marker"}
        self.bridge = MCPBridge(root=self.root, plane=self.plane, auto_agents=False)
        # An in-process agent entry selects the short wait (timeout + 2s).
        self.bridge._agents[MACHINE] = object()

    def _claimed_job(self):
        job_id = self.plane.enqueue_ai_job(
            principal_id=self.plane.get_principal("ops")["id"],
            endpoint_object_id="ep-race", client_id=MACHINE, capability="read_file",
            arguments=self.arguments, patterns=self.patterns, timeout=30)
        claimed = self.plane.claim_ai_jobs(MACHINE, limit=1)[0]
        self.assertEqual(claimed["id"], job_id)
        return job_id, claimed

    def _await(self, job_id, finish_first):
        """Run the wait, letting `finish_first` win the race against expiry."""
        terminalize = self.plane.terminalize_ai_job
        calls = []

        def late(target, status="timeout"):
            calls.append(target)
            finish_first(terminalize)
            return terminalize(target, status)

        with mock.patch.object(self.plane, "terminalize_ai_job", side_effect=late):
            outcome = self.bridge._await_job_result(
                job_id, MACHINE, "read_file", self.arguments, self.patterns, 0)
        self.assertEqual(calls, [job_id])
        return outcome

    def test_completion_that_beats_expiry_returns_the_result(self):
        job_id, claimed = self._claimed_job()

        def complete(_terminalize):
            self.plane.complete_ai_job(
                job_id, MACHINE, {"result": "ALLOW", "content": "finished-in-time"},
                claim_token=claimed.get("claim_token"), attempt_id=claimed.get("attempt_id"))

        outcome = self._await(job_id, complete)
        self.assertEqual(outcome.get("content"), "finished-in-time", outcome)

    def test_cancellation_that_beats_expiry_is_reported(self):
        job_id, _claimed = self._claimed_job()
        outcome = self._await(job_id, lambda terminalize: terminalize(job_id, "cancelled"))
        self.assertEqual(outcome.get("result"), "CANCELLED", outcome)

    def test_unfinished_job_still_times_out(self):
        job_id, _claimed = self._claimed_job()
        outcome = self._await(job_id, lambda _terminalize: None)
        self.assertEqual(outcome.get("result"), "TIMEOUT", outcome)
        self.assertEqual(self.plane.get_ai_job(job_id)["status"], "timeout")


if __name__ == "__main__":
    unittest.main(verbosity=2)
