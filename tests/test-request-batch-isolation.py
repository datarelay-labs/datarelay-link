#!/usr/bin/env python3
"""Requests that overlap keep their batches apart, so a later one can still time a job out.

Each request has its own database connection. When the batch marks were shared, the request
that ended last put back the mark of the other one, and from then on every request believed
it was inside a batch: no transaction was opened, and a job that ran out of time was
answered with an internal error until the service was restarted.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import threading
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

MACHINE = "b2" * 16
HOST = "overlap-host"
WAIT = 20


class RequestBatchIsolationTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-batch-isolation-")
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
        self.addCleanup(self.plane.close)
        ensure_ai_jobs_safety_schema(self.plane.conn)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE, label=HOST, hostname=HOST)
        self.plane.set_ai_principal("ops", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name='ops'")
        self.plane.commit_if_autonomous()
        v24.set_permission_object(self.plane, "full", permissions=["file-read"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane, "ops-overlap", mode="whitelist", source="ops", destination=HOST,
            permission="full", enabled=True, oneshot=True)
        self.patterns = [self.root + "/**"]
        ai_rule_fixtures.set_ai_policy_path_scopes(self.plane, "ops-overlap", self.patterns)
        self.bridge = MCPBridge(root=self.root, plane=self.plane, auto_agents=False)
        # The jobs exist before the requests overlap: creating one needs a sound plane.
        self.jobs = [self._running_job() for _ in range(3)]

    def _running_job(self):
        job_id = self.plane.enqueue_ai_job(
            principal_id=self.plane.get_principal("ops")["id"],
            endpoint_object_id="ep-overlap", client_id=MACHINE, capability="read_file",
            arguments={"path": self.root + "/marker"}, patterns=self.patterns, timeout=30)
        self.assertEqual(self.plane.claim_ai_jobs(MACHINE, limit=1)[0]["id"], job_id)
        return job_id

    def _threads(self, *targets):
        failures = []

        def guarded(target):
            try:
                with self.plane.request_scope():
                    target()
            except BaseException as exc:  # reported in the main thread
                failures.append(exc)

        threads = [threading.Thread(target=guarded, args=(target,)) for target in targets]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT * 2)
            self.assertFalse(thread.is_alive(), "a request did not end")
        if failures:
            raise failures[0]

    def _overlap(self, during=None):
        """Request one opens a batch, two opens its own, one ends, then two ends."""
        one_open, two_open, one_closed = (threading.Event() for _ in range(3))
        seen = {}

        def one():
            try:
                with self.plane.batch(transactional=False) as results:
                    results.append("one")
                    one_open.set()
                    self.assertTrue(two_open.wait(WAIT))
                    seen["one"] = list(results)
            finally:
                one_closed.set()

        def two():
            self.assertTrue(one_open.wait(WAIT))
            seen["two before"] = self.plane._batch_mode
            try:
                if during is not None:
                    during()
                with self.plane.batch(transactional=False) as results:
                    results.append("two")
                    two_open.set()
                    self.assertTrue(one_closed.wait(WAIT))
                    seen["two"] = list(results)
            finally:
                two_open.set()

        self._threads(one, two)
        return seen

    def _time_out(self, job_id):
        outcome = []
        self._threads(lambda: outcome.append(self.bridge._time_out_job(job_id)))
        return outcome[0]

    def test_a_job_still_times_out_after_two_requests_overlapped(self):
        self._overlap()
        for job_id in self.jobs[:2]:
            self.assertEqual(self._time_out(job_id).get("result"), "TIMEOUT")
            self.assertEqual(self.plane.get_ai_job(job_id)["status"], "timeout")
        self.assertFalse(self.plane._batch_mode)

    def test_a_job_times_out_while_another_request_is_inside_a_batch(self):
        outcome = []
        self._overlap(during=lambda: outcome.append(self.bridge._time_out_job(self.jobs[2])))
        self.assertEqual(outcome[0].get("result"), "TIMEOUT")
        self.assertEqual(self.plane.get_ai_job(self.jobs[2])["status"], "timeout")

    def test_results_and_marks_belong_to_the_request_that_made_them(self):
        seen = self._overlap()
        self.assertEqual(seen, {"one": ["one"], "two": ["two"], "two before": False})

    def test_a_single_write_is_committed_while_another_request_is_inside_a_batch(self):
        stored = []

        def write():
            self.plane.conn.execute("BEGIN IMMEDIATE")
            self.plane.conn.execute("UPDATE clients SET description='kept' WHERE id=?", (MACHINE,))
            self.plane.commit_if_autonomous()
            other = sqlite3.connect(str(self.plane.db_file))
            try:
                stored.append(other.execute(
                    "SELECT description FROM clients WHERE id=?", (MACHINE,)).fetchone()[0])
            finally:
                other.close()

        self._overlap(during=write)
        self.assertEqual(stored, ["kept"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
