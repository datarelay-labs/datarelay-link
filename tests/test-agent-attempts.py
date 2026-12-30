#!/usr/bin/env python3
"""Agent attempts: one lost answer ends no running job, and one command holds up no other."""
from __future__ import annotations

import contextlib
import io
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_ai_agent as agent  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402

JOB = {"id": "job", "attempt_id": "attempt", "claim_token": "token"}


class Renewal(unittest.TestCase):
    def setUp(self):
        self.lease = agent._RunningExecutionLease("/", JOB, {"a": 1}, {})
        self.asked, self.answers = [], []
        patch = mock.patch.object(mgmt, "renew_uei_running_job_on_server", self.server)
        patch.start()
        self.addCleanup(patch.stop)

    def server(self, *, root, request):
        self.asked.append(request["sequence"])
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return {"state": answer, "ttl_ms": 1000}

    def test_no_answer_is_asked_again_while_the_last_one_holds(self):
        self.answers = ["active", mgmt.MgmtNoAnswerError("closed"), mgmt.MgmtUnavailableError("busy"), "active"]
        self.lease.renew()
        held = self.lease.deadline
        for _ in range(2):
            self.lease.renew()
            self.assertTrue(self.lease.valid())
            self.assertEqual(self.lease.deadline, held, "no answer adds no time")
            self.assertLess(self.lease.next_check, held)
        self.lease.renew()
        self.assertEqual(self.asked, [1, 2, 2, 2])
        self.assertGreater(self.lease.deadline, held)

    def test_authority_ends_without_an_answer_in_time(self):
        self.answers = ["active", mgmt.MgmtNoAnswerError("closed")]
        self.lease.renew()
        self.lease.deadline = time.monotonic() + .05
        with mock.patch.object(mgmt, "renew_uei_running_job_on_server",
                               side_effect=lambda **_: time.sleep(.1) or (_ for _ in ()).throw(mgmt.MgmtNoAnswerError("late"))):
            with self.assertRaises(mgmt.MgmtNoAnswerError):
                self.lease.renew()
        self.assertFalse(self.lease.valid())

    def test_the_first_answer_and_every_refusal_count(self):
        for answers in (["revoked"], [mgmt.MgmtNoAnswerError("closed")], ["active", mgmt.MgmtSyncError("refused")], ["active", "revoked"]):
            with self.subTest(answers=answers):
                self.setUp()
                self.answers = list(answers)
                with self.assertRaises(Exception):
                    for _ in answers:
                        self.lease.renew()
                self.assertFalse(self.lease.valid())


class ServerRestart(unittest.TestCase):
    """The frontend goes on answering while the services behind it restart. Its 502 is not a decision of the Server."""

    def renew(self, code, body):
        url = "https://server.test"
        lease = agent._RunningExecutionLease("/", JOB, {"a": 1}, {})
        with mock.patch.object(mgmt, "renew_uei_running_job_on_server", return_value={"state": "active", "ttl_ms": 5000}):
            lease.renew()
        failure = urllib.error.HTTPError(url, code, "gateway", {}, io.BytesIO(body))
        with mock.patch.object(mgmt, "resolve_mgmt_base_url", return_value=url), \
             mock.patch.object(mgmt, "_load_response_mac", return_value="a" * 64), \
             mock.patch.object(mgmt, "_sign_request_headers", return_value={"X-Mgmt-Nonce": "n"}), \
             mock.patch.object(mgmt, "_customer_proxy_for_management", return_value=None), \
             mock.patch.object(mgmt, "_tls_context", return_value=None), \
             mock.patch.object(mgmt, "_management_opener") as opener:
            opener.return_value.open.side_effect = failure
            with contextlib.suppress(mgmt.MgmtSyncError):
                lease.renew()
            opener.return_value.open.assert_called_once()
        return lease

    def test_an_answer_of_the_frontend_alone_ends_no_running_job(self):
        for code in (502, 503, 504):
            with self.subTest(code=code):
                lease = self.renew(code, b"<html><h1>Bad Gateway</h1></html>")
                self.assertTrue(lease.valid())
                self.assertLess(lease.next_check, lease.deadline, "asked again while the last answer holds")
                self.assertEqual(lease.request["sequence"], 1, "the same renewal is asked again")

    def test_every_answer_of_the_server_itself_still_counts(self):
        for code, body in ((503, b'{"error": "no"}'), (403, b'{"error": "client is retired"}'), (400, b"{}"), (500, b"<html></html>")):
            with self.subTest(code=code):
                self.assertFalse(self.renew(code, body).valid())


class Concurrency(unittest.TestCase):
    def setUp(self):
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.done = []
        self.loop = agent.AgentLoop(agent_root="/", require_account_bound=True, concurrent=True)
        for name, function in (("_claim", lambda: [self.queue.pop(0)]), ("_execute_claim", self.work)):
            patch = mock.patch.object(self.loop, name, function)
            patch.start()
            self.addCleanup(patch.stop)
        self.queue = []

    def work(self, job):
        if job["id"].startswith("slow"):
            self.release.wait(10)
        self.done.append((job["id"], threading.current_thread() is threading.main_thread()))

    def run_jobs(self, *names):
        for name in names:
            grant = {"continuation": {}} if name.startswith("stop") else {}
            self.queue.append({"id": name, "execution": grant})
            self.loop.run_once()

    def wait_for(self, name):
        end = time.monotonic() + 5
        while name not in dict(self.done) and time.monotonic() < end:
            time.sleep(.01)
        self.assertIn(name, dict(self.done))

    def test_a_long_command_holds_up_nothing(self):
        self.run_jobs("slow", "read", "stop")
        self.wait_for("read")
        self.wait_for("stop")
        self.assertNotIn("slow", dict(self.done))
        self.release.set()
        self.wait_for("slow")

    def test_places_are_kept_for_stopping_a_job(self):
        ordinary = agent.SHORT_WORKERS - agent.SHORT_WORKERS_FOR_FOLLOW_UPS
        self.run_jobs(*("slow%d" % i for i in range(ordinary)), "read")
        self.run_jobs("stop")
        self.wait_for("stop")
        # The claim loop alone receives the next request to stop a job, so it never works itself.
        self.assertNotIn("read", dict(self.done))
        self.release.set()
        self.wait_for("read")
        self.assertNotIn(True, dict(self.done).values())

    def test_a_request_to_stop_passes_the_attempts_that_wait(self):
        self.run_jobs(*("slow%d" % i for i in range(agent.SHORT_WORKERS)), "read")
        with self.loop._short_lock:
            self.loop._short_waiting.append({"id": "stop", "execution": {"continuation": {}}})
            self.assertEqual(self.loop._next_short_attempt()["id"], "stop")
            self.assertIsNone(self.loop._next_short_attempt())
        self.release.set()
        self.wait_for("read")
        self.assertFalse(self.loop._short_waiting)

    def test_a_worker_is_used_again(self):
        for index in range(20):
            self.run_jobs("read%d" % index)
            self.wait_for("read%d" % index)
            time.sleep(.01)
        self.assertLessEqual(len(self.loop._short_workers), 2)
        with mock.patch.object(agent, "SHORT_WORKER_IDLE_SECONDS", .01):
            self.run_jobs("last")
            end = time.monotonic() + 7
            while self.loop._short_workers and time.monotonic() < end:
                time.sleep(.05)
        self.assertEqual((self.loop._short_workers, self.loop._short_idle), (set(), 0))
        self.run_jobs("after")
        self.wait_for("after")


if __name__ == "__main__":
    unittest.main()
