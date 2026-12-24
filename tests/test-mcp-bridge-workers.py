#!/usr/bin/env python3
"""Regression tests for shared MCP runtime helpers retained by the local adapter.

The historical Python public listener/worker scenarios were retired after the Rust
Native MCP service became the sole public endpoint. These tests retain Control Plane
job ownership, socket isolation, policy limits and token-rotation coverage.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_bridge as bridge_mod  # noqa: E402
import drlink_mcp_full_control as full  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class SharedRateLimiterTests(unittest.TestCase):
    def test_workers_share_one_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rate.sqlite")
            workers = [bridge_mod.SharedRateLimiter(path) for _ in range(3)]
            outcomes = []
            for index in range(40):
                outcomes.append(workers[index % 3].limited("post:src", limit=30, window_s=60))
            self.assertEqual(outcomes.count(False), 30, "exactly the first 30 hits are within the limit")
            self.assertTrue(all(outcomes[30:]))
            # another source has its own budget
            self.assertFalse(workers[0].limited("post:other", limit=30, window_s=60))

    def test_workers_opening_a_new_file_at_once_all_start(self):
        # Workers start together and open the new shared file at the same moment. Switching it to
        # WAL raced: about one open in eight failed with "database is locked", the worker died at
        # startup and the supervisor restarted it a second later (seen as 3 != 4 children).
        import multiprocessing

        ctx = multiprocessing.get_context("fork")

        def opener(path, barrier, out):
            barrier.wait()
            try:
                bridge_mod.SharedRateLimiter(path)
                out.put("")
            except Exception as exc:  # noqa: BLE001 - report every failure to the parent
                out.put("%s: %s" % (type(exc).__name__, exc))

        failures = []
        for _ in range(15):
            with tempfile.TemporaryDirectory() as directory:
                path = os.path.join(directory, "rate.sqlite")
                barrier, out = ctx.Barrier(6), ctx.Queue()
                procs = [ctx.Process(target=opener, args=(path, barrier, out)) for _ in range(6)]
                for proc in procs:
                    proc.start()
                failures += [r for r in (out.get(timeout=30) for _ in procs) if r]
                for proc in procs:
                    proc.join(timeout=30)
        self.assertEqual(failures, [])

    def test_window_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            limiter = bridge_mod.SharedRateLimiter(os.path.join(directory, "rate.sqlite"))
            self.assertFalse(limiter.limited("k", limit=1, window_s=1, now=1000.0))
            self.assertTrue(limiter.limited("k", limit=1, window_s=1, now=1000.5))
            self.assertFalse(limiter.limited("k", limit=1, window_s=1, now=1001.5))

    def test_concurrent_hits_never_exceed_the_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "rate.sqlite")
            allowed = []
            guard = threading.Lock()

            def hammer():
                limiter = bridge_mod.SharedRateLimiter(path)
                for _ in range(20):
                    if not limiter.limited("burst", limit=50, window_s=60):
                        with guard:
                            allowed.append(1)

            threads = [threading.Thread(target=hammer) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            self.assertEqual(len(allowed), 50)


class FullControlOverSocketTests(unittest.TestCase):
    def setUp(self):
        import pwd

        account = pwd.getpwuid(os.geteuid())
        self.dir = tempfile.mkdtemp(prefix="drlink-fc-test-")
        os.chmod(self.dir, 0o700)
        self.work = Path(tempfile.mkdtemp(prefix="drlink-fc-work-")).resolve()
        self.flags = mock.patch.dict(os.environ, {
            "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
            "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED": "1",
            "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "1",
            "DRLINK_MCP_SERVER_EXEC_USER": account.pw_name,
            "DRLINK_MCP_SERVER_ALLOWED_ROOTS": str(self.work),
            "DRLINK_MCP_SERVER_ADMIN_ENABLED": "1" if os.geteuid() == 0 else "0",
        })
        self.flags.start()
        self.runtime = full.FullControlRuntime()
        self.path = os.path.join(self.dir, "fullcontrol.sock")
        self.server = full.serve_full_control(self.path, self.runtime)
        self.patterns = [str(self.work) + "/**"]
        self.owner = "ai-owner-1"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.runtime.close()
        self.flags.stop()
        import shutil

        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.work, ignore_errors=True)

    def test_socket_is_private(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_job_started_through_one_worker_is_polled_and_stopped_through_another(self):
        worker_a = full.RemoteFullControlRuntime(self.path)
        worker_b = full.RemoteFullControlRuntime(self.path)
        started = worker_a.start(self.owner, {"cwd": str(self.work), "argv": ["sleep", "30"], "wait_ms": 0}, self.patterns)
        job = started["job_id"]
        self.assertEqual(started["state"], "running")
        self.assertEqual(worker_b.context(self.owner, job), str(self.work))
        polled = worker_b.poll(self.owner, job, wait_ms=0)
        self.assertEqual(polled["job_id"], job)
        stopped = worker_b.stop(self.owner, job)
        self.assertEqual(stopped["state"], "completed")

    def test_input_and_output_round_trip(self):
        worker_a = full.RemoteFullControlRuntime(self.path)
        worker_b = full.RemoteFullControlRuntime(self.path)
        started = worker_a.start(self.owner, {"cwd": str(self.work), "argv": ["cat"], "wait_ms": 0}, self.patterns)
        job = started["job_id"]
        sent = worker_b.send(self.owner, job, "hello\n", eof=True)
        self.assertTrue(sent["input_closed"])
        done = worker_a.poll(self.owner, job, wait_ms=3000)
        self.assertEqual(done["state"], "completed")
        self.assertIn("hello", json.dumps(done["stdout"]))

    def test_ownership_and_denials_cross_the_socket_unchanged(self):
        worker = full.RemoteFullControlRuntime(self.path)
        job = worker.start(self.owner, {"cwd": str(self.work), "argv": ["sleep", "30"], "wait_ms": 0}, self.patterns)["job_id"]
        try:
            with self.assertRaises(full.FullControlDenied):
                worker.poll("someone-else", job)
            with self.assertRaises(full.FullControlDenied):
                worker.start(self.owner, {"cwd": "/", "argv": ["true"]}, self.patterns)
            with self.assertRaises(full.FullControlDenied):
                worker.start("", {"cwd": str(self.work), "argv": ["true"]}, self.patterns)
        finally:
            worker.stop(self.owner, job)

    def test_the_bridge_uses_the_shared_runtime_only_when_workers_run(self):
        bridge = bridge_mod.MCPBridge(root=self.dir, plane=mock.MagicMock())
        with mock.patch.dict(os.environ, {"DRLINK_MCP_FULLCONTROL_SOCKET": self.path}):
            shared = bridge._full_control_runtime(full)
            self.assertIsInstance(shared, full.RemoteFullControlRuntime)
            self.assertIs(bridge._full_control_runtime(full), shared)
        env = dict(os.environ)
        env.pop("DRLINK_MCP_FULLCONTROL_SOCKET", None)
        with mock.patch.dict(os.environ, env, clear=True):
            local = bridge._full_control_runtime(full)
            self.assertIsInstance(local, full.FullControlRuntime)
            self.assertIs(bridge._full_control_runtime(full), local)
            local.close()

    def test_an_unreachable_runtime_fails_closed(self):
        missing = full.RemoteFullControlRuntime(os.path.join(self.dir, "absent.sock"))
        with self.assertRaises(full.FullControlDenied):
            missing.poll(self.owner, "sj_none")


class OAuthRefreshTokenRaceTests(unittest.TestCase):
    """Two requests redeeming one refresh token at once must not both succeed."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-oauth-race-")
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        self.plane = ControlPlane(self.tmp)
        self.plane.set_ai_principal("race-id", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = 'race-id'"
        )
        self.plane.conn.commit()
        self.principal_id = self.plane.get_principal("race-id")["id"]

    def tearDown(self):
        self.plane.close()
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def issue_refresh(self):
        issued = self.plane.issue_oauth_access_token(
            principal_id=self.principal_id,
            client_id="race-client",
            resource="https://example.invalid/mcp",
            include_refresh=True,
            scope="drlink.ai offline_access",
        )
        return issued["refresh_token"]

    def test_sequential_reuse_is_refused(self):
        refresh = self.issue_refresh()
        first = self.plane.exchange_refresh_token(
            refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
        self.assertIsNotNone(first)
        again = self.plane.exchange_refresh_token(
            refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
        self.assertIsNone(again)

    def test_statements_run_on_the_oldest_supported_sqlite(self):
        # Enterprise Linux 8 has SQLite 3.26 and 9 has 3.34; there a sign-in must not
        # end in a syntax error. RETURNING needs 3.35, UPDATE ... FROM needs 3.33.
        source = "".join(Path(ROOT, "lib", name).read_text(encoding="utf-8") for name in (
            "drlink_control_plane.py", "drlink_control_db.py", "drlink_mcp_bridge.py", "drlink_mcp_control.py"))
        self.assertNotRegex(source, r'"[^"\n]*\bRETURNING [a-z_]')

    def test_concurrent_redemption_succeeds_exactly_once(self):
        refresh = self.issue_refresh()
        results = []
        guard = threading.Lock()
        barrier = threading.Barrier(4)

        def widen_the_window(statement):
            # The statement that follows the validating SELECT starts here; holding it back
            # lets every racing request finish its SELECT first, which is the interleaving
            # that two processes can produce at any time.
            if statement.lstrip().startswith(("BEGIN IMMEDIATE", "UPDATE ai_oauth_tokens SET revoked_at")):
                time.sleep(0.3)

        def redeem():
            with self.plane.request_scope():
                connection = self.plane.conn
                connection.set_trace_callback(widen_the_window)
                try:
                    barrier.wait(timeout=10)
                    outcome = self.plane.exchange_refresh_token(
                        refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
                finally:
                    connection.set_trace_callback(None)
            with guard:
                results.append(outcome)

        threads = [threading.Thread(target=redeem) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(results), 4)
        self.assertEqual(sum(1 for item in results if item is not None), 1, "refresh token redeemed more than once")




if __name__ == "__main__":
    unittest.main()
