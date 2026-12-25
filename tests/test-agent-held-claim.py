#!/usr/bin/env python3
"""AUD-21 step 2d: the Agent claim loop uses a held claim without changing defaults.

* ``AgentLoop`` keeps ``wait_ms`` 0 by default, so existing callers and tests
  send the same request as before.
* With ``wait_ms`` the request carries it and its timeout sits above the hold.
* After an empty claim the loop asks again at once only when the Server really
  held the claim; a fast empty answer (older Server, parked-claim cap) falls back
  to the idle poll so the Agent never spins.
* The production entry point opts in.

No network, service or credential is touched.
"""
from __future__ import annotations

import shutil
import subprocess
import itertools
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_ai_agent as agent  # noqa: E402


class _Stop:
    """Stop event that records waits and stops the loop after ``rounds`` waits."""

    def __init__(self, rounds):
        self.rounds = rounds
        self.waits = []

    def is_set(self):
        return len(self.waits) >= self.rounds

    def wait(self, delay):
        self.waits.append(delay)
        return self.is_set()

    def set(self):
        self.rounds = 0


class UnapprovedAgentTests(unittest.TestCase):
    """Most Agents never get an execution approval: they have nothing to claim."""

    def rounds(self, approvals, seconds=2.0, fail=()):
        """One claim attempt per approval, ``seconds`` apart; what the Server was told."""
        import drlink_mgmt_sync as mgmt
        import drlink_v24_runtime as runtime

        told, clock = [], [1000.0]

        def claim(**kw):
            told.append((round(clock[0] - 1000), kw["execution"]["profile"]))
            if len(told) in fail:
                raise OSError("Server is away")
            state = "not_ready" if kw["execution"]["profile"] is None else "file_ready"
            return {"execution": {"version": 1, "state": state}, "jobs": []}

        loop = agent.AgentLoop("http://x", "tok", agent_root="/nonexistent", wait_ms=25000)
        with mock.patch.object(runtime, "load_client_state", return_value={"execution_identity": None}), \
             mock.patch.object(runtime, "load_approved_agent_execution", side_effect=list(approvals)), \
             mock.patch.object(mgmt, "claim_ai_jobs_on_server", side_effect=claim), \
             mock.patch.object(agent.time, "monotonic", side_effect=lambda: clock[0]):
            for _ in approvals:
                try:
                    self.assertEqual(loop._claim(), [])
                except OSError:
                    pass
                clock[0] += seconds
        return told

    def test_server_is_told_once_a_minute_not_every_two_seconds(self):
        self.assertEqual([at for at, _ in self.rounds([None] * 61)], [0, 60, 120])

    def test_a_change_of_the_approval_is_told_at_once(self):
        given = {"accounts": []}
        self.assertEqual(self.rounds([None, None, given, None, None]),
                         [(0, None), (4, given), (6, None)])

    def test_a_report_that_failed_is_repeated(self):
        self.assertEqual([at for at, _ in self.rounds([None] * 5, fail=(1, 2))], [0, 2, 4])


class AgentHeldClaimTests(unittest.TestCase):
    def test_default_request_is_unchanged(self):
        loop = agent.AgentLoop("http://x", "tok")
        self.assertEqual(loop.wait_ms, 0)
        with mock.patch.object(agent, "_agent_post", return_value={"jobs": []}) as post:
            self.assertEqual(loop._claim(), [])
        args, kwargs = post.call_args
        self.assertEqual(args[2], {"limit": 4})
        self.assertEqual(kwargs.get("timeout", 10), 10)

    def test_wait_request_carries_wait_ms_and_a_longer_timeout(self):
        loop = agent.AgentLoop("http://x", "tok", wait_ms=25000)
        with mock.patch.object(agent, "_agent_post", return_value={"jobs": []}) as post:
            loop._claim()
        args, kwargs = post.call_args
        self.assertEqual(args[2], {"limit": 4, "wait_ms": 25000})
        self.assertGreater(kwargs["timeout"], 25.0 + 5.0)

    def test_wait_ms_is_clamped(self):
        self.assertEqual(agent.AgentLoop("http://x", "t", wait_ms=10 ** 9).wait_ms, 25000)
        self.assertEqual(agent.AgentLoop("http://x", "t", wait_ms=-3).wait_ms, 0)

    def test_management_path_passes_wait_ms(self):
        import drlink_mgmt_sync as mgmt

        loop = agent.AgentLoop(agent_root="/nonexistent", wait_ms=25000)
        with mock.patch.object(mgmt, "claim_ai_jobs_on_server", return_value={"jobs": []}) as claim:
            loop._claim()
        self.assertEqual(claim.call_args.kwargs.get("wait_ms"), 25000)

    def test_library_default_can_be_switched_by_the_module_constant(self):
        with mock.patch.object(agent, "DEFAULT_CLAIM_WAIT_MS", 3000):
            self.assertEqual(agent.AgentLoop("http://x", "t").wait_ms, 3000)

    def test_next_delay_rules(self):
        held = agent.AgentLoop("http://x", "t", wait_ms=25000)
        plain = agent.AgentLoop("http://x", "t")
        # After a batch of jobs a held claim needs no pause; a plain poll keeps its short one.
        self.assertEqual(held._next_delay(1, False, 0.01), 0.0)
        self.assertEqual(plain._next_delay(1, False, 0.01), agent.AI_AGENT_BUSY_POLL_SECONDS)
        # The Server held the claim for (nearly) the whole wait: ask again at once.
        self.assertEqual(held._next_delay(0, False, 24.9), 0.0)
        # A fast empty answer is not a hold: do not spin.
        self.assertEqual(held._next_delay(0, False, 0.02), agent.AI_AGENT_IDLE_POLL_SECONDS)
        # A failed claim backs off even if it took long (timeout).
        self.assertEqual(held._next_delay(0, True, 30.0), agent.AI_AGENT_IDLE_POLL_SECONDS)
        # Without a hold the old idle poll applies.
        self.assertEqual(plain._next_delay(0, False, 0.02), agent.AI_AGENT_IDLE_POLL_SECONDS)

    def test_a_busy_server_is_asked_again_soon_and_later_each_time(self):
        import drlink_mgmt_sync as mgmt
        stop = _Stop(rounds=8)
        loop = agent.AgentLoop("http://x", "tok", stop_event=stop, wait_ms=25000)
        with mock.patch.object(loop, "run_once", side_effect=mgmt.MgmtUnavailableError("busy")):
            loop.run()
        first, idle = agent.AI_AGENT_REFUSED_FIRST_SECONDS, agent.AI_AGENT_IDLE_POLL_SECONDS
        for turn, waited in enumerate(stop.waits):
            longest = min(idle, first * 2 ** turn)
            self.assertGreaterEqual(waited, longest / 2)
            self.assertLessEqual(waited, longest)
        self.assertLessEqual(sum(stop.waits[:3]), 0.7)

    def test_agents_refused_together_do_not_return_together(self):
        import drlink_mgmt_sync as mgmt
        waits = set()
        for _ in range(20):
            stop = _Stop(rounds=1)
            loop = agent.AgentLoop("http://x", "tok", stop_event=stop, wait_ms=25000)
            with mock.patch.object(loop, "run_once", side_effect=mgmt.MgmtUnavailableError("busy")):
                loop.run()
            waits.update(stop.waits)
        self.assertGreater(len(waits), 10)

    def test_a_claim_that_was_served_ends_the_short_pauses(self):
        import drlink_mgmt_sync as mgmt
        busy = mgmt.MgmtUnavailableError("busy")
        stop = _Stop(rounds=5)
        loop = agent.AgentLoop("http://x", "tok", stop_event=stop, wait_ms=25000)
        with mock.patch.object(loop, "run_once", side_effect=[busy, busy, 0, busy, RuntimeError("lost"), 0]):
            loop.run()
        first, idle = agent.AI_AGENT_REFUSED_FIRST_SECONDS, agent.AI_AGENT_IDLE_POLL_SECONDS
        self.assertEqual(stop.waits[2], idle)
        self.assertLessEqual(stop.waits[3], first)
        self.assertEqual(stop.waits[4], idle)

    def test_a_connection_closed_without_an_answer_counts_as_busy(self):
        """A Server at its connection limit closes the next connection; the claim must not wait for seconds."""
        import socket
        import threading
        import drlink_mgmt_sync as mgmt
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(4)

            def close_all():
                while True:
                    try:
                        server.accept()[0].close()
                    except OSError:
                        return
            threading.Thread(target=close_all, daemon=True).start()
            url = "http://127.0.0.1:%d/v1/ai-jobs/claim" % server.getsockname()[1]
            with mock.patch.object(mgmt, "_sign_request_headers", return_value={}), \
                    mock.patch.object(mgmt, "_customer_proxy_for_management", return_value=None):
                with self.assertRaises(mgmt.MgmtAmbiguousWriteError) as closed:
                    mgmt._request_json("POST", url, {"limit": 1})
            server.shutdown(socket.SHUT_RDWR)
        self.assertTrue(agent.AgentLoop._refused_as_busy(closed.exception))
        # An answer that arrived and is wrong is no overload.
        self.assertFalse(agent.AgentLoop._refused_as_busy(mgmt.MgmtAmbiguousWriteError("not authenticated")))
        self.assertFalse(agent.AgentLoop._refused_as_busy(mgmt.MgmtAuthError("rejected")))

    def test_run_never_spins_on_fast_empty_claims(self):
        stop = _Stop(rounds=3)
        loop = agent.AgentLoop("http://x", "tok", stop_event=stop, wait_ms=25000)
        with mock.patch.object(agent, "_agent_post", return_value={"jobs": []}):
            loop.run()
        self.assertEqual(stop.waits, [agent.AI_AGENT_IDLE_POLL_SECONDS] * 3)

    def test_run_asks_again_at_once_after_a_full_hold(self):
        stop = _Stop(rounds=2)
        loop = agent.AgentLoop("http://x", "tok", stop_event=stop, wait_ms=25000)
        # Later monotonic() reads (shutdown join deadline) must not exhaust the script.
        clock = itertools.chain([0.0, 25.0, 25.0, 50.0, 50.0, 75.0], itertools.repeat(75.0))
        with mock.patch.object(agent, "_agent_post", return_value={"jobs": []}), \
                mock.patch.object(agent.time, "monotonic", side_effect=lambda: next(clock)):
            # Two full holds: no waiting between claims, so the stop stub is
            # only consulted through is_set(); stop it after two claims.
            calls = {"n": 0}
            original = loop.run_once

            def counted():
                calls["n"] += 1
                if calls["n"] >= 2:
                    stop.rounds = 0
                    stop.waits.append(None)
                return original()

            loop.run_once = counted
            loop.run()
        self.assertGreaterEqual(calls["n"], 2)
        self.assertNotIn(agent.AI_AGENT_IDLE_POLL_SECONDS, stop.waits)

    def test_production_entry_point_opts_in(self):
        self.assertEqual(agent.AI_AGENT_CLAIM_WAIT_MS, 25000)
        created = []

        class Spy:
            def __init__(self, *a, **k):
                created.append(k)

            def run(self):
                return None

        with mock.patch.object(agent, "AgentLoop", Spy), \
                mock.patch.dict(agent.os.environ, {"DRLINK_AI_AGENT_TOKEN": ""}, clear=False):
            agent.main(["--agent-root", "/nonexistent", "--token-file", "/nonexistent/token"])
        self.assertEqual(created[0].get("wait_ms"), 25000)


class ClientBundleIsolationTests(unittest.TestCase):
    SERVER_ONLY = ("drlink_db_watch.py", "frp_bounded_server.py")

    def test_agent_modules_import_without_the_server_only_helpers(self):
        """The client bundle carries drlink_control_plane but not the held-claim helpers."""
        tmp = Path(tempfile.mkdtemp(prefix="drlink-client-lib-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for src in (ROOT / "lib").glob("*.py"):
            if src.name not in self.SERVER_ONLY:
                shutil.copy(src, tmp / src.name)
        code = "import drlink_ai_agent, drlink_mgmt_sync, drlink_control_plane; print('IMPORT_OK')"
        proc = subprocess.run(
            [sys.executable, "-c", code], cwd=str(tmp), capture_output=True, text=True,
            env={"PYTHONPATH": str(tmp), "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertIn("IMPORT_OK", proc.stdout, proc.stderr[-800:])

    def test_server_packaging_lists_carry_the_new_module(self):
        for rel, needle in (
            ("scripts/build-bundles.py", "'lib/drlink_db_watch.py'"),
            ("lib/server-project-files.manifest", "usr/local/lib/drlink/drlink_db_watch.py"),
            ("install-server.sh", "lib/drlink_db_watch.py"),
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(needle, text, "%s must list drlink_db_watch.py" % rel)


if __name__ == "__main__":
    unittest.main(verbosity=2)
