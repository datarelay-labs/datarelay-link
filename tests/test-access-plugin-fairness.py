#!/usr/bin/env python3
"""One flooded Remote Service port must not take new connections away from the other ports.

Seen on an installed Server: a scanner opened connections to one published port faster than they were decided. All
512 callback slots filled with connections nobody waited for any more, every other port was refused or answered only
after its clients had given up, and it did not recover while the scan went on.
"""
from __future__ import annotations

import importlib.util
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
spec = importlib.util.spec_from_file_location("access_plugin_fairness", ROOT / "server/frp-access-plugin.py")
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)


class Decider:
    """Stands in for the policy read: records what each verified snapshot was asked."""

    def __init__(self, seconds=0.0):
        self.seconds, self.batches, self.go = seconds, [], threading.Event()
        self.go.set()

    def __call__(self, asked):
        self.batches.append([key for key, _addr in asked])
        self.go.wait(20)
        time.sleep(self.seconds)
        return {key: {"decision": "ALLOW", "source_ip": key[1]} for key, _addr in asked}, {}


class Callers:
    def __init__(self, queue):
        self.queue, self.answers, self.threads = queue, [], []

    def ask(self, proxy, source, count=1):
        def one():
            started = time.monotonic()
            try:
                self.queue.submit(proxy, source, source + ":1")
                result = "decided"
            except plugin.Overloaded:
                result = "refused"
            self.answers.append((proxy, source, result, time.monotonic() - started))
        for _ in range(count):
            thread = threading.Thread(target=one, daemon=True)
            thread.start()
            self.threads.append(thread)

    def wait_until_waiting(self, count):
        deadline = time.monotonic() + 10
        while self.queue._count != count and time.monotonic() < deadline:
            time.sleep(0.002)
        assert self.queue._count == count, (self.queue._count, count)

    def finish(self):
        for thread in self.threads:
            thread.join(30)
        return self.answers


def queue(decide, *, leaders=1, limit=384, deadline=5.0):
    return plugin.DecisionQueue(decide, leaders, limit, deadline)


class DecisionQueueTests(unittest.TestCase):
    def test_a_flooded_port_does_not_delay_another_one(self):
        decide = Decider(seconds=0.05)
        decide.go.clear()
        line = queue(decide)
        callers = Callers(line)
        callers.ask("flooded", "203.0.113.1")
        while not decide.batches:
            time.sleep(0.002)
        for host in range(200):  # a scan from many addresses: nothing can be shared
            callers.ask("flooded", "198.51.100.%d" % host)
        callers.wait_until_waiting(200)
        callers.ask("quiet", "192.0.2.7")
        callers.wait_until_waiting(201)
        decide.go.set()
        answers = callers.finish()
        self.assertIn(("quiet", "192.0.2.7"), decide.batches[1], "the quiet port must be in the very next decision")
        self.assertEqual({a[2] for a in answers}, {"decided"})

    def test_connections_that_wait_together_share_one_decision(self):
        decide = Decider()
        decide.go.clear()
        callers = Callers(queue(decide))
        callers.ask("p", "203.0.113.1")
        while not decide.batches:
            time.sleep(0.002)
        callers.ask("p", "203.0.113.1", 300)
        callers.wait_until_waiting(300)
        decide.go.set()
        self.assertEqual({a[2] for a in callers.finish()}, {"decided"})
        self.assertEqual(decide.batches, [[("p", "203.0.113.1")]] * 2,
                         "a decision that had already started must not answer connections that came later")

    def test_a_connection_is_refused_at_its_deadline_and_leaves_nothing_behind(self):
        decide = Decider()
        decide.go.clear()  # the control DB does not answer
        line = queue(decide, deadline=0.3)
        callers = Callers(line)
        callers.ask("p", "203.0.113.1")
        while not decide.batches:
            time.sleep(0.002)
        late = Callers(line)
        late.ask("p", "203.0.113.2", 50)
        answers = late.finish()
        self.assertEqual({a[2] for a in answers}, {"refused"})
        self.assertLess(max(a[3] for a in answers), 3.0)
        self.assertEqual((line._count, len(line._waiting)), (0, 0))
        decide.go.set()
        self.assertEqual(callers.finish()[0][2], "decided")
        self.assertEqual(line._leaders, 0)
        after = Callers(line)
        after.ask("p", "203.0.113.3")
        self.assertEqual(after.finish()[0][2], "decided", "the queue must work again after a stall")

    def test_a_crowded_line_loses_its_heaviest_source_first(self):
        decide = Decider()
        decide.go.clear()
        line = queue(decide, limit=20)
        first = Callers(line)
        first.ask("other", "203.0.113.9")
        while not decide.batches:
            time.sleep(0.002)
        heavy, light = Callers(line), Callers(line)
        heavy.ask("flooded", "198.51.100.1", 20)
        heavy.wait_until_waiting(20)
        heavy.ask("flooded", "198.51.100.1", 5)      # its own newcomers are the ones refused
        light.ask("flooded", "192.0.2.1")             # a different visitor of the same port
        light.ask("quiet", "192.0.2.2")               # and of another port
        time.sleep(0.3)
        decide.go.set()
        self.assertEqual({a[2] for a in light.finish()}, {"decided"})
        results = [a[2] for a in heavy.finish()]
        self.assertEqual((results.count("decided"), results.count("refused")), (18, 7))
        first.finish()

    def test_a_failed_decision_refuses_and_hands_over(self):
        calls = []

        def broken(asked):
            calls.append(asked)
            raise RuntimeError("no policy")
        line = queue(broken)
        self.assertEqual(line.submit("p", "203.0.113.1", "203.0.113.1:1")[0], None)
        self.assertEqual(line._leaders, 0)
        self.assertEqual(len(calls), 1)


class SharedSnapshotTests(unittest.TestCase):
    """The installed policy code with a real control DB."""

    def setUp(self):
        access = importlib.util.spec_from_file_location("access_fixture_fairness", ROOT / "tests/test-access-control.py")
        fixtures = importlib.util.module_from_spec(access)
        access.loader.exec_module(fixtures)
        self.fixture = fixtures.PolicyCacheFailClosedTests("test_concurrent_newuserconn_sqlite_isolation")
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        import drlink_control_plane
        self.CP, original = drlink_control_plane, drlink_control_plane.decision_integrity_check
        self.scans = []

        def counted(conn):
            self.scans.append(1)
            return original(conn)
        self.CP.decision_integrity_check = counted
        self.addCleanup(setattr, self.CP, "decision_integrity_check", original)
        self.proxy = self.fixture.RP.expected_proxy_name("alpha-host", self.fixture.mid, "ssh")
        policy = self.CP.ControlPlane(str(self.fixture.root))
        try:
            import drlink_v24
            drlink_v24.ensure_policy_mode(policy, "remote", "whitelist", oneshot=True)
        finally:
            policy.close()
        self.fixture.cache.reload(force=True)

    def _decide(self, sources):
        self.scans.clear()
        asked = [((self.proxy, s), s + ":4000") for s in sources]
        verdicts, _cfg = plugin._decide_together(self.fixture.cache, asked)
        return [verdicts[key] for key, _addr in asked]

    def test_one_verified_snapshot_gives_each_source_its_own_verdict(self):
        verdicts = self._decide(["198.51.100.9", "203.0.113.9", "203.0.113.10"])
        self.assertEqual([v["decision"] for v in verdicts], ["ALLOW", "DENY", "DENY"])
        self.assertEqual([v["source_ip"] for v in verdicts], ["198.51.100.9", "203.0.113.9", "203.0.113.10"])
        self.assertEqual(len(self.scans), 1)
        self.assertEqual(self.fixture.cache._reader_slots._value, self.fixture.plugin.ACCESS_DB_MAX_CONCURRENT)

    def test_a_snapshot_that_cannot_be_verified_allows_nobody(self):
        def corrupt(_conn):
            self.scans.append(1)
            raise self.CP.DatabaseCorruptError("simulated corruption")
        self.CP.decision_integrity_check = corrupt
        verdicts = self._decide(["198.51.100.9", "198.51.100.8", "203.0.113.9"])
        self.assertEqual({v["decision"] for v in verdicts}, {"DENY"})
        self.assertEqual(len(self.scans), 1, "a snapshot known to be unusable is not read again for each visitor")


if __name__ == "__main__":
    unittest.main()
