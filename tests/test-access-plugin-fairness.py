#!/usr/bin/env python3
"""One flooded Remote Service port must not take new connections away from the other ports.

Seen on an installed Server: a scanner opened connections to one published port faster than they were decided. All
512 callback slots filled with connections nobody waited for any more, every other port was refused or answered only
after its clients had given up, and it did not recover while the scan went on.
"""
from __future__ import annotations

import collections
import importlib.util
import json
import socket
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


def until(condition, seconds=10):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.002)
    assert condition(), "condition not reached"


class Decider:
    """Stands in for the policy read: records what each verified snapshot was asked."""

    def __init__(self, seconds=0.0):
        self.seconds, self.batches, self.go = seconds, [], threading.Event()
        self.go.set()

    def __call__(self, asked):
        self.batches.append([key for key, _addr in asked])
        self.go.wait(20)
        time.sleep(self.seconds)
        return {key: {"decision": plugin.RP.DECISION_ALLOW, "source_ip": key[1]} for key, _addr in asked}, {}


class QueueCase(unittest.TestCase):
    def line(self, decide, *, deciders=1, limit=384, deadline=5.0):
        self.decided, self.refused = [], []
        queue = plugin.DecisionQueue(
            decide, lambda answered, _cfg: self.decided.extend((t.request, v) for t, v in answered),
            deciders=deciders, limit=limit, deadline=deadline)
        self.addCleanup(queue.close)
        return queue

    def ask(self, queue, agent, proxy, source, count=1):
        for number in range(count):
            lost = queue.add(agent, proxy, source, source + ":1", (agent, proxy, source, number))
            if lost is not None:
                self.refused.append(lost)

    def held(self, **options):
        """A queue whose first decision is under way and does not end before ``decide.go``."""
        decide = Decider()
        decide.go.clear()
        queue = self.line(decide, **options)
        self.ask(queue, "first", "first", "203.0.113.1")
        until(lambda: decide.batches)
        return decide, queue


class DecisionQueueTests(QueueCase):
    def test_a_flooded_port_does_not_delay_another_one(self):
        decide, queue = self.held()
        for host in range(200):  # a scan from many addresses: nothing can be shared
            self.ask(queue, "a", "flooded", "198.51.100.%d" % host)
        self.ask(queue, "a", "quiet", "192.0.2.7")
        decide.go.set()
        until(lambda: len(self.decided) == 202)
        self.assertIn(("quiet", "192.0.2.7"), decide.batches[1], "the quiet port must be in the very next decision")
        self.assertEqual(self.refused, [])

    def test_an_agent_with_many_flooded_ports_does_not_delay_another_agent(self):
        decide, queue = self.held()
        for port in range(100):
            self.ask(queue, "busy", "busy-%d" % port, "198.51.100.1")
        self.ask(queue, "other", "other-ssh", "192.0.2.7")
        decide.go.set()
        until(lambda: len(self.decided) == 102)
        self.assertIn(("other-ssh", "192.0.2.7"), decide.batches[1][:2])

    def test_connections_that_wait_together_share_one_decision(self):
        decide, queue = self.held()
        self.ask(queue, "first", "first", "203.0.113.1", 300)
        decide.go.set()
        until(lambda: len(self.decided) == 301)
        self.assertEqual(decide.batches, [[("first", "203.0.113.1")]] * 2,
                         "a decision that had already started must not answer connections that came later")

    def test_a_connection_is_refused_at_its_deadline_and_leaves_nothing_behind(self):
        decide, queue = self.held(deadline=0.2)  # the control DB does not answer
        self.ask(queue, "a", "p", "203.0.113.2", 50)
        self.assertEqual(queue.expire(time.monotonic())[0], [])
        refused, following = queue.expire(time.monotonic() + 0.3)
        self.assertEqual((len(refused), following), (51, None), "also the one whose decision hangs")
        self.assertEqual((queue.waiting, len(queue._waiting.parts), len(queue._order)), (0, 0, 0))
        decide.go.set()
        self.ask(queue, "a", "p", "203.0.113.3")
        until(lambda: self.decided)
        self.assertEqual([r[2] for r, _v in self.decided], ["203.0.113.3"],
                         "a refused connection is not answered again and the queue works after a stall")

    def test_a_full_queue_takes_from_the_busiest_source(self):
        decide, queue = self.held(limit=20)
        self.ask(queue, "a", "flooded", "198.51.100.1", 25)
        self.assertEqual(len(self.refused), 5)
        self.ask(queue, "a", "flooded", "192.0.2.1")  # a different visitor of the same port
        self.ask(queue, "a", "quiet", "192.0.2.2")    # another port of the same Agent
        self.ask(queue, "b", "other", "192.0.2.3")    # another Agent
        self.assertEqual({r[2] for r in self.refused}, {"198.51.100.1"})
        self.assertEqual((len(self.refused), queue.waiting), (8, 20))
        decide.go.set()
        until(lambda: len(self.decided) == 21)
        self.assertLessEqual({"192.0.2.1", "192.0.2.2", "192.0.2.3"}, {r[2] for r, _v in self.decided})
        self.assertEqual((queue.waiting, len(queue._waiting.parts)), (0, 0))

    def test_a_failed_decision_refuses_and_the_next_one_works(self):
        def broken(asked):
            if asked[0][0][0] == "bad":
                raise RuntimeError("no policy")
            return {key: {"decision": "ALLOW"} for key, _addr in asked}, {}
        queue = self.line(broken)
        self.ask(queue, "a", "bad", "203.0.113.1")
        until(lambda: len(self.decided) == 1)
        self.ask(queue, "a", "good", "203.0.113.1")
        until(lambda: len(self.decided) == 2)
        self.assertEqual([v for _r, v in self.decided], [None, {"decision": "ALLOW"}])

    def test_a_hanging_decision_does_not_stop_the_others(self):
        decide = Decider()
        slow = threading.Event()

        def sometimes(asked):
            if asked[0][0][0] == "hangs":
                slow.wait(20)
            return decide(asked)
        self.addCleanup(slow.set)
        queue = self.line(sometimes, deciders=2)
        self.ask(queue, "a", "hangs", "203.0.113.1")
        until(lambda: queue._running)
        started = time.monotonic()
        self.ask(queue, "b", "p", "203.0.113.2")
        until(lambda: self.decided)
        self.assertGreater(time.monotonic() - started, 0.2, "two decisions side by side only slow each other down")
        self.assertEqual(self.decided[0][0][1], "p")


def callback(proxy, source, agent="run-1"):
    body = json.dumps({"op": "NewUserConn", "content": {
        "user": {"user": "", "run_id": agent}, "proxy_name": proxy, "remote_addr": source + ":4000"}}).encode()
    return (b"POST /access-auth?op=NewUserConn HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\n\r\n" % len(body)) + body


class CallbackServerTests(unittest.TestCase):
    """Real sockets against the production server; only the policy read is replaced."""

    def serve(self, decide, **attributes):
        original = plugin._decide_together
        plugin._decide_together = lambda _cache, asked: decide(asked)
        self.addCleanup(setattr, plugin, "_decide_together", original)
        logger = plugin.ACL.emit_conn_logs
        self.logged = []
        plugin.ACL.emit_conn_logs = lambda events, cfg=None: self.logged.extend(events)
        self.addCleanup(setattr, plugin.ACL, "emit_conn_logs", logger)
        cls = type("Server", (plugin.AccessServer,), attributes)
        server = cls(("127.0.0.1", 0), plugin.make_handler(None, "/access-auth"))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(3)
        self.addCleanup(stop)
        return server

    def open(self, server, data=b""):
        sock = socket.create_connection(server.server_address, timeout=10)
        self.addCleanup(sock.close)
        if data:
            sock.sendall(data)
        return sock

    @staticmethod
    def answer(sock):
        reply = b""
        while True:
            data = sock.recv(4096)
            if not data:
                break
            reply += data
        return json.loads(reply.partition(b"\r\n\r\n")[2]) if reply else None

    def test_a_flood_costs_no_threads_and_the_quiet_port_is_answered_in_time(self):
        server = self.serve(Decider(seconds=0.02))
        threads = threading.active_count()
        stop, flood = threading.Event(), collections.Counter()

        def scan():
            while not stop.is_set():
                batch = [socket.create_connection(server.server_address, timeout=10) for _ in range(50)]
                for sock in batch:
                    sock.sendall(callback("flooded", "198.51.100.1"))
                for sock in batch:
                    flood[self.answer(sock)["reject"]] += 1
                    sock.close()
        scanners = [threading.Thread(target=scan, daemon=True) for _ in range(4)]
        for scanner in scanners:
            scanner.start()
        times = []
        try:
            until(lambda: flood[False] > 100)
            for _ in range(20):
                started = time.monotonic()
                self.assertIs(self.answer(self.open(server, callback("quiet", "192.0.2.1", "run-2")))["reject"], False)
                times.append(time.monotonic() - started)
            self.assertLessEqual(threading.active_count(), threads + len(scanners))
        finally:
            stop.set()
            for scanner in scanners:
                scanner.join(20)
        self.assertLess(sorted(times)[len(times) // 2], 1.0)
        self.assertGreater(flood[False], 100)

    def test_connections_that_never_finish_their_request_hold_nobody_up_and_are_reclaimed(self):
        server = self.serve(Decider(), request_timeout=1.0, max_incomplete=40)
        silent = [self.open(server) for _ in range(30)]
        partial = [self.open(server, callback("p", "192.0.2.1")[:-5]) for _ in range(5)]
        self.assertIs(self.answer(self.open(server, callback("p", "192.0.2.1")))["reject"], False)
        self.assertEqual({self.answer(sock)["reject_reason"] for sock in partial}, {"malformed request"})
        self.assertEqual({self.answer(sock) for sock in silent}, {None})
        self.assertEqual(len(server._incomplete), 0)
        for _ in range(60):  # more than may be open unfinished: the oldest ones go
            self.open(server)
        until(lambda: 0 < len(server._incomplete) <= 40)
        self.assertIs(self.answer(self.open(server, callback("p", "192.0.2.1")))["reject"], False)

    def test_a_disk_that_hangs_holds_no_connection_up(self):
        server = self.serve(Decider())
        disk = threading.Event()
        self.addCleanup(disk.set)
        plugin.ACL.emit_conn_logs = lambda events, cfg=None: (disk.wait(20), self.logged.extend(events))
        started = time.monotonic()
        for n in range(5):
            self.assertIs(self.answer(self.open(server, callback("p", "192.0.2.%d" % n)))["reject"], False)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(self.logged, [])
        disk.set()
        until(lambda: len(self.logged) == 5)

    def test_a_request_in_pieces_is_one_request_and_a_cut_one_is_refused(self):
        server = self.serve(Decider())
        whole = callback("p", "192.0.2.1")
        sock = self.open(server)
        for start in range(0, len(whole), 40):
            sock.sendall(whole[start:start + 40])
            time.sleep(0.005)
        self.assertIs(self.answer(sock)["reject"], False)
        cut = self.open(server, whole[:-3])
        cut.shutdown(socket.SHUT_WR)
        self.assertEqual(self.answer(cut)["reject_reason"], "malformed request")

    def test_ambiguous_framing_is_refused(self):
        server = self.serve(Decider())
        whole = callback("p", "192.0.2.1")
        for bad in (b"Content-Length: 5\r\n", b"Transfer-Encoding: chunked\r\n", b"Content-Length : 5\r\n",
                    b" folded\r\n"):
            data = whole.replace(b"Host: x\r\n", b"Host: x\r\n" + bad)
            self.assertEqual(self.answer(self.open(server, data))["reject_reason"], "malformed request", bad)
        for length in (b"-1", b"+5", b"1048577", b"9999999999999"):
            data = b"POST /access-auth?op=NewUserConn HTTP/1.1\r\nContent-Length: " + length + b"\r\n\r\n"
            self.assertEqual(self.answer(self.open(server, data))["reject_reason"], "malformed request", length)

    def test_a_visitor_whose_decision_hangs_is_refused_at_the_deadline(self):
        decide = Decider()
        decide.go.clear()
        original = plugin.ACCESS_DECISION_DEADLINE_SECONDS
        plugin.ACCESS_DECISION_DEADLINE_SECONDS = 0.5
        self.addCleanup(setattr, plugin, "ACCESS_DECISION_DEADLINE_SECONDS", original)
        server = self.serve(decide)
        started = time.monotonic()
        socks = [self.open(server, callback("p", "192.0.2.%d" % n)) for n in range(20)]
        self.assertEqual({self.answer(sock)["reject_reason"] for sock in socks}, {"server busy"})
        self.assertLess(time.monotonic() - started, 5)
        decide.go.set()
        until(lambda: not server.application._queue._running)
        # After a decision that hung, the next one waits up to HANGING_SECONDS. The deadline of the product is longer.
        self.assertGreater(original, plugin.DecisionQueue.HANGING_SECONDS)
        server.application._queue._deadline = original
        self.assertIs(self.answer(self.open(server, callback("p", "192.0.2.99")))["reject"], False)


    def undecided(self):
        return {(e["proxy_name"], e["source_ip"], e["reason"]): e["count"] for e in self.logged if "count" in e}

    def test_connections_refused_without_a_decision_are_in_the_access_log_together(self):
        for name, value in (("ACCESS_DECISION_DEADLINE_SECONDS", 0.5),):
            self.addCleanup(setattr, plugin, name, getattr(plugin, name))
            setattr(plugin, name, value)
        interval = plugin.UndecidedLog.INTERVAL_SECONDS
        plugin.UndecidedLog.INTERVAL_SECONDS = 1.5
        self.addCleanup(setattr, plugin.UndecidedLog, "INTERVAL_SECONDS", interval)
        decide = Decider()
        decide.go.clear()
        server = self.serve(decide, max_waiting=10)
        socks = [self.open(server, callback("held", "192.0.2.1"))]
        until(lambda: decide.batches)
        socks += [self.open(server, callback("flooded", "198.51.100.1")) for _ in range(30)]
        self.assertEqual({self.answer(sock)["reject_reason"] for sock in socks}, {"server busy"})
        until(lambda: self.undecided())
        self.assertEqual(self.undecided(), {
            ("held", "192.0.2.1", "DECISION_TIMEOUT"): 1,
            ("flooded", "198.51.100.1", "OVERLOAD"): 20, ("flooded", "198.51.100.1", "DECISION_TIMEOUT"): 10})
        self.assertEqual(len(self.logged), 3, "a line for each source, not for each connection")
        self.assertEqual({e["decision"] for e in self.logged}, {"DENY"})
        decide.go.set()

    def test_a_failed_decision_is_logged_and_what_is_left_is_written_at_the_end(self):
        def fail(_asked):
            raise RuntimeError("policy read failed")
        server = self.serve(fail)
        self.assertEqual(self.answer(self.open(server, callback("p", "192.0.2.1")))["reject_reason"],
                         "authorization unavailable")
        self.assertEqual(self.logged, [], "not before the interval")
        server.application._undecided.close()
        self.assertEqual(self.undecided(), {("p", "192.0.2.1", "AUTHORIZATION_ERROR"): 1})

    def test_the_undecided_log_stays_small_whatever_the_number_of_sources(self):
        self.serve(Decider())
        log = plugin.UndecidedLog(lambda: None)
        for port in range(3):
            for n in range(2000):
                log.add("port-%d" % port, "198.51.%d.%d" % (n >> 8, n & 255), "OVERLOAD")
        self.assertLessEqual(len(log._counts), log.KEYS + 3)
        log.close()
        self.assertEqual(sum(self.undecided().values()), 6000)
        self.assertIn(("port-2", None, "OVERLOAD"), self.undecided())

    def test_failures_to_accept_are_reported_once_a_minute(self):
        server = self.serve(Decider())
        real = server.socket

        class Exhausted:
            def __getattr__(self, name):
                return getattr(real, name)

            def accept(self):
                raise OSError(24, "Too many open files")
        with self.assertLogs(level="WARNING") as logs:
            server.socket = Exhausted()
            sock = self.open(server)
            time.sleep(0.4)
            server.socket = real
            sock.sendall(callback("p", "192.0.2.1"))
            self.assertIs(self.answer(sock)["reject"], False)
        self.assertEqual(sum("could not accept" in line for line in logs.output), 1)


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
