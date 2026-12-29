#!/usr/bin/env python3
"""What a waiting Agent and a job request may cost the Server.

A hundred connected Agents and thirty simultaneous commands kept the management
process at one full core: every held claim asked the database once a second, a
busy service handed ready claims round in circles, thirty threads took the
interpreter from each other at every SQL statement, and each request opened its
own database connection and a full TLS handshake.
"""
from __future__ import annotations

import contextlib
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as control_db  # noqa: E402
import drlink_control_plane as control_plane  # noqa: E402
import drlink_db_watch as db_watch  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import frp_bounded_server as bounded  # noqa: E402
import frp_pki  # noqa: E402


class TurnsTests(unittest.TestCase):
    def line_up(self, turns, order, *sections):
        """Hold the only place, let ``(name, first)`` sections line up in this order, then let them run."""
        threads = []

        def section(name, first):
            with turns.turn(first=first):
                order.append(name)

        with turns.turn():
            for name, first in sections:
                waiting = len(turns._first) + len(turns._later)
                threads.append(threading.Thread(target=section, args=(name, first)))
                threads[-1].start()
                deadline = time.monotonic() + 5
                while len(turns._first) + len(turns._later) == waiting and time.monotonic() < deadline:
                    time.sleep(0.001)
        for thread in threads:
            thread.join(5)

    def test_one_section_at_a_time(self):
        turns, inside, most = control_db.Turns(1), [], []

        def section():
            for _ in range(20):
                with turns.turn():
                    inside.append(1)
                    most.append(len(inside))
                    time.sleep(0.0005)
                    inside.pop()

        threads = [threading.Thread(target=section) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertEqual((len(most), max(most)), (120, 1))

    def test_work_already_begun_goes_first(self):
        order = []
        self.line_up(control_db.Turns(1), order, ("new 1", False), ("new 2", False), ("end 1", True), ("end 2", True))
        self.assertEqual(order, ["end 1", "end 2", "new 1", "new 2"])

    def test_neither_line_can_stop_the_other(self):
        turns, order = control_db.Turns(1), []
        with mock.patch.object(control_db.Turns, "OVERDUE_SECONDS", 0.0):
            self.line_up(turns, order, *[("new", False)] * 3, *[("end", True)] * 3)
        self.assertEqual(order, ["new", "end", "new", "end", "new", "end"])

    def test_a_section_that_hangs_does_not_stop_the_others(self):
        """For example on a lock that another process holds."""
        turns, done, go_on = control_db.Turns(1), [], threading.Event()

        def hang():
            with turns.turn():
                done.append("hangs")
                go_on.wait(10)

        def end(name):
            with turns.turn(first=True):
                done.append(name)

        with mock.patch.object(control_db.Turns, "HELD_UP_SECONDS", {True: 0.1, False: 5.0}):
            hanging = threading.Thread(target=hang)
            hanging.start()
            while not done:
                time.sleep(0.001)
            others = [threading.Thread(target=end, args=(i,)) for i in range(3)]
            for thread in others:
                thread.start()
            for thread in others:
                thread.join(5)
            self.assertEqual((done[0], sorted(done[1:])), ("hangs", [0, 1, 2]))
            go_on.set()
            hanging.join(5)
        self.assertEqual((turns._free, len(turns._first), len(turns._later)), (1, 0, 0))
        self.test_one_section_at_a_time()

    def test_a_wait_and_a_failure_give_the_place_back(self):
        turns = control_db.Turns(1)
        with turns.turn():
            with turns.turn():  # a nested section does not wait for itself
                pass
            with turns.pause():
                other = []

                def run():
                    with turns.turn():
                        other.append(1)
                thread = threading.Thread(target=run)
                thread.start()
                thread.join(5)
                self.assertEqual(other, [1])
        with contextlib.suppress(ValueError):
            with turns.turn():
                raise ValueError("section failed")
        self.assertEqual(turns._free, 1)


class WaitingClaimsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="claim-cost-")
        self.addCleanup(self._tmp.cleanup)
        self.db = Path(self._tmp.name) / "jobs.db"
        self.conn = sqlite3.connect(self.db, isolation_level=None)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("CREATE TABLE ai_jobs(id TEXT, client_id TEXT, status TEXT)")

    def watcher(self):
        watcher = db_watch.DbChangeWatcher(self.db)
        watcher.start()
        self.addCleanup(watcher.stop)
        return watcher

    def test_a_missed_change_is_found_for_all_waiting_hosts_with_one_query(self):
        """No waiter needs a poll of its own, because the watcher repeats the look-up for them."""
        watcher = self.watcher()
        self.assertTrue(watcher.ready)
        with mock.patch.object(db_watch.DbChangeWatcher, "_data_version", staticmethod(lambda _conn: 7)):
            time.sleep(0.05)
            woken = threading.Event()
            waiting = [watcher.subscribe("claim", "host-%d" % i, on_signal=woken.set if i == 42 else None)
                       for i in range(100)]
            before = watcher.stats["evaluations"]
            self.conn.execute("INSERT INTO ai_jobs VALUES('j','host-42','queued')")
            self.assertTrue(woken.wait(db_watch.SWEEP_EVERY_SECONDS + 2))
            self.assertLessEqual(watcher.stats["evaluations"] - before, 3)
            for subscription in waiting:
                subscription.close()

    def test_only_the_host_with_a_job_is_woken(self):
        watcher, woken = self.watcher(), []
        waiting = [watcher.subscribe("claim", name, on_signal=lambda name=name: woken.append(name))
                   for name in ("a", "b", "c")]
        self.conn.execute("INSERT INTO ai_jobs VALUES('1','b','queued'),('2','unknown','queued'),('3','c','done')")
        deadline = time.monotonic() + 3
        while not woken and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(set(woken), {"b"})
        for subscription in waiting:
            subscription.close()

    def test_connections_that_hung_up_are_found_with_one_poll(self):
        pairs = [socket.socketpair() for _ in range(3)]
        for pair in pairs:
            for end in pair:
                self.addCleanup(end.close)
        requests = bounded.DeferredRequests.__new__(bounded.DeferredRequests)
        requests._lock, requests._next_hang_up_check = threading.Lock(), 0.0
        requests._tasks = {token: SimpleNamespace(connection_fd=pair[0].fileno) for token, pair in enumerate(pairs)}
        requests._tasks[9] = SimpleNamespace()  # one that owns no connection
        requests.notify = mock.Mock()
        pairs[1][1].close()
        requests.notify_hung_up()
        requests.notify.assert_called_once_with(1)
        requests.notify_hung_up()  # within the same second: nothing to do
        requests.notify.assert_called_once_with(1)


class ConnectionReuseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="claim-reuse-")
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        control_plane.ControlPlane(self.root).close()
        self.maintenance = control_plane.RequestSpoolMaintenance()
        self.addCleanup(self.maintenance.close)

    def request(self):
        return control_plane.ControlPlane(self.root, spool_maintenance=self.maintenance)

    def test_the_next_request_goes_on_with_the_connection_alone(self):
        first = self.request()
        conn = first.conn
        second = self.request()
        self.assertIsNot(second.conn, conn, "a connection in use belongs to its request")
        first.close()
        third = self.request()
        self.assertIs(third.conn, conn)
        second.close()
        third.close()

    def test_a_replaced_database_is_never_served_from_an_old_connection(self):
        first = self.request()
        old, path = first.conn, Path(first.db_file)
        first.close()
        other = Path(self.root) / "other"
        control_plane.ControlPlane(str(other)).close()
        replacement = other / path.relative_to(self.root)
        for suffix in ("-wal", "-shm"):
            Path(str(path) + suffix).unlink(missing_ok=True)
        replacement.replace(path)
        again = self.request()
        self.addCleanup(again.close)
        self.assertIsNot(again.conn, old)
        with self.assertRaises(sqlite3.ProgrammingError):
            old.execute("SELECT 1")

    def test_an_open_transaction_and_a_changed_schema_end_the_reuse(self):
        first = self.request()
        conn = first.conn
        conn.execute("BEGIN")
        first.close()
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        second = self.request()
        conn = second.conn
        second.close()
        with contextlib.closing(sqlite3.connect(second.db_file)) as other:
            other.execute("CREATE TABLE later_schema(x)")
        third = self.request()
        self.addCleanup(third.close)
        self.assertIsNot(third.conn, conn)

    def test_nothing_stays_open_after_the_service_closed(self):
        running = self.request()
        idle = self.request()
        conns = [running.conn, idle.conn]
        idle.close()
        self.maintenance.close()
        running.close()
        for conn in conns:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")


class TlsSessionTests(unittest.TestCase):
    """The Server answers a claim with "close", so every job opens a connection."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="claim-tls-")
        self.addCleanup(self._tmp.cleanup)
        self.pki = frp_pki.ensure_pki(str(Path(self._tmp.name) / "pki"), "127.0.0.1")
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.load_cert_chain(self.pki["server_crt"], self.pki["server_key"])
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(self.listener.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                raw, _peer = self.listener.accept()
            except OSError:
                return
            with contextlib.suppress(OSError), self.server.wrap_socket(raw, server_side=True) as conn:
                request = b""
                while not request.endswith(b"\r\n\r\n{}"):
                    request += conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")

    def transport(self):
        native = SimpleNamespace(read=lambda reader, length: reader.read(length),
                                 write=lambda write, data, _sock: [write(data)])
        transport = mgmt.AgentManagementTransport(native)
        self.addCleanup(transport.shutdown)
        return transport

    def exchange(self, transport, key="trusted"):
        url = "https://127.0.0.1:%d/v1/x" % self.listener.getsockname()[1]
        with mock.patch.object(transport, "_fingerprint", return_value=key), \
                mock.patch.object(mgmt, "_tls_context", side_effect=lambda *_: ssl.create_default_context(
                    cafile=self.pki["ca_crt"])):
            transport.prepare(url, None, None, {})
            self.assertEqual(transport.exchange("POST", url, b"{}", {}, None, None, 5), b"{}")
        return self.server.session_stats()["hits"]

    def test_the_next_connection_resumes_the_session(self):
        transport = self.transport()
        self.assertEqual([self.exchange(transport) for _ in range(3)], [0, 1, 2])

    def test_changed_trust_starts_over(self):
        transport = self.transport()
        self.exchange(transport)
        self.assertEqual(self.exchange(transport, key="other trust"), 0)

    def test_without_pinned_trust_nothing_is_kept(self):
        transport = self.transport()
        self.exchange(transport, key=None)
        self.assertIsNone(transport.tls_session)
        self.assertEqual(self.exchange(transport, key=None), 0)


if __name__ == "__main__":
    unittest.main()
