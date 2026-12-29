#!/usr/bin/env python3
"""AUD-21 step 2: DbChangeWatcher wakes waiters when ANY connection commits.

The MCP Bridge and the management API (allocator) are separate processes that
share only the SQLite file, so a held claim or a result wait cannot rely on an
in-process event. The watcher polls PRAGMA data_version on a connection of its
own and wakes waiters when another connection, in any process, committed.

Disposable temp roots only; no service or credential is touched.
"""
from __future__ import annotations

import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_db_watch import DbChangeWatcher, Subscription  # noqa: E402


def _make_db(directory: Path) -> Path:
    path = directory / "w.db"
    conn = sqlite3.connect(str(path), isolation_level=None)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    conn.close()
    return path


class DbChangeWatcherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="drlink-watch-"))
        self.db = _make_db(self.tmp)
        self.watcher = DbChangeWatcher(self.db, interval=0.01)
        self.watcher.start()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self.watcher.stop)

    def _commit_later(self, delay: float, value: str = "x") -> threading.Thread:
        def run():
            time.sleep(delay)
            conn = sqlite3.connect(str(self.db), isolation_level=None)
            conn.execute("INSERT INTO t (v) VALUES (?)", (value,))
            conn.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def test_wakes_on_commit_from_another_connection(self):
        gen = self.watcher.generation
        self._commit_later(0.15)
        started = time.monotonic()
        new_gen = self.watcher.wait(gen, timeout=3.0)
        elapsed = time.monotonic() - started
        self.assertGreater(new_gen, gen)
        self.assertGreaterEqual(elapsed, 0.1)
        self.assertLess(elapsed, 0.5, "wake-up must follow the commit within milliseconds")

    def test_wakes_on_commit_from_another_process(self):
        gen = self.watcher.generation
        code = (
            "import sqlite3,sys,time;time.sleep(0.2);"
            "c=sqlite3.connect(sys.argv[1],isolation_level=None);"
            "c.execute(\"INSERT INTO t (v) VALUES ('p')\");c.close()"
        )
        proc = subprocess.Popen([sys.executable, "-c", code, str(self.db)])
        self.addCleanup(proc.wait)
        started = time.monotonic()
        new_gen = self.watcher.wait(gen, timeout=5.0)
        self.assertGreater(new_gen, gen)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_timeout_returns_unchanged_generation(self):
        gen = self.watcher.generation
        started = time.monotonic()
        self.assertEqual(self.watcher.wait(gen, timeout=0.2), gen)
        self.assertGreaterEqual(time.monotonic() - started, 0.15)

    def test_missed_signal_returns_immediately(self):
        gen = self.watcher.generation
        self._commit_later(0.0).join()
        deadline = time.monotonic() + 2.0
        while self.watcher.generation == gen and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreater(self.watcher.generation, gen)
        started = time.monotonic()
        self.assertGreater(self.watcher.wait(gen, timeout=5.0), gen)
        self.assertLess(time.monotonic() - started, 0.05)

    def test_many_waiters_all_wake(self):
        gen = self.watcher.generation
        results = []
        lock = threading.Lock()

        def waiter():
            value = self.watcher.wait(gen, timeout=3.0)
            with lock:
                results.append(value)

        threads = [threading.Thread(target=waiter, daemon=True) for _ in range(40)]
        for t in threads:
            t.start()
        self._commit_later(0.2)
        for t in threads:
            t.join(3.0)
        self.assertEqual(len(results), 40)
        self.assertTrue(all(r > gen for r in results))

    def test_stop_wakes_waiters_and_ends_thread(self):
        gen = self.watcher.generation
        out = []
        t = threading.Thread(target=lambda: out.append(self.watcher.wait(gen, timeout=10.0)), daemon=True)
        t.start()
        time.sleep(0.1)
        started = time.monotonic()
        self.watcher.stop()
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertFalse(self.watcher.running)

    def test_watcher_never_writes_to_the_database(self):
        # In WAL mode a write stays out of the main file, so its time says nothing. data_version
        # moves when any other connection commits, also in a table that this test does not know.
        conn = sqlite3.connect(str(self.db), isolation_level=None)
        self.addCleanup(conn.close)
        def state():
            return conn.execute("PRAGMA data_version").fetchone()[0], list(conn.iterdump())
        before, checks = state(), self.watcher.stats["data_version_checks"]
        self.watcher.wait(self.watcher.generation, timeout=0.3)
        time.sleep(0.3)
        self.assertGreater(self.watcher.stats["data_version_checks"], checks)
        self.assertEqual(state(), before)
        self._commit_later(0.0).join()
        self.assertNotEqual(state(), before, "this check must see a write of another connection")


    def test_idle_backoff_and_active_subscription_interval(self):
        import drlink_db_watch as W
        self.assertEqual(self.watcher._wait_interval(), W.IDLE_INTERVAL_SECONDS)
        before = self.watcher.stats["data_version_checks"]
        time.sleep(0.35)
        idle = self.watcher.stats["data_version_checks"] - before
        self.assertLessEqual(idle, 6)
        with self.watcher.subscribe("job", "fixture"):
            self.assertEqual(self.watcher._wait_interval(), 0.01)
            before = self.watcher.stats["data_version_checks"]
            time.sleep(0.35)
            active = self.watcher.stats["data_version_checks"] - before
            self.assertGreater(active, idle * 2)
        self.assertEqual(self.watcher._wait_interval(), W.IDLE_INTERVAL_SECONDS)

    def test_atomic_database_replacement_without_missing_path_reopens_watcher(self):
        self.watcher.stop()
        # A real atomic replace with no outstanding WAL file. Production
        # backup/restore must quiesce writers; this fixture is disposable.
        db = self.tmp / "replace.db"
        replacement = self.tmp / "replacement.db"
        for path in (db, replacement):
            with sqlite3.connect(path) as c:
                c.execute("CREATE TABLE t(v)")
        self.watcher = DbChangeWatcher(db).start()
        self.addCleanup(self.watcher.stop)
        before = self.watcher.generation
        replacement.replace(db)
        self.assertGreater(self.watcher.wait(before, timeout=2.5), before)
        deadline = time.monotonic() + 2
        while not self.watcher.ready and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.watcher.ready)
        before = self.watcher.generation
        with sqlite3.connect(db) as c:
            c.execute("INSERT INTO t VALUES ('new')")
        self.assertGreater(self.watcher.wait(before, timeout=2), before)

    def test_notify_retains_signal_when_close_clears_subscription_field(self):
        class Signal:
            called = False

            def signal(self):
                self.called = True

        class CloseInterleavingSubscription(Subscription):
            def __getattribute__(self, name):
                if name == "_native_signal":
                    signal = object.__getattribute__(self, name)
                    # Model close() clearing the field after the first load,
                    # before the caller can dereference it a second time.
                    object.__setattr__(self, name, None)
                    return signal
                return object.__getattribute__(self, name)

        subscription = object.__new__(CloseInterleavingSubscription)
        signal = Signal()
        object.__setattr__(subscription, "_event", threading.Event())
        object.__setattr__(subscription, "_native_signal", signal)
        object.__setattr__(subscription, "_on_signal", None)

        subscription._signal()

        self.assertTrue(subscription._event.is_set())
        self.assertTrue(signal.called)


if __name__ == "__main__":
    unittest.main(verbosity=2)
