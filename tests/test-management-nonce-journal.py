#!/usr/bin/env python3
"""Signed job requests add one line to a nonce journal instead of rewriting every nonce.

A hundred polling Agents made the allocator parse, scan and write its whole
nonce store, with two disk flushes under the registry lock, for every request.
What must not change: an admitted request is refused the second time - also
after a crash, after a clean stop, by an older version and from a backup.
"""
from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
MACHINE = "a" * 32
REPLAYED = "replayed request"


def load_allocator_module():
    spec = importlib.util.spec_from_file_location("allocator_nonce_journal", ROOT / "server/frp-port-allocator.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_allocator_module()


class NonceJournal(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="nonce-journal-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({
            "control_plane_root": str(self.root), "registry_file": str(self.root / "registry.json"),
            "enrollments_dir": str(self.root / "enrollments"), "token_file": str(self.root / "test-token")}))
        self.allocator = self.start()
        self.store, self.journal = self.root / "mgmt-nonces.json", self.root / "mgmt-nonces.journal"

    def start(self):
        return MOD.Allocator(str(self.config))

    def admit(self, number, allocator=None, machine=MACHINE, now=None):
        """The answer to one signed job request: None, or why it is refused."""
        allocator, now = allocator or self.allocator, int(now or time.time())
        nonce = "%064x" % number
        with allocator.ai_nonce_admission() as (check, commit):
            return check(machine, nonce, now) or commit(machine, nonce, now)

    def test_a_request_adds_a_line_and_leaves_the_store_alone(self):
        self.assertIsNone(self.admit(1))
        written = self.store.read_bytes()
        for number in range(2, 30):
            self.assertIsNone(self.admit(number))
        self.assertEqual(self.store.read_bytes(), written)
        self.assertEqual(len(self.journal.read_text().splitlines()), 28)
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)
        for number in range(1, 30):
            self.assertEqual(self.admit(number), REPLAYED)

    def test_each_line_is_on_disk_before_the_request_goes_on(self):
        self.admit(1)
        with mock.patch.object(MOD.os, "fsync", wraps=os.fsync) as fsync:
            self.admit(2)
        self.assertGreaterEqual(fsync.call_count, 1)

    def test_a_restart_after_a_crash_still_refuses(self):
        for number in range(1, 5):
            self.admit(number)
        again = self.start()
        for number in range(1, 5):
            self.assertEqual(self.admit(number, again), REPLAYED)
        self.assertIsNone(self.admit(5, again))

    def test_other_management_requests_share_the_record(self):
        self.admit(1)
        self.admit(2)
        now = int(time.time())
        self.assertEqual(self.allocator.check_nonce(MACHINE, "%064x" % 2, now), REPLAYED)
        with self.allocator.registry_lock():
            self.assertIsNone(self.allocator.commit_nonce(MACHINE, "%064x" % 3, now))
        self.assertFalse(self.journal.exists(), "a full write takes the journal in")
        for number in (1, 2, 3):
            self.assertEqual(self.admit(number), REPLAYED)

    def test_another_process_is_noticed(self):
        self.admit(1)
        other = self.start()
        self.assertIsNone(self.admit(2, other))
        self.assertEqual(self.admit(2), REPLAYED)
        self.assertIsNone(self.admit(3))
        self.assertEqual(self.admit(3, other), REPLAYED)

    def test_a_line_cut_short_by_a_crash_is_not_a_damaged_record(self):
        for number in (1, 2, 3):
            self.admit(number)
        with self.journal.open("ab") as handle:
            handle.write(b"a" * 40)
        again = self.start()
        self.assertIsNone(self.admit(4, again))
        for number in (1, 2, 3, 4):
            self.assertEqual(self.admit(number, again), REPLAYED)
            self.assertEqual(self.admit(number, self.start()), REPLAYED)

    def test_a_damaged_record_refuses_every_request(self):
        for number in (1, 2, 3):
            self.admit(number)
        lines = self.journal.read_bytes().split(b"\n")
        self.journal.write_bytes(b"\n".join([lines[0], b"x" + lines[1][1:-3], b""]))
        with self.assertRaises(MOD.RegistrySchemaError):
            self.admit(9, self.start())

    def test_a_record_the_journal_cannot_hold_goes_to_the_store(self):
        self.admit(1)
        for number, machine in enumerate(("host-1", "a:b", "A" * 129, "호스트", "x y")):
            with self.subTest(machine=machine):
                self.assertIsNone(self.admit(7, machine=machine))
                self.assertEqual(self.admit(7, machine=machine), REPLAYED)
                self.assertEqual(self.admit(7, self.start(), machine=machine), REPLAYED)
                self.assertIsNone(self.admit(100 + number))

    def test_a_failed_write_admits_nothing_and_the_next_one_works(self):
        self.admit(1)
        with mock.patch.object(MOD, "_test_before_nonce_write", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.admit(2)
        self.assertIsNone(self.admit(2))
        self.assertEqual(self.admit(2), REPLAYED)

    def test_lapsed_entries_leave_and_the_journal_stays_small(self):
        old = int(time.time()) - MOD.MGMT_NONCE_TTL - 5
        self.admit(1, now=old)
        self.admit(2, now=old)
        self.assertIsNone(self.admit(3))
        with mock.patch.object(MOD.NonceStore, "JOURNAL_MAX_BYTES", 500):
            for number in range(4, 40):
                self.assertIsNone(self.admit(number))
                if self.journal.exists():
                    self.assertLess(self.journal.stat().st_size, 700)
        self.assertEqual(sorted(self.start().load_nonces()["nonces"]),
                         ["%s:%064x" % (MACHINE, n) for n in range(3, 40)])

    def test_the_limit_of_one_host_is_kept(self):
        with mock.patch.object(MOD, "MAX_NONCES_PER_CLIENT", 5):
            answers = [self.admit(number) for number in range(1, 8)]
        self.assertEqual(answers[:5], [None] * 5)
        self.assertTrue(all(answers[5:]), answers)
        self.assertIsNone(self.admit(1, machine="b" * 32))

    def test_a_stop_leaves_one_file_that_an_older_version_reads(self):
        for number in range(1, 5):
            self.admit(number)
        self.assertTrue(self.allocator.fold_nonce_journal())
        self.assertFalse(self.journal.exists())
        self.assertEqual(sorted(json.loads(self.store.read_text())["nonces"]),
                         ["%s:%064x" % (MACHINE, n) for n in range(1, 5)])

    def test_a_stop_does_not_wait_forever_for_the_lock(self):
        self.admit(1)
        self.admit(2)
        with self.allocator.registry_lock():
            started = time.monotonic()
            self.assertFalse(self.allocator.fold_nonce_journal(patience=0.2))
        self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(self.journal.exists())

    def test_sigterm_folds_and_still_ends_the_process_by_that_signal(self):
        self.admit(1)
        self.admit(2)
        code = ("import importlib.util,signal,sys,time\n"
                "s=importlib.util.spec_from_file_location('m',sys.argv[1]);m=importlib.util.module_from_spec(s)\n"
                "s.loader.exec_module(m);a=m.Allocator(sys.argv[2])\n"
                "signal.signal(signal.SIGTERM,lambda *_:m.stop_allocator(a));print('up',flush=True);time.sleep(30)\n")
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", code, str(ROOT / "server/frp-port-allocator.py"), str(self.config)],
            stdout=subprocess.PIPE, env=dict(os.environ, PYTHONPATH=str(ROOT / "lib")))
        self.addCleanup(process.stdout.close)
        self.assertEqual(process.stdout.readline(), b"up\n")
        process.terminate()
        self.assertEqual(process.wait(15), -signal.SIGTERM)
        self.assertFalse(self.journal.exists())
        self.assertEqual(len(json.loads(self.store.read_text())["nonces"]), 2)

    def test_a_backup_holds_the_whole_record_in_the_file_that_every_version_reads(self):
        for number in range(1, 4):
            self.admit(number)
        import importlib.machinery
        loader = importlib.machinery.SourceFileLoader("frp_backup_nonce_journal", str(ROOT / "tools/frp-backup"))
        backup = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(backup)
        target = self.root / "staged.json"
        target.write_bytes(self.store.read_bytes())
        backup._take_in_nonce_journal(self.store, target)
        self.assertEqual(json.loads(target.read_text()), self.allocator.load_nonces())
        # A store that cannot be read is archived as it is.
        target.write_text("not json")
        backup._take_in_nonce_journal(self.store, target)
        self.assertEqual(target.read_text(), "not json")


if __name__ == "__main__":
    unittest.main()
