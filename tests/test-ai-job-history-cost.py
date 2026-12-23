#!/usr/bin/env python3
"""One AI command must not cost more because the Server kept many finished ones.

Finished jobs stay in ``ai_jobs``. Completing a command, recovering and sweeping
its result spool and opening a connection used to read all of them, partly while
holding the writer lock. The work is counted in SQLite virtual machine steps, so
the result does not depend on how busy the machine is.
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as cdb  # noqa: E402
import drlink_control_plane as cp  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

MACHINE = "a" * 32
NOW = "2026-12-01T00:00:00Z"
STEP = 20


class AiJobHistoryCostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-job-history-")
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.tmp)
        self.plane.upsert_client(MACHINE, label="h", hostname="h")
        cdb.ensure_ai_jobs_safety_schema(self.plane.conn)
        self.serial = 0

    def tearDown(self):
        self.plane.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _insert(self, count, **values):
        row = dict(
            client_id=MACHINE, capability="read_file", payload_json="{}", status="done",
            created_at=NOW, updated_at=NOW, output_state="consumed", output_size=10,
        )
        row.update(values)
        with self.plane.batch():
            for _ in range(count):
                self.serial += 1
                row["id"] = "job-%08d" % self.serial
                self.plane.conn.execute(
                    "INSERT INTO ai_jobs(%s) VALUES(%s)" % (",".join(row), ",".join("?" * len(row))),
                    list(row.values()),
                )
        return row["id"]

    def _steps(self, action):
        ticks = [0]

        def tick():
            ticks[0] += 1
            return 0

        self.plane.conn.set_progress_handler(tick, STEP)
        try:
            action()
        finally:
            self.plane.conn.set_progress_handler(None, 0)
        return ticks[0] * STEP

    def _one_command(self):
        job_id = self._insert(
            1, status="running", output_state=None, output_size=None,
            claim_token="token", attempt_id="attempt", claimed_at=NOW,
            deadline_at="2999-01-01T00:00:00Z",
        )
        self.plane.complete_ai_job(
            job_id, MACHINE, {"stdout": "x"}, claim_token="token", attempt_id="attempt",
        )
        self.plane.consume_ai_job_result(job_id)

    def _cost_is_flat(self, action):
        action()
        before = self._steps(action)
        self._insert(3000)
        self._insert(200, status="timeout", output_state=None, output_size=None)
        self._insert(500, output_state="output_expired", output_cleanup_pending=0)
        after = self._steps(action)
        self.assertLess(after, before + 1000, "steps %d -> %d" % (before, after))

    def test_completing_a_command(self):
        self._cost_is_flat(self._one_command)

    def test_recovering_result_spools(self):
        self._cost_is_flat(self.plane.recover_ai_job_result_spools)

    def test_sweeping_result_spools(self):
        self._one_command()
        self._cost_is_flat(self.plane.sweep_ai_job_result_spools)

    def test_checking_the_schema_on_a_new_connection(self):
        self._cost_is_flat(lambda: cdb.ensure_ai_jobs_safety_schema(self.plane.conn))

    def test_missing_target_host_is_still_filled_in_for_every_status(self):
        jobs = [
            self._insert(1, status=status, client_id=empty, payload_json='{"client_id":"%s"}' % MACHINE)
            for status in ("queued", "running", "done", "timeout") for empty in (None, "")
        ]
        cdb.ensure_ai_jobs_safety_schema(self.plane.conn)
        found = {row[0]: row[1] for row in self.plane.conn.execute("SELECT id,client_id FROM ai_jobs")}
        self.assertEqual({found[job] for job in jobs}, {MACHINE})

    def test_an_older_database_gets_the_indexes_without_partial_index_support(self):
        for name in ("idx_ai_jobs_output_state", "idx_ai_jobs_output_stage"):
            self.plane.conn.execute("DROP INDEX %s" % name)
        cdb.ensure_ai_jobs_safety_schema(self.plane.conn)
        made = {
            row[0]: row[1] for row in self.plane.conn.execute(
                "SELECT name,sql FROM sqlite_master WHERE name LIKE 'idx_ai_jobs_output_%'")
        }
        self.assertEqual(set(made), {"idx_ai_jobs_output_state", "idx_ai_jobs_output_stage"})
        # Amazon Linux 2 has SQLite 3.7.17, which cannot create partial indexes.
        self.assertFalse([sql for sql in made.values() if " WHERE " in sql.upper()])

    # -- opening the database for a request -----------------------------------
    def _open(self, maintenance):
        ControlPlane(self.tmp, spool_maintenance=maintenance).close()

    def test_requests_share_one_complete_open_per_interval(self):
        maintenance, clock = cp.RequestSpoolMaintenance(), [1000.0]
        with mock.patch.object(cdb, "integrity_check", wraps=cdb.integrity_check) as check, \
             mock.patch.object(cp.time, "monotonic", side_effect=lambda: clock[0]):
            for _ in range(5):
                self._open(maintenance)
            self.assertEqual(check.call_count, 1)
            clock[0] += maintenance.INTERVAL_SECONDS
            for _ in range(5):
                self._open(maintenance)
            self.assertEqual(check.call_count, 2)

    def test_requests_beside_the_repeated_open_do_not_repeat_it_too(self):
        maintenance, clock = cp.RequestSpoolMaintenance(), [1000.0]
        with mock.patch.object(cp.time, "monotonic", side_effect=lambda: clock[0]):
            self._open(maintenance)
            clock[0] += maintenance.INTERVAL_SECONDS
            inside, leave, real, opens = threading.Event(), threading.Event(), cp.open_control_db, []

            def slow(root):
                opens.append(1)
                inside.set()
                leave.wait(20)
                return real(root)

            with mock.patch.object(cp, "open_control_db", side_effect=slow):
                first = threading.Thread(target=self._open, args=(maintenance,))
                first.start()
                self.assertTrue(inside.wait(20))
                for _ in range(3):
                    maintenance.open_connection(self.tmp, self.plane.db_file).close()
                self.assertEqual(len(opens), 1)
                leave.set()
                first.join(20)

    def test_a_failed_complete_open_is_not_taken_for_a_good_one(self):
        maintenance, clock = cp.RequestSpoolMaintenance(), [1000.0]
        with mock.patch.object(cp.time, "monotonic", side_effect=lambda: clock[0]):
            self._open(maintenance)
            clock[0] += maintenance.INTERVAL_SECONDS
            with mock.patch.object(cp, "open_control_db", side_effect=cdb.DatabaseCorruptError("damaged")):
                for _ in range(3):
                    with self.assertRaises(cdb.DatabaseCorruptError):
                        maintenance.open_connection(self.tmp, self.plane.db_file)

    def test_every_request_of_the_allocator_opens_it_that_way(self):
        source = (ROOT / "server/frp-port-allocator.py").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"(?<!def )\b_open_control_plane\(", source)), 1)


if __name__ == "__main__":
    unittest.main()
