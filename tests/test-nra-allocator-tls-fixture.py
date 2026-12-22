#!/usr/bin/env python3
"""Focused smoke of actual and historical signed management load fixtures."""
import contextlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "nra_fixture_driver", ROOT / "tests/run-nra-mcp-performance.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class SignedManagementFixtureTests(unittest.TestCase):
    def test_rpc_failure_receipt_preserves_code_without_response_data(self):
        self.assertEqual(driver.require_rpc_result(b'{"id": 7, "result": {}}', 7, 1.0), {})
        for raw, expected in (
            (b'{"id":7,"error":{"code":-32001,"data":{"private":"not logged"}}}', -32001),
            (b'{"id":8,"result":{}}', None),
            (b'invalid JSON', None),
        ):
            with self.subTest(raw=raw), self.assertRaises(driver.RpcResponseFailure) as caught:
                driver.require_rpc_result(raw, 7, 2.0)
            self.assertEqual(caught.exception.details.get("rpc_code"), expected)
            self.assertNotIn("data", caught.exception.details)
            self.assertNotIn("private", str(caught.exception.details))

    def test_signed_tls_and_legacy_fixture_start_and_shutdown(self):
        from drlink_mcp_runtime import open_native_deadline_queue
        queue = open_native_deadline_queue(1)
        if queue is None:
            self.skipTest("new native runtime unavailable")
        queue.stop()
        queue.close()
        for mode in ("allocator_tls", "legacy_http"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(
                    prefix="drlink-nra-tls-smoke-") as tmp:
                root = Path(tmp)
                names = driver.managed_names(2)
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith(("DRLINK_", "FRP_"))}
                if mode == "allocator_tls":
                    env["DRLINK_NRA_ALLOCATOR_PROFILE"] = "1"
                env["DRLINK_MCP_RUNTIME"] = "rust"
                env["DRLINK_MCP_NATIVE_LIBRARY"] = os.environ.get(
                    "DRLINK_MCP_NATIVE_LIBRARY",
                    str(ROOT / "lib/native" / driver.TARGET / "libdrlink_mcp_runtime.so"))
                plane = driver.ControlPlane(str(root))
                try:
                    plane.set_ai_principal(driver.IDENTITY, enabled=True)
                    plane.conn.execute(
                        "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name=?",
                        (driver.IDENTITY,))
                    plane.conn.commit()
                    driver.v24.set_permission_object(
                        plane, "perf-read-only", permissions=["host-info", "file-read"], oneshot=True)
                    with plane.batch():
                        roots, record = driver.start_signed_fixtures(root, plane, names)
                finally:
                    plane.close()
                report = {}
                with contextlib.ExitStack() as stack:
                    processes = driver.launch_signed_fixtures(
                        root, roots, record, env, stack, names, 2, 1000, report, mode)
                    self.assertEqual(len(processes), 3)
                    self.assertEqual(driver.authenticated_machine_ids(root, mode),
                                     {"%032x" % 1, "%032x" % 2})
                    ready = (root / "management-ready").read_text()
                    if mode == "allocator_tls":
                        self.assertTrue(ready.startswith("https://127.0.0.1:"))
                        nonces = json.loads((root / "mgmt-nonces.json").read_text())["nonces"]
                        self.assertEqual({key.split(":", 1)[0] for key in nonces},
                                         {"%032x" % 1, "%032x" % 2})
                        for agent_root in roots:
                            self.assertEqual(
                                (agent_root / "etc/frp/allocator-ca.crt").read_bytes(),
                                (root / "pki/ca.crt").read_bytes())
                    else:
                        self.assertTrue(ready.startswith("http://127.0.0.1:"))
                        self.assertEqual(len(list((root / "signed-ready").iterdir())), 2)
                if mode == "allocator_tls":
                    profile = report["allocator_profile"]
                    self.assertEqual(profile["schema"], 1)
                    self.assertEqual(profile["units"], "nanoseconds")
                    self.assertGreaterEqual(profile["stages"]["signed_admission"]["calls"], 2)
                    self.assertGreaterEqual(profile["stages"]["nonce_save"]["calls"], 2)
                    self.assertGreaterEqual(profile["stages"]["registry_lock_wait"]["calls"], 2)
                    self.assertEqual(profile["stages"]["spool_recovery"]["calls"], 1)
                    self.assertEqual(profile["stages"]["spool_sweep"]["calls"], 1)
                self.assertEqual(
                    {name: row["returncode"] for name, row in report["fixture_shutdown"].items()},
                    {"agent-group-01": 0, "agent-group-02": 0, "management": 0})


class JobTimelineTests(unittest.TestCase):
    def test_complete_join_and_durable_overlap_are_preserved(self):
        control = {"fixture-private-id": {
            "control_start":0,"enqueue_start":10,"enqueue_return":30,
            "consume_start":90,"consume_return":100,"control_return":110}}
        allocator = {"fixture-private-id": {
            "claim_start":15,"claim_return":25,
            "completion_server_start":70,"completion_server_return":95}}
        agents = {"fixture-private-id": {
            "agent_claim_verified":40,"execute_start":45,"execute_return":50,
            "completion_client_start":60,"completion_client_ack":105}}
        result = driver.summarize_job_timeline(control,allocator,agents,1)
        self.assertEqual(result["count"],1)
        self.assertNotIn("fixture-private-id",json.dumps(result))
        for label in ("enqueue_return_to_claim_return",
                      "completion_return_to_consume_start"):
            self.assertEqual(result["segments_ms"][label]["negative_overlap_count"],1)
        with self.assertRaisesRegex(RuntimeError,"unmatched"):
            driver.summarize_job_timeline(control,{},agents,1)
        agents["fixture-private-id"]["execute_return"] = 42
        with self.assertRaisesRegex(RuntimeError,"invalid monotonic"):
            driver.summarize_job_timeline(control,allocator,agents,1)


class AllocatorContentionProfileTests(unittest.TestCase):
    def test_overlapping_scope_intervals_are_not_added_as_wall_time(self):
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_contention", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        result = fixture.summarize_scope_intervals({
            "schema_writer_hold": [(0, 10), (15, 20)],
            "plane_writer_hold": [(5, 15), (20, 25)],
        })
        self.assertEqual(result["window_ns"], 25)
        self.assertEqual(result["scope_union_ns"], 25)
        self.assertEqual(result["scope_overlap_ns"], 5)
        self.assertEqual(result["peak_active_scopes"], 2)
        self.assertEqual(result["by_stage"]["schema_writer_hold"]["union_ns"], 15)
        self.assertEqual(result["by_stage"]["plane_writer_hold"]["union_ns"], 15)
        self.assertEqual(result["pair_overlap_ns"]["plane_writer_hold/schema_writer_hold"], 5)
        self.assertEqual(fixture.summarize_scope_intervals({})["window_ns"], 0)

    def test_init_gate_and_open_service_are_paired_even_on_failure(self):
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_contention_pair", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        profile = fixture.AllocatorStageProfile()

        class Target:
            def outer(self, fail=False):
                return self.inner(fail)
            def inner(self, fail=False):
                if fail:
                    raise ValueError("original")
                return 42

        target = Target()
        profile.wrap(target, "outer", "ai_init_admitted")
        profile.wrap(target, "inner", "request_plane_open")
        self.assertEqual(target.outer(), 42)
        with self.assertRaisesRegex(ValueError, "original"):
            target.outer(True)
        self.assertEqual(target.inner(), 42)
        self.assertEqual(profile._rows["ai_init_before_open"]["calls"], 2)
        self.assertEqual(profile._rows["ai_init_open_service"]["calls"], 2)
        self.assertEqual(profile._rows["ai_init_open_service"]["errors"], 1)
        self.assertEqual(profile._rows["request_plane_open"]["calls"], 3)


class AdmissionSchedulingTests(unittest.TestCase):
    def test_fifo_order_exclusion_and_error_release(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import time
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_schedule", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        gate = fixture.FifoAdmission()
        observed = []
        def work(n):
            with gate.admit():
                observed.append(n)
                if n == 1:
                    raise ValueError("fixture")
        with ThreadPoolExecutor(max_workers=3) as pool:
            with gate.admit():
                pending = []
                for n in (1,2,3):
                    pending.append(pool.submit(work,n))
                    deadline = time.monotonic()+5
                    while True:
                        with gate.lock:
                            if len(gate.pending) == n+1:
                                break
                        self.assertLess(time.monotonic(),deadline)
                        time.sleep(.001)
                self.assertEqual(observed,[])
            with self.assertRaisesRegex(ValueError,"fixture"):
                pending[0].result(timeout=5)
            for f in pending[1:]:
                f.result(timeout=5)
        self.assertEqual(observed,[1,2,3])
        self.assertFalse(gate.pending)


class PriorityInitGateTests(unittest.TestCase):
    def test_bounded_priority_burst_and_fifo_with_waiting_normal(self):
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_priority", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        local = threading.local()
        gate = fixture.PriorityInitGate(lambda: getattr(local,"urgent",False), capacity=1)
        observed = []
        def work(name, urgent):
            local.urgent = urgent
            with gate:
                observed.append(name)
                if name == "u1":
                    raise ValueError("fixture release")
        with ThreadPoolExecutor(max_workers=5) as executor:
            with gate:
                futures = []
                for index,(name,urgent) in enumerate((("n1",False),("u1",True),
                                                     ("u2",True),("u3",True),("n2",False))):
                    futures.append(executor.submit(work,name,urgent))
                    deadline = time.monotonic()+5
                    while True:
                        with gate.cond:
                            if sum(len(lane) for lane in gate.pending.values()) == index+1:
                                break
                        self.assertLess(time.monotonic(),deadline)
                        time.sleep(.001)
            for index, future in enumerate(futures):
                if index==1:
                    with self.assertRaisesRegex(ValueError,"fixture release"):
                        future.result(timeout=5)
                else:
                    future.result(timeout=5)
        self.assertEqual(observed,["u1","u2","n1","u3","n2"])
        self.assertEqual(gate.available,1)
        self.assertFalse(any(gate.pending.values()))


class PipelinedInitGateTests(unittest.TestCase):
    def test_stage_handoff_and_error_release_without_early_validation(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_pipeline", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        gate = fixture.PipelinedInitGate(capacity=1)
        validating = threading.Event()
        proceed = threading.Event()
        initial2 = threading.Event()
        def first():
            with gate:
                gate.advance(SimpleNamespace(in_transaction=True))
                self.assertEqual(gate.local.stage,"initial")
                gate.advance(SimpleNamespace(in_transaction=False))
                self.assertEqual(gate.local.stage,"validation")
                validating.set()
                self.assertTrue(proceed.wait(5))
                raise ValueError("validation failed")
        def second():
            with gate:
                initial2.set()
                gate.advance(SimpleNamespace(in_transaction=False))
                self.assertEqual(gate.local.stage,"validation")
        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(first)
            try:
                self.assertTrue(validating.wait(5))
                b = pool.submit(second)
                self.assertTrue(initial2.wait(5))
                self.assertFalse(b.done())
            finally:
                proceed.set()
            with self.assertRaisesRegex(ValueError,"validation failed"):
                a.result(timeout=5)
            b.result(timeout=5)
        self.assertTrue(gate.initial.acquire(blocking=False))
        gate.initial.release()
        self.assertTrue(gate.validation.acquire(blocking=False))
        gate.validation.release()


class DeadlinePolicyModelTests(unittest.TestCase):
    def test_notification_burst_is_bounded_and_pending_notification_retained(self):
        spec=importlib.util.spec_from_file_location(
            "allocator_fixture_deadline",ROOT/"tests/nra-allocator-tls-fixture.py")
        fixture=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        for policy in ("deadline-model","notify-fair"):
            q=fixture.FixtureDeadlineQueue(6,policy)
            try:
                timer=q.reserve()
                self.assertTrue(q.arm(timer,0))
                signals=[q.reserve() for _ in range(5)]
                self.assertEqual(q.reserve(),0)
                for token in signals:
                    self.assertTrue(q.notify(token))
                    self.assertTrue(q.arm(token,60))
                order=[q.take() for _ in range(6)]
                expected=([timer,*signals] if policy=="deadline-model" else
                          [*signals[:4],timer,signals[4]])
                self.assertEqual(order,expected)
                self.assertEqual(q.reserve(),0)
                self.assertTrue(q.notify(timer))
                self.assertTrue(q.arm(timer,60))
                self.assertEqual(q.take(),timer)
                self.assertTrue(q.remove(timer))
                self.assertFalse(q.notify(timer))
                self.assertNotEqual(q.reserve(),0)
                q.stop()
                self.assertEqual(q.take(),0)
            finally:
                q.close()


class IdleClassifierTests(unittest.TestCase):
    def test_first_expiry_and_nonidle_keep_full_step(self):
        import threading
        import time
        from types import SimpleNamespace
        from unittest import mock
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_classifier",ROOT/"tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        task = SimpleNamespace(_lock=threading.RLock(),_closed=False,
            _first_step=True,deadline=time.monotonic()+5,
            _idle_probe=mock.Mock(return_value=True))
        self.assertIsNone(fixture.classify_idle(task))
        task._idle_probe.assert_not_called()
        task._first_step=False
        self.assertEqual(fixture.classify_idle(task),1.0)
        task._idle_probe.return_value=False
        self.assertIsNone(fixture.classify_idle(task))
        task.deadline=time.monotonic()-1
        task._idle_probe.reset_mock()
        self.assertIsNone(fixture.classify_idle(task))
        task._idle_probe.assert_not_called()

    def test_observer_native_pending_notification_and_removal(self):
        from drlink_mcp_runtime import open_native_deadline_queue
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_queue",ROOT/"tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        native = open_native_deadline_queue(2)
        if native is None:
            self.skipTest("native queue unavailable")
        profile = fixture.AllocatorStageProfile()
        queue = fixture.ObservedDeadlineQueue(native,profile)
        try:
            token = queue.reserve()
            self.assertTrue(queue.notify(token))
            self.assertTrue(queue.arm(token,1))
            self.assertEqual(queue.take(),token)
            queue.begin(token,"take_to_worker")
            self.assertTrue(queue.notify(token))
            self.assertTrue(queue.arm(token,1))
            self.assertEqual(queue.take(),token)
            self.assertTrue(queue.remove(token))
            self.assertEqual(len(queue.entries),0)
            self.assertEqual(len(queue.taken),0)
            self.assertEqual(len(profile._queue_samples["ready_to_take_notify"]),2)
            self.assertEqual(len(profile._queue_samples["take_to_worker"]),1)
        finally:
            queue.stop()
            queue.close()


class IdleProbeReaderTests(unittest.TestCase):
    def setUp(self):
        from drlink_control_plane import ControlPlane
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_idle_reader", ROOT / "tests/nra-allocator-tls-fixture.py")
        self.fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.fixture)
        self.tmp = tempfile.TemporaryDirectory(prefix="nra-idle-probe-")
        self.addCleanup(self.tmp.cleanup)
        self.plane = ControlPlane(self.tmp.name)
        self.addCleanup(self.plane.close)
        self.machine = "a" * 32
        self.plane.upsert_client(self.machine, label="probe-host")
        self.reader = self.fixture.control_db.IdleClaimProbeReader()
        self.addCleanup(self.reader.close)
        self.path = self.plane.db_file
        self.ident = self.plane._db_ident

    def probe(self, identity=None):
        return self.reader.probe(self.path, self.path, identity or self.ident,
                                 self.machine, lambda: self.fail("unexpected contention"))

    def test_fresh_query_on_reused_read_only_connection(self):
        import sqlite3
        from unittest import mock
        db = self.fixture.control_db
        with mock.patch.object(db, "connect_read_only", wraps=db.connect_read_only) as opened:
            self.assertTrue(self.probe())
            conn = self.reader.entry[2]
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM clients")
            job = self.plane.enqueue_ai_job(
                principal_id=None, endpoint_object_id=None, client_id=self.machine,
                capability="read_file", arguments={"path":"/fixture"},
                patterns=["/fixture"], timeout=30)
            self.assertFalse(self.probe())
            self.plane.conn.execute("DELETE FROM ai_jobs WHERE id=?", (job,))
            self.assertTrue(self.probe())
            self.assertIs(self.reader.entry[2], conn)
            self.assertFalse(conn.in_transaction)
            opened.assert_called_once()
        self.reader.close()
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
        self.assertFalse(self.probe())

    def test_schema_error_and_replacement_discard_reader(self):
        import sqlite3
        self.assertTrue(self.probe())
        old = self.reader.entry[2]
        self.plane.conn.execute("INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'fixture','2026-12-14')")
        self.assertFalse(self.probe())
        self.assertIsNone(self.reader.entry)
        with self.assertRaises(sqlite3.ProgrammingError):
            old.execute("SELECT 1")
        self.plane.conn.execute("DELETE FROM schema_migrations WHERE version=999")
        self.assertTrue(self.probe())
        old = self.reader.entry[2]
        # No retained read transaction; close the fixture reader before
        # moving the database to avoid carrying old WAL state into a restore.
        self.reader.close()
        self.reader = self.fixture.control_db.IdleClaimProbeReader()
        self.addCleanup(self.reader.close)
        copy = self.path.with_name("replacement.db")
        with contextlib.closing(sqlite3.connect(str(copy))) as target:
            self.plane.conn.backup(target)
        self.plane.close()
        os.replace(copy, self.path)
        self.assertFalse(self.probe())
        st = self.path.stat()
        self.assertTrue(self.probe((st.st_dev, st.st_ino)))

    def test_idle_retirement_and_live_inode_replacement(self):
        import sqlite3
        # Use a standalone disposable rollback-journal DB to exercise a
        # retained descriptor across replacement without old WAL companions.
        db = self.fixture.control_db
        path = Path(self.tmp.name) / "probe-only.db"
        replacement = path.with_name("probe-only-new.db")
        for target in (path, replacement):
            with contextlib.closing(sqlite3.connect(str(target))) as conn:
                conn.executescript(
                    "CREATE TABLE schema_migrations(version INTEGER);"
                    "INSERT INTO schema_migrations VALUES(%d);" % db.SCHEMA_VERSION
                    + "CREATE TABLE ai_jobs(status TEXT, client_id TEXT);")
        def identity(target):
            st = target.stat()
            return st.st_dev, st.st_ino
        def probe(ident):
            return self.reader.probe(path, path, ident, self.machine, lambda: False)
        old_identity = identity(path)
        self.assertTrue(probe(old_identity))
        old = self.reader.entry[2]
        os.replace(replacement, path)
        self.assertNotEqual(old_identity, identity(path))
        self.reader.retire_idle()
        self.assertIsNone(self.reader.entry)
        with self.assertRaises(sqlite3.ProgrammingError):
            old.execute("SELECT 1")
        self.assertFalse(probe(old_identity))
        self.assertTrue(probe(identity(path)))
        new = self.reader.entry[2]
        self.reader._last_used -= self.reader.IDLE_SECONDS + 1
        self.reader.retire_idle()
        self.assertIsNone(self.reader.entry)
        with self.assertRaises(sqlite3.ProgrammingError):
            new.execute("SELECT 1")

    def test_contention_falls_back_without_cross_thread_use(self):
        from unittest import mock
        fallback = mock.Mock(return_value=True)
        with self.reader.lock:
            self.assertTrue(self.reader.probe(self.path, self.path, self.ident,
                                               self.machine, fallback))
        fallback.assert_called_once_with()
        self.assertIsNone(self.reader.entry)

class FullyValidatedPoolTests(unittest.TestCase):
    def setUp(self):
        from drlink_control_plane import ControlPlane
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_full_pool", ROOT / "tests/nra-allocator-tls-fixture.py")
        self.fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.fixture)
        self.tmp = tempfile.TemporaryDirectory(prefix="nra-full-pool-")
        self.addCleanup(self.tmp.cleanup)
        self.plane = ControlPlane(self.tmp.name)
        self.addCleanup(self.plane.close)
        self.pool = self.fixture.FullyValidatedConnectionPool()
        self.addCleanup(self.pool.close)
        self.path = self.plane.db_file

    def test_reuse_runs_full_pragmas_repair_integrity_and_rejects_new_schema(self):
        import sqlite3
        from unittest import mock
        db = self.fixture.control_db
        identity, conn = self.pool.checkout(self.path)
        self.pool.release(identity, conn)
        # A migration receipt or schema-cookie skip would miss this repair.
        self.plane.conn.execute("DROP INDEX idx_ai_jobs_claim")
        with mock.patch.object(db, "_apply_pragmas", wraps=db._apply_pragmas) as pragmas, \
             mock.patch.object(db, "initialize", wraps=db.initialize) as init, \
             mock.patch.object(db, "integrity_check", wraps=db.integrity_check) as integrity:
            ident, borrowed = self.pool.checkout(self.path)
            self.assertIs(borrowed, conn)
            self.assertEqual(ident, identity)
            self.assertIsNotNone(borrowed.execute(
                "SELECT name FROM sqlite_master WHERE name='idx_ai_jobs_claim'").fetchone())
            pragmas.assert_called_once_with(conn)
            init.assert_called_once_with(conn)
            integrity.assert_called_once_with(conn)
        self.pool.release(ident, borrowed)
        self.plane.conn.execute(
            "INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'future','2026-12-14')")
        with self.assertRaises(db.SchemaTooNewError):
            self.pool.checkout(self.path)
        self.assertFalse(self.pool.idle)
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_exclusive_checkout_bounds_and_transaction_discard(self):
        import sqlite3
        first = self.pool.checkout(self.path)
        second = self.pool.checkout(self.path)
        third = self.pool.checkout(self.path)
        self.assertEqual(len({id(entry[1]) for entry in (first,second,third)}),3)
        for entry in (first,second,third):
            self.pool.release(*entry)
        self.assertEqual(len(self.pool.idle),2)
        with self.assertRaises(sqlite3.ProgrammingError):
            third[1].execute("SELECT 1")
        entry = self.pool.checkout(self.path)
        entry[1].execute("BEGIN IMMEDIATE")
        entry[1].execute("INSERT INTO system_meta(key,value) VALUES('fixture-uncommitted','bad')")
        self.pool.release(*entry)
        self.assertEqual(len(self.pool.idle),1)
        self.assertIsNone(self.plane.conn.execute(
            "SELECT 1 FROM system_meta WHERE key='fixture-uncommitted'").fetchone())
        with self.assertRaises(sqlite3.ProgrammingError):
            entry[1].execute("SELECT 1")
        self.pool.close()
        self.assertFalse(self.pool.idle)

class EgressMeasurementTests(unittest.TestCase):
    def test_role_cpu_accounting(self):
        spec = importlib.util.spec_from_file_location(
            "egress_measurement", ROOT / "tests/run-nra-egress-policy-comparison.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        before = {
            "parent": dict(pid=10,start_ticks=100,self_cpu_s=1.,waited_cpu_s=3.),
            "worker": dict(pid=11,start_ticks=101,self_cpu_s=2.,waited_cpu_s=0.),
        }
        after = {k:dict(v) for k,v in before.items()}
        after["parent"]["self_cpu_s"] += .25
        after["worker"]["self_cpu_s"] += .5
        self.assertEqual(harness.cpu_split(before,after), {"parent":.25,"worker":.5})
        for role,key,value in (
            ("parent","waited_cpu_s",4.), ("worker","start_ticks",102),
            ("worker","self_cpu_s",1.),
        ):
            with self.subTest(role=role,key=key):
                bad = {k:dict(v) for k,v in after.items()}
                bad[role][key] = value
                with self.assertRaises(RuntimeError):
                    harness.cpu_split(before,bad)
        with self.assertRaises(RuntimeError):
            harness.cpu_split(before,{"parent":after["parent"]})

    def test_spans_preserve_results_and_exceptions(self):
        spec = importlib.util.spec_from_file_location(
            "egress_measurement", ROOT / "tests/run-nra-egress-policy-comparison.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        class Target:
            def action(self, fail=False):
                if fail:
                    raise ValueError("original")
                return 42
        target = Target()
        spans = harness.Spans()
        spans.wrap(target,"action","test")
        self.assertEqual(target.action(),42)
        with self.assertRaisesRegex(ValueError,"original"):
            target.action(True)
        row = spans.snapshot()["test"]
        self.assertEqual(row["calls"],2)
        self.assertGreaterEqual(row["wall_ns"],0)
        self.assertGreaterEqual(row["thread_cpu_ns"],0)


if __name__ == "__main__":
    unittest.main()
