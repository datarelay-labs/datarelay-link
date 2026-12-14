#!/usr/bin/env python3
"""Disposable actual Allocator TLS listener for the NRA load driver.

No installed configuration, public endpoint, enrollment side effect or
mock authorization. The parent creates synthetic enrolled identities and
the real registry, nonce store, signatures, response MAC and policy apply.
"""
import importlib.util
import json
import os
import signal
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager, closing
from collections import deque
from functools import wraps
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_pki
import drlink_control_db as control_db


class FifoAdmission:
    """Experimental in-process scheduling only; the real flock remains authoritative."""
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = deque()

    @contextmanager
    def admit(self):
        turn = threading.Event()
        with self.lock:
            self.pending.append(turn)
            if len(self.pending) == 1:
                turn.set()
        try:
            turn.wait()
            yield
        finally:
            with self.lock:
                head = self.pending[0] is turn
                self.pending.remove(turn)
                if head and self.pending:
                    self.pending[0].set()


def install_fifo_experiment(module, profile):
    original = module.Allocator.ai_nonce_admission
    gate = FifoAdmission()
    @wraps(original)
    @contextmanager
    def scheduled(instance):
        started = time.perf_counter_ns()
        with gate.admit():
            if profile is not None:
                profile.record("ai_fifo_wait", started, False)
            with original(instance) as admission:
                yield admission
    module.Allocator.ai_nonce_admission = scheduled


class IdleProbeReader:
    """Fixture-only exclusive reader; no cached query, authorization or result.

    A contended reader uses the original fresh-connection path. No cursor
    or transaction survives the probe. Only a mode=ro query-only connection
    can be retained, and replacement or validation failure discards it.
    """
    def __init__(self):
        self.lock = threading.Lock()
        self.entry = None
        self.closed = False

    def _discard(self):
        entry, self.entry = self.entry, None
        if entry is not None:
            entry[2].close()

    @staticmethod
    def _identity(path):
        st = path.stat()
        return st.st_dev, st.st_ino

    @staticmethod
    def _scalar(conn, sql, args=()):
        with closing(conn.execute(sql, args)) as cursor:
            return cursor.fetchone()

    def probe(self, path, expected_path, identity, machine_id, fallback):
        if not self.lock.acquire(blocking=False):
            return fallback()
        try:
            if self.closed:
                return False
            if (self.entry is not None and
                    (self.entry[:2] != (path, identity)
                     or self._identity(self.entry[0]) != self.entry[1])):
                self._discard()
            if (path != expected_path or identity is None
                    or self._identity(path) != identity):
                return False
            if self.entry is None:
                conn = control_db.connect_read_only(path=path)
                self.entry = (path, identity, conn)
            conn = self.entry[2]
            cookie = self._scalar(conn, "PRAGMA schema_version")
            if (conn.in_transaction or cookie is None
                    or self._scalar(conn, "PRAGMA query_only")[0] != 1
                    or control_db.current_schema_version(conn) != control_db.SCHEMA_VERSION):
                self._discard()
                return False
            row = self._scalar(conn,
                "SELECT 1 FROM ai_jobs WHERE status='queued' AND client_id=? LIMIT 1",
                (machine_id,))
            if (conn.in_transaction or self._identity(path) != identity
                    or self._scalar(conn, "PRAGMA schema_version") != cookie
                    or control_db.current_schema_version(conn) != control_db.SCHEMA_VERSION):
                self._discard()
                return False
            return row is None
        except (OSError, sqlite3.Error, control_db.ControlPlaneError):
            self._discard()
            return False
        finally:
            self.lock.release()

    def close(self):
        with self.lock:
            self.closed = True
            self._discard()


def install_idle_probe_experiment(module, reader):
    original = module.DeferredAllocatorClaim._idle_probe
    @wraps(original)
    def probe(task):
        path = module.RP.db_path(module.RP.root_from_cfg(task.allocator.cfg))
        return reader.probe(path, task.db_file, task.db_identity,
                            task.auth.machine_id, lambda: original(task))
    module.DeferredAllocatorClaim._idle_probe = probe


class AllocatorStageProfile:
    """Fixture-only aggregate timings; fixed labels, no request values.

    Nested stage totals overlap; they must not be added as exclusive CPU time.
    The recorder is bounded by the fixed stage inventory, not call count.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._rows = {}

    def record(self, name, started, failed):
        elapsed = time.perf_counter_ns() - started
        with self._lock:
            row = self._rows.setdefault(name, {
                "calls": 0, "errors": 0, "wall_total_ns": 0, "wall_max_ns": 0})
            row["calls"] += 1
            row["errors"] += int(failed)
            row["wall_total_ns"] += elapsed
            row["wall_max_ns"] = max(row["wall_max_ns"], elapsed)

    def wrap(self, owner, attr, name):
        original = getattr(owner, attr)

        @wraps(original)
        def measured(*args, **kwargs):
            started = time.perf_counter_ns()
            failed = True
            try:
                value = original(*args, **kwargs)
                failed = False
                return value
            finally:
                self.record(name, started, failed)

        setattr(owner, attr, measured)

    def wrap_registry_lock(self, owner):
        original = owner.registry_lock

        @wraps(original)
        @contextmanager
        def measured(*args, **kwargs):
            started = time.perf_counter_ns()
            acquired = False
            try:
                with original(*args, **kwargs):
                    acquired = True
                    self.record("registry_lock_wait", started, False)
                    held = time.perf_counter_ns()
                    failed = True
                    try:
                        yield
                        failed = False
                    finally:
                        self.record("registry_lock_hold", held, failed)
            finally:
                if not acquired:
                    self.record("registry_lock_wait", started, True)

        owner.registry_lock = measured

    def wrap_writer_scope(self, owner, attr, label, connection):
        """Measure outer writer admission and hold, not nested savepoints."""
        original = getattr(owner, attr)

        @wraps(original)
        @contextmanager
        def measured(instance, *args, **kwargs):
            conn = connection(instance)
            outer = conn is not None and not conn.in_transaction
            if not outer or not kwargs.get("transactional", True):
                with original(instance, *args, **kwargs) as value:
                    yield value
                return
            started = time.perf_counter_ns()
            acquired = False
            held = None
            failed = True
            try:
                with original(instance, *args, **kwargs) as value:
                    acquired = True
                    self.record(label + "_wait", started, False)
                    held = time.perf_counter_ns()
                    yield value
                failed = False
            finally:
                if not acquired:
                    self.record(label + "_wait", started, True)
                else:
                    self.record(label + "_hold", held, failed)

        setattr(owner, attr, measured)

    def wrap_deferred_step(self, owner):
        original = owner.step
        @wraps(original)
        def measured(task):
            kind = ("first" if task._first_step else
                    "expiry" if time.monotonic() >= task.deadline else "wake")
            started = time.perf_counter_ns()
            failed = True
            try:
                result = original(task)
                failed = False
                return result
            finally:
                self.record("deferred_step_" + kind, started, failed)
        owner.step = measured

    def install(self, module):
        from drlink_control_plane import ControlPlane, RequestSpoolMaintenance
        import drlink_control_plane as control
        import drlink_control_db as db

        self.wrap(module, "_open_control_plane", "request_plane_open")
        self.wrap(module.Allocator, "open_ai_request_plane", "ai_init_admitted")
        self.wrap(module, "_close_control_plane", "request_plane_close")
        self.wrap(module.Allocator, "load_nonces", "nonce_load")
        self.wrap(module.Allocator, "save_nonces", "nonce_save")
        self.wrap_registry_lock(module.Allocator)
        self.wrap(module.Allocator, "load_registry", "registry_load")
        self.wrap(module, "validate_registry_invariants", "registry_invariants")
        self.wrap(module.Allocator, "verify_mgmt_against_client", "registry_verify")
        self.wrap(module.MGMT, "verify_signature", "registry_signature")
        self.wrap(module.MGMT, "signed_message", "registry_signed_message")
        self.wrap(module.MGMT_SYNC, "_require_managed_host", "managed_host_lookup")
        self.wrap(module.MGMT_SYNC, "_require_response_key", "response_key_check")
        self.wrap(module.Allocator, "_commit_checked_nonce_data", "nonce_commit")
        self.wrap(module.Allocator, "expire_nonces", "nonce_expiry")
        self.wrap(module.MGMT_SYNC.AllocatorMgmtVerifier, "admit_ai_job", "signed_admission")
        self.wrap(module.MGMT_SYNC, "handle_allocator_http", "management_dispatch")
        self.wrap(module.MGMT_SYNC, "resume_deferred_ai_claim", "deferred_resume")
        self.wrap_deferred_step(module.DeferredAllocatorClaim)
        self.wrap(module.DeferredAllocatorClaim, "_idle_probe", "deferred_idle_probe")
        self.wrap(module.BOUNDED.DeferredRequests, "_resume", "deferred_worker")
        self.wrap(control, "open_control_db", "db_open_initialize")
        self.wrap(db, "integrity_check", "db_integrity_check")
        self.wrap_writer_scope(db.ConnectionWriter, "batch", "schema_writer", lambda w: w.conn)
        self.wrap_writer_scope(ControlPlane, "batch", "plane_writer", lambda p: p.conn)
        self.wrap(db, "connect_read_only", "db_read_only_open")
        self.wrap(db, "_apply_pragmas", "db_pragmas")
        self.wrap(db, "initialize", "db_initialize")
        self.wrap(RequestSpoolMaintenance, "maintain", "spool_schedule")
        self.wrap(ControlPlane, "recover_ai_job_result_spools", "spool_recovery")
        self.wrap(ControlPlane, "sweep_ai_job_result_spools", "spool_sweep")
        self.wrap(ControlPlane, "claim_ai_jobs", "claim")
        self.wrap(ControlPlane, "complete_ai_job", "complete")

    def write(self, path):
        with self._lock:
            data = {"schema": 1, "units": "nanoseconds", "scope": "fixture_wall_inclusive",
                    "stages": {key: dict(row) for key, row in self._rows.items()}}
        pending = path.with_suffix(".tmp")
        pending.write_text(json.dumps(data, sort_keys=True))
        pending.replace(path)


def main(root, record):
    root, record = Path(root).resolve(), Path(record).resolve()
    if record.parent != root or record.name != "fixture-enrollment.json":
        raise RuntimeError("invalid isolated fixture enrollment path")
    spec = importlib.util.spec_from_file_location(
        "nra_actual_allocator", ROOT / "server/frp-port-allocator.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    profile = None
    schedule = os.environ.get("DRLINK_NRA_ADMISSION_SCHEDULE", "flock")
    if schedule not in ("flock", "fifo"):
        raise RuntimeError("invalid fixture scheduling experiment")
    init_value = os.environ.get("DRLINK_NRA_INIT_LIMIT")
    init_limit = int(init_value) if init_value is not None else None
    if init_limit not in (None, 1, 2, 4):
        raise RuntimeError("invalid fixture init limit")
    resume_value = os.environ.get("DRLINK_NRA_RESUME_WORKERS")
    resume_workers = int(resume_value) if resume_value is not None else None
    if resume_workers not in (None, 4, 8):
        raise RuntimeError("invalid fixture resume worker count")
    idle_reuse = os.environ.get("DRLINK_NRA_IDLE_PROBE_REUSE", "0")
    if idle_reuse not in ("0", "1"):
        raise RuntimeError("invalid fixture idle probe experiment")
    if schedule == "fifo" or init_limit is not None or resume_workers is not None or idle_reuse == "1":
        if (os.geteuid() == 0 or root.stat().st_uid != os.geteuid()
                or root.parent != Path("/tmp").resolve()
                or not root.name.startswith("drlink-nra-mcp-")
                or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
            raise RuntimeError("scheduling experiment requires the isolated nonroot fixture")
    idle_reader = IdleProbeReader() if idle_reuse == "1" else None
    if idle_reader is not None:
        install_idle_probe_experiment(module, idle_reader)
    if os.environ.get("DRLINK_NRA_ALLOCATOR_PROFILE") == "1":
        profile = AllocatorStageProfile()
        profile.install(module)
    if schedule == "fifo":
        install_fifo_experiment(module, profile)
    if resume_workers is not None:
        module.BOUNDED.DeferredRequests.MAX_RESUME_WORKERS = resume_workers
    cfg = {
        "control_plane_root": str(root),
        "registry_file": str(root / "registry.json"),
        "enrollments_dir": str(root / "enrollments"),
        "token_file": str(root / "fixture-token"),
    }
    config = root / "allocator-fixture.json"
    config.write_text(json.dumps(cfg))
    config.chmod(0o600)
    allocator = module.Allocator(str(config))
    if init_limit is not None:
        allocator._ai_init_gate = threading.BoundedSemaphore(init_limit)
    state = module.empty_registry()
    for machine, pub, mac, name in json.loads(record.read_text()):
        state["clients"][machine] = {
            "hostname": name, "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
    module.atomic_write_json(cfg["registry_file"], state)
    pki = frp_pki.ensure_pki(str(root / "pki"), "127.0.0.1")
    context = module.allocator_ssl_context({
        "tls_server_cert": pki["server_crt"],
        "tls_server_key": pki["server_key"],
    })
    server = module.make_allocator_server(allocator, "127.0.0.1", 0, context)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    thread = None
    try:
        server.enable_native_ingress()
        server.enable_native_deferred()
        if (server.native_accept is None or server.native_framed_stream is None
                or server.native_deferred is None):
            raise RuntimeError("actual native management paths are unavailable")
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": .05})
        thread.start()
        ready = root / "management-ready"
        pending = root / "management-ready.tmp"
        pending.write_text("https://127.0.0.1:%d" % server.server_address[1])
        pending.replace(ready)
        stop.wait()
    finally:
        try:
            if thread is not None:
                server.shutdown()
                thread.join(timeout=5)
                if thread.is_alive():
                    raise RuntimeError("allocator fixture listener did not stop")
        finally:
            try:
                server.server_close()
            finally:
                try:
                    if idle_reader is not None:
                        idle_reader.close()
                finally:
                    if profile is not None:
                        profile.write(root / "allocator-profile.json")


if __name__ == "__main__":
    main(*sys.argv[1:])
