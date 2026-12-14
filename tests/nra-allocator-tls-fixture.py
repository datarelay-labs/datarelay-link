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
from contextlib import contextmanager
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
        started = (time.perf_counter_ns(), time.thread_time_ns())
        with gate.admit():
            if profile is not None:
                profile.record("ai_fifo_wait", started, False)
            with original(instance) as admission:
                yield admission
    module.Allocator.ai_nonce_admission = scheduled


class PriorityInitGate:
    """Fixture-only two-permit scheduler, bounded urgent burst and FIFO lanes.

    The urgent lane is only an already-admitted deferred Claim's non-idle
    wake. It cannot authorize or skip any database work. A normal request
    waiting alongside urgent ones is admitted after at most two urgent grants.
    """
    def __init__(self, urgent, capacity=2):
        self.urgent = urgent
        self.capacity = capacity
        self.available = capacity
        self.cond = threading.Condition()
        self.pending = {False: deque(), True: deque()}
        self.burst = 0

    def _lane(self):
        if self.pending[True] and (not self.pending[False] or self.burst < 2):
            return True
        return False

    def __enter__(self):
        lane = bool(self.urgent())
        token = object()
        with self.cond:
            self.pending[lane].append(token)
            try:
                self.cond.wait_for(lambda: self.available > 0
                                   and self._lane() == lane
                                   and self.pending[lane][0] is token)
            except BaseException:
                self.pending[lane].remove(token)
                self.cond.notify_all()
                raise
            self.pending[lane].popleft()
            self.available -= 1
            self.burst = min(2, self.burst + 1) if lane else 0
            self.cond.notify_all()
        return self

    def __exit__(self, *exc):
        with self.cond:
            self.available += 1
            if self.available > self.capacity:
                raise RuntimeError("fixture initialization permit over-release")
            self.cond.notify_all()


def install_priority_init_experiment(module, allocator):
    local = threading.local()
    original_step = module.DeferredAllocatorClaim.step
    original_probe = module.DeferredAllocatorClaim._idle_probe

    @wraps(original_step)
    def step(task):
        local.urgent = False
        try:
            return original_step(task)
        finally:
            local.urgent = False

    @wraps(original_probe)
    def probe(task):
        idle = original_probe(task)
        # A read hint is scheduling information only. Any non-idle/error
        # still requires exactly the original fully validated resume.
        local.urgent = not idle and time.monotonic() < task.deadline
        return idle

    module.DeferredAllocatorClaim.step = step
    module.DeferredAllocatorClaim._idle_probe = probe
    allocator._ai_init_gate = PriorityInitGate(lambda: getattr(local, "urgent", False))


class PipelinedInitGate:
    """Fixture-only two-stage initialization with bounded full validation.

    The first stage admits the existing connection/PRAGMA/schema repair
    (two permits). Only AFTER its outer writer transaction ends does the
    existing integrity check enter the second stage (two permits). The
    request plane is never published early; both stages still run in full.
    """
    def __init__(self, capacity=2):
        self.initial = threading.BoundedSemaphore(capacity)
        self.validation = threading.BoundedSemaphore(capacity)
        self.local = threading.local()

    def __enter__(self):
        if getattr(self.local,"stage",None) is not None:
            raise RuntimeError("nested fixture pipeline initialization")
        self.initial.acquire()
        self.local.stage = "initial"
        return self

    def advance(self, conn):
        if getattr(self.local,"stage",None) == "initial" and not conn.in_transaction:
            self.validation.acquire()
            self.local.stage = "validation"
            self.initial.release()

    def __exit__(self, *exc):
        stage, self.local.stage = self.local.stage, None
        if stage == "initial":
            self.initial.release()
        elif stage == "validation":
            self.validation.release()
        else:
            raise RuntimeError("missing fixture pipeline permit")


def install_pipeline_init_experiment(allocator):
    gate = PipelinedInitGate()
    original = control_db.integrity_check
    @wraps(original)
    def integrity(conn):
        gate.advance(conn)
        return original(conn)
    control_db.integrity_check = integrity
    allocator._ai_init_gate = gate


class FullyValidatedConnectionPool:
    """Isolated experiment: reuse only raw SQLite connections.

    Every checkout runs the original persistent PRAGMAs, schema repair and
    integrity/FK validation. No ControlPlane, transaction, authorization,
    nonce, job data or migration receipt is shared between requests.
    """
    def __init__(self, capacity=2):
        self.capacity = capacity
        self.lock = threading.Lock()
        self.idle = []
        self.closed = False

    @staticmethod
    def identity(path):
        st = path.stat()
        return path, st.st_dev, st.st_ino

    def checkout(self, path):
        identity = self.identity(path)
        conn = None
        with self.lock:
            if self.closed:
                raise RuntimeError("fixture connection pool closed")
            while self.idle:
                saved, candidate = self.idle.pop()
                if saved == identity and not candidate.in_transaction:
                    conn = candidate
                    break
                candidate.close()
        fresh = conn is None
        if fresh:
            conn = control_db.connect(path=path, create=False)
        try:
            # The fresh connection path already performs these checks.
            # A borrowed connection executes exactly the same initialization.
            if not fresh:
                control_db._apply_pragmas(conn)
                found = control_db.current_schema_version(conn)
                if found > control_db.SCHEMA_VERSION:
                    raise control_db.SchemaTooNewError(found, control_db.SCHEMA_VERSION)
            if hasattr(conn, control_db._AI_JOBS_SCHEMA_MARK):
                delattr(conn, control_db._AI_JOBS_SCHEMA_MARK)
            control_db.initialize(conn)
            if conn.in_transaction or self.identity(path) != identity:
                raise RuntimeError("fixture DB changed during full validation")
            return identity, conn
        except BaseException:
            conn.close()
            raise

    def release(self, identity, conn):
        keep = False
        try:
            if not conn.in_transaction and self.identity(identity[0]) == identity:
                with self.lock:
                    if not self.closed and len(self.idle) < self.capacity:
                        self.idle.append((identity, conn))
                        keep = True
        finally:
            if not keep:
                conn.close()

    def close(self):
        with self.lock:
            self.closed = True
            entries, self.idle = self.idle, []
        for _, conn in entries:
            conn.close()


def install_full_connection_experiment(module, pool):
    import drlink_control_plane as control
    local = threading.local()
    original_open = control.open_control_db
    original_request = module.Allocator.open_ai_request_plane
    original_close = module._close_control_plane

    @wraps(original_open)
    def open_db(root=None, *, create=True):
        if not getattr(local, "active", False):
            return original_open(root, create=create)
        if getattr(local, "entry", None) is not None:
            raise RuntimeError("fixture nested initialization")
        local.entry = pool.checkout(control_db.db_path(root))
        return local.entry[1]

    @wraps(original_request)
    def open_request(allocator):
        if getattr(local, "active", False):
            raise RuntimeError("fixture nested request")
        local.active = True
        local.entry = None
        plane = None
        try:
            plane = original_request(allocator)
            entry = local.entry
            if plane is not None and entry is not None:
                if (plane.conn is not entry[1] or
                        (plane.db_file, *plane._db_ident) != entry[0]):
                    original_close(plane, "fixture changed connection")
                    raise RuntimeError("fixture invalid request connection")
                plane._fixture_full_connection_entry = entry
                local.entry = None
            return plane
        finally:
            entry, local.entry = local.entry, None
            local.active = False
            if entry is not None:
                entry[1].close()

    @wraps(original_close)
    def close_request(plane, context):
        entry = getattr(plane, "_fixture_full_connection_entry", None)
        if entry is None or plane.conn is not entry[1]:
            original_close(plane, context)
            if entry is not None:
                entry[1].close()
            return
        # Dispose the entire request plane, including any private worker
        # connections, before releasing its original primary connection.
        del plane._fixture_full_connection_entry
        plane.conn = None
        try:
            plane.close()
        except BaseException:
            entry[1].close()
            raise
        pool.release(*entry)

    control.open_control_db = open_db
    module.Allocator.open_ai_request_plane = open_request
    module._close_control_plane = close_request


class FixtureDeadlineQueue:
    """Opaque-token queue model for policy A/B, not a native qualification.

    Baseline reproduces native earliest armed deadline ordering. Candidate
    favors notified tokens, but at most four consecutive notifications
    ahead of an already-due timer. Same token capacity, single owner, and
    pre-arm/disarmed notification retention in both modes.
    """
    def __init__(self,capacity,policy):
        self.capacity,self.policy=capacity,policy
        self.cond=threading.Condition()
        self.entries={}
        self.next=1
        self.stopped=False
        self.burst=0

    def reserve(self):
        with self.cond:
            if self.stopped or len(self.entries)>=self.capacity:
                return 0
            token=self.next
            self.next+=1
            self.entries[token]=[None,None]
            return token

    def arm(self,token,delay):
        with self.cond:
            entry=self.entries.get(token)
            if self.stopped or entry is None or entry[0] is not None:
                return False
            entry[0]=time.monotonic_ns()+max(0,min(60000,int(delay*1000)))*1000000
            self.cond.notify()
            return True

    def notify(self,token):
        with self.cond:
            entry=self.entries.get(token)
            if self.stopped or entry is None:
                return False
            if entry[1] is None:
                entry[1]=time.monotonic_ns()
            self.cond.notify()
            return True

    def take(self):
        with self.cond:
            while not self.stopped:
                now=time.monotonic_ns()
                armed=[(d,t,n) for t,(d,n) in self.entries.items() if d is not None]
                ready=[(d,t) for d,t,n in armed if n is not None or d<=now]
                if ready:
                    token=min(ready)[1]
                    if self.policy=="notify-fair":
                        notifications=[(n,t) for d,t,n in armed if n is not None]
                        timers=[(d,t) for d,t,n in armed if n is None and d<=now]
                        if notifications and (not timers or self.burst<4):
                            token=min(notifications)[1]
                            self.burst=min(4,self.burst+1)
                        elif timers:
                            token=min(timers)[1]
                            self.burst=0
                    self.entries[token]=[None,None]
                    return token
                next_due=min((d for d,t,n in armed),default=None)
                self.cond.wait(None if next_due is None else max(0,(next_due-now)/1e9))
            return 0

    def remove(self,token):
        with self.cond:
            existed=self.entries.pop(token,None) is not None
            self.cond.notify()
            return existed

    def stop(self):
        with self.cond:
            self.stopped=True
            self.cond.notify_all()

    def close(self):
        self.stop()


def install_deadline_policy_experiment(policy):
    import drlink_mcp_runtime as runtime
    runtime.open_native_deadline_queue=lambda capacity: FixtureDeadlineQueue(capacity,policy)


class ObservedDeadlineQueue:
    """Bounded fixture observations of readiness and worker residence.

    Native take is the sole dequeue authority. Timestamps at the Python
    boundary approximate its linearization point; no queue contents or job
    identity escape the fixture. Notifications during a disarmed interval
    are retained, just as in the native queue.
    """
    def __init__(self, queue, profile):
        self.queue, self.profile = queue, profile
        self.lock = threading.Lock()
        self.entries = {}
        self.taken = {}

    def __getattr__(self, name):
        return getattr(self.queue, name)

    def reserve(self):
        with self.lock:
            token = self.queue.reserve()
            if token:
                self.entries[token] = [None, None, None]
            return token

    def arm(self, token, delay):
        with self.lock:
            start = time.perf_counter_ns()
            result = self.queue.arm(token, delay)
            if result and token in self.entries:
                self.entries[token][0] = start + max(0, int(delay*1000))*1000000
                self.entries[token][2] = start
                self.taken.pop(token, None)
            return result

    def notify(self, token):
        with self.lock:
            start = time.perf_counter_ns()
            result = self.queue.notify(token)
            if result and token in self.entries and self.entries[token][1] is None:
                self.entries[token][1] = start
            return result

    def take(self):
        token = self.queue.take()
        end = time.perf_counter_ns()
        if token:
            with self.lock:
                entry = self.entries.get(token)
                if entry is not None:
                    due, signal, armed_at = entry
                    ready = [(stamp, kind) for stamp,kind in
                             ((due,"timer"),(max(signal,armed_at) if signal is not None and armed_at is not None else None,"notify"))
                             if stamp is not None and stamp<=end]
                    if ready:
                        stamp, kind = min(ready)
                        self.profile.observe_queue("ready_to_take_"+kind, end-stamp)
                    self.entries[token] = [None, signal if signal is not None and signal>end else None, None]
                    self.taken[token] = end
        return token

    def begin(self, token, label):
        with self.lock:
            stamp = self.taken.get(token)
        if stamp is not None:
            self.profile.observe_queue(label, time.perf_counter_ns()-stamp)

    def remove(self, token):
        with self.lock:
            self.entries.pop(token,None)
            self.taken.pop(token,None)
            return self.queue.remove(token)


def classify_idle(task):
    """A read-only scheduling hint, never a response or authorization."""
    with task._lock:
        if task._closed or task._first_step or time.monotonic() >= task.deadline:
            return None
        if not task._idle_probe():
            return None
        remaining = task.deadline-time.monotonic()
        return min(1.0,remaining) if remaining>0 else None


def install_idle_classifier_experiment(module, profile):
    # Only one dispatcher may own a disarmed token. Keep the original bounded
    # pool and claim/active admission for every full step; an idle hint may
    # rearm without occupying one of those permits. There is no new backlog.
    owner = module.BOUNDED.DeferredRequests

    def dispatch(coordinator):
        while True:
            token = coordinator.queue.take()
            if not token:
                return
            with coordinator._lock:
                task = coordinator._tasks.get(token)
                closing = coordinator._closed
            if task is None or closing:
                coordinator.cancel(token)
                continue
            started = (time.perf_counter_ns(),time.thread_time_ns())
            delay = None
            failed = True
            try:
                delay = classify_idle(task)
                failed = False
            except Exception as exc:
                # Error must go through the original full validated step.
                module.BOUNDED._LOG.warning("fixture idle classification failed (%s)",type(exc).__name__)
            finally:
                if profile is not None:
                    profile.record("idle_classifier_idle" if delay is not None else "idle_classifier_full",started,failed)
            if delay is not None:
                if profile is not None:
                    coordinator.queue.begin(token,"take_to_idle_rearm")
                coordinator.arm(token,delay)
                continue
            coordinator._workers.acquire()
            if not coordinator.server.try_claim_work():
                coordinator._workers.release()
                coordinator.arm(token,.01)
                continue
            if not coordinator.server._slot_sem.acquire(timeout=.1):
                coordinator.server.release_claim_work()
                coordinator._workers.release()
                coordinator.arm(token,.01)
                continue
            with coordinator._lock:
                live = coordinator._tasks.get(token) is task and not coordinator._closed
            if not live:
                coordinator.server._slot_sem.release()
                coordinator.server.release_claim_work()
                coordinator._workers.release()
                coordinator.cancel(token)
                continue
            try:
                coordinator._pool.submit(coordinator._resume,token,task)
            except RuntimeError:
                coordinator.server._slot_sem.release()
                coordinator.server.release_claim_work()
                coordinator._workers.release()
                coordinator.cancel(token)

    owner._dispatch = dispatch


def summarize_scope_intervals(intervals):
    """Sweep fixture-local monotonic outer scopes; not SQLite lock tracing.

    Scope hold includes wrapper/commit/cleanup time. Overlap therefore does
    not establish concurrent SQLite writers. No raw timestamps are exported.
    """
    events = {}
    stages = {}
    for label, spans in sorted(intervals.items()):
        stages[label] = {"count": len(spans), "union_ns": 0, "peak": 0}
        for start, end in spans:
            if end < start:
                raise ValueError("reversed scope interval")
            if end == start:
                continue
            for point, delta in ((start, 1), (end, -1)):
                changes = events.setdefault(point, {})
                changes[label] = changes.get(label, 0) + delta
    active = {label: 0 for label in stages}
    pairs = {}
    union = overlap = peak = 0
    previous = min(events, default=0)
    start = previous
    for point, changes in sorted(events.items()):
        duration = point - previous
        present = [label for label, count in active.items() if count]
        total = sum(active.values())
        if total:
            union += duration
            overlap += duration if total > 1 else 0
            peak = max(peak, total)
        for index, label in enumerate(present):
            stages[label]["union_ns"] += duration
            stages[label]["peak"] = max(stages[label]["peak"], active[label])
            for other in present[index+1:]:
                key = label + "/" + other
                pairs[key] = pairs.get(key, 0) + duration
        for label, delta in changes.items():
            active[label] += delta
        previous = point
    return {"window_ns": previous-start, "scope_union_ns": union,
            "scope_overlap_ns": overlap, "peak_active_scopes": peak,
            "by_stage": stages, "pair_overlap_ns": pairs}


class AllocatorStageProfile:
    """Fixture-only aggregate timings; fixed labels, no request values.

    Nested stage totals overlap; they must not be added as exclusive CPU time.
    The recorder is bounded by the fixed stage inventory, not call count.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._rows = {}
        self._jobs = {}
        self._queue_samples = {}
        self._scope_intervals = {}
        self._init_context = threading.local()

    def observe_queue(self, label, elapsed_ns):
        with self._lock:
            row = self._queue_samples.setdefault(label, [])
            # Bounded samples; explicit failure rather than silent truncation.
            if len(row)>=100000:
                raise RuntimeError("fixture queue observation limit exceeded")
            row.append(max(0,elapsed_ns))

    def install_queue_profile(self, module):
        import drlink_mcp_runtime as runtime
        original = runtime.open_native_deadline_queue
        def open_queue(capacity):
            queue = original(capacity)
            return ObservedDeadlineQueue(queue,self) if queue is not None else None
        runtime.open_native_deadline_queue = open_queue
        owner = module.BOUNDED.DeferredRequests
        resume = owner._resume
        @wraps(resume)
        def measured(coordinator,token,task):
            coordinator.queue.begin(token,"take_to_worker")
            return resume(coordinator,token,task)
        owner._resume = measured

    def record(self, name, started, failed):
        elapsed = time.perf_counter_ns() - started[0]
        cpu = time.thread_time_ns() - started[1]
        with self._lock:
            row = self._rows.setdefault(name, {
                "calls": 0, "errors": 0, "wall_total_ns": 0, "wall_max_ns": 0,
                "thread_cpu_total_ns": 0, "thread_cpu_max_ns": 0})
            row["calls"] += 1
            row["errors"] += int(failed)
            row["wall_total_ns"] += elapsed
            row["wall_max_ns"] = max(row["wall_max_ns"], elapsed)
            row["thread_cpu_total_ns"] += cpu
            row["thread_cpu_max_ns"] = max(row["thread_cpu_max_ns"], cpu)
            if name in ("ai_init_before_open", "ai_init_open_service",
                        "schema_writer_wait", "schema_writer_hold",
                        "plane_writer_wait", "plane_writer_hold"):
                spans = self._scope_intervals.setdefault(name, [])
                if len(spans) >= 100000:
                    raise RuntimeError("fixture scope observation limit exceeded")
                spans.append((started[0], started[0]+elapsed))

    def wrap(self, owner, attr, name):
        original = getattr(owner, attr)

        @wraps(original)
        def measured(*args, **kwargs):
            started = (time.perf_counter_ns(), time.thread_time_ns())
            failed = True
            previous_init = getattr(self._init_context, "started", None)
            paired_open = name == "request_plane_open" and previous_init is not None
            if name == "ai_init_admitted":
                self._init_context.started = started
            elif paired_open:
                self._init_context.started = None
                # Includes the actual init gate wait and wrapper entry, not
                # a direct semaphore instrumentation or exact lock timestamp.
                self.record("ai_init_before_open", previous_init, False)
            try:
                value = original(*args, **kwargs)
                if name in ("claim", "complete"):
                    end = time.perf_counter_ns()
                    with self._lock:
                        if name == "claim":
                            for job in value:
                                self._jobs.setdefault(job["id"], {}).update(
                                    claim_start=started[0], claim_return=end)
                        else:
                            job_id = args[1] if len(args)>1 else kwargs["job_id"]
                            self._jobs.setdefault(job_id, {}).update(
                                completion_server_start=started[0], completion_server_return=end)
                failed = False
                return value
            finally:
                if name == "ai_init_admitted":
                    self._init_context.started = previous_init
                if paired_open:
                    self.record("ai_init_open_service", started, failed)
                self.record(name, started, failed)

        setattr(owner, attr, measured)

    def wrap_registry_lock(self, owner):
        original = owner.registry_lock

        @wraps(original)
        @contextmanager
        def measured(*args, **kwargs):
            started = (time.perf_counter_ns(), time.thread_time_ns())
            acquired = False
            try:
                with original(*args, **kwargs):
                    acquired = True
                    self.record("registry_lock_wait", started, False)
                    held = (time.perf_counter_ns(), time.thread_time_ns())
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
            started = (time.perf_counter_ns(), time.thread_time_ns())
            acquired = False
            held = None
            failed = True
            try:
                with original(instance, *args, **kwargs) as value:
                    acquired = True
                    self.record(label + "_wait", started, False)
                    held = (time.perf_counter_ns(), time.thread_time_ns())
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
            started = (time.perf_counter_ns(), time.thread_time_ns())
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
        self.install_queue_profile(module)
        self.wrap(control, "open_control_db", "db_open_initialize")
        self.wrap(db, "integrity_check", "db_integrity_check")
        self.wrap_writer_scope(db.ConnectionWriter, "batch", "schema_writer", lambda w: w.conn)
        self.wrap_writer_scope(ControlPlane, "batch", "plane_writer", lambda p: p.conn)
        self.wrap(db, "connect_read_only", "db_read_only_open")
        self.wrap(db, "_apply_pragmas", "db_pragmas")
        self.wrap(db, "initialize", "db_initialize")
        self.wrap(db, "connect", "db_connect")
        self.wrap(db, "execute_schema_script", "schema_script")
        self.wrap(db, "ensure_ai_auth_schema", "schema_ai_auth")
        self.wrap(db, "ensure_agent_lifecycle_schema", "schema_agent_lifecycle")
        self.wrap(db, "ensure_ai_jobs_safety_schema", "schema_ai_jobs_safety")
        import drlink_v24 as v24
        self.wrap(v24, "ensure_v2_schema", "schema_v2")
        self.wrap(ControlPlane, "_claim_ai_jobs_in_batch", "claim_in_batch")
        self.wrap(module.MGMT_SYNC, "server_claim_ai_jobs", "claim_dispatch")
        self.wrap(RequestSpoolMaintenance, "maintain", "spool_schedule")
        self.wrap(ControlPlane, "recover_ai_job_result_spools", "spool_recovery")
        self.wrap(ControlPlane, "sweep_ai_job_result_spools", "spool_sweep")
        self.wrap(ControlPlane, "claim_ai_jobs", "claim")
        self.wrap(ControlPlane, "complete_ai_job", "complete")

    def write(self, path):
        with self._lock:
            data = {"schema": 1, "units": "nanoseconds", "scope": "fixture_wall_and_thread_cpu_inclusive",
                    "stages": {key: dict(row) for key, row in self._rows.items()},
                    "job_timeline": self._jobs,
                    "contention_scopes": summarize_scope_intervals(self._scope_intervals),
                    "queue_residence": {label: {"count":len(values),
                        "p50_ms":round(sorted(values)[int(.5*(len(values)-1))]/1e6,3),
                        "p95_ms":round(sorted(values)[int(.95*(len(values)-1))]/1e6,3),
                        "max_ms":round(max(values)/1e6,3)}
                        for label,values in self._queue_samples.items() if values}}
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
    idle_reuse = os.environ.get("DRLINK_NRA_IDLE_PROBE_REUSE")
    if idle_reuse not in (None, "0", "1"):
        raise RuntimeError("invalid fixture idle probe experiment")
    full_reuse = os.environ.get("DRLINK_NRA_FULL_DB_REUSE", "0")
    if full_reuse not in ("0", "1"):
        raise RuntimeError("invalid fixture full validation connection experiment")
    priority_init = os.environ.get("DRLINK_NRA_PRIORITY_INIT", "0")
    if priority_init not in ("0", "1") or (priority_init == "1" and init_limit is not None):
        raise RuntimeError("invalid fixture priority initialization experiment")
    pipeline_init = os.environ.get("DRLINK_NRA_PIPELINE_INIT", "0")
    if pipeline_init not in ("0", "1") or (pipeline_init == "1" and
            (priority_init == "1" or init_limit is not None or full_reuse == "1")):
        raise RuntimeError("invalid fixture pipeline initialization experiment")
    idle_classifier = os.environ.get("DRLINK_NRA_IDLE_CLASSIFIER","0")
    if idle_classifier not in ("0","1"):
        raise RuntimeError("invalid fixture idle classification experiment")
    deadline_policy = os.environ.get("DRLINK_NRA_DEADLINE_POLICY","native")
    if deadline_policy not in ("native","deadline-model","notify-fair"):
        raise RuntimeError("invalid fixture deadline policy")
    application_id = os.environ.get("DRLINK_NRA_APPLICATION_ID", "conditional")
    if application_id not in ("conditional", "legacy"):
        raise RuntimeError("invalid fixture application ID experiment")
    if application_id == "legacy" or deadline_policy != "native" or idle_classifier == "1" or schedule == "fifo" or init_limit is not None or resume_workers is not None or idle_reuse is not None or full_reuse == "1" or priority_init == "1" or pipeline_init == "1":
        if (os.geteuid() == 0 or root.stat().st_uid != os.geteuid()
                or root.parent != Path("/tmp").resolve()
                or not root.name.startswith("drlink-nra-mcp-")
                or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
            raise RuntimeError("scheduling experiment requires the isolated nonroot fixture")
    if application_id == "legacy":
        # Reproduce the historical unconditional header write, fixture only.
        control_db._ensure_application_id = lambda conn: conn.execute(
            "PRAGMA application_id = %s" % control_db.APPLICATION_ID)
    full_pool = FullyValidatedConnectionPool() if full_reuse == "1" else None
    if full_pool is not None:
        install_full_connection_experiment(module, full_pool)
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
    if priority_init == "1":
        install_priority_init_experiment(module, allocator)
    if pipeline_init == "1":
        install_pipeline_init_experiment(allocator)
    if deadline_policy != "native":
        install_deadline_policy_experiment(deadline_policy)
    if os.environ.get("DRLINK_NRA_ALLOCATOR_PROFILE") == "1":
        profile = AllocatorStageProfile()
        profile.install(module)
    if idle_classifier == "1":
        install_idle_classifier_experiment(module,profile)
    if schedule == "fifo":
        install_fifo_experiment(module, profile)
    if resume_workers is not None:
        module.BOUNDED.DeferredRequests.MAX_RESUME_WORKERS = resume_workers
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
    if idle_reuse == "0":
        server.idle_probe_reader.close()
        server.idle_probe_reader = None
    elif idle_reuse == "1" and server.idle_probe_reader is None:
        raise RuntimeError("product idle probe reader is unavailable")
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
                    if full_pool is not None:
                        full_pool.close()
                finally:
                    if profile is not None:
                        profile.write(root / "allocator-profile.json")


if __name__ == "__main__":
    main(*sys.argv[1:])
