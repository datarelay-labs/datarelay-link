#!/usr/bin/env python3
"""Shared Controlled Egress runtime primitives (DNS / connect / HE / relay).

Used by the HTTP/HTTPS forward-proxy gateway and Fixed TCP Egress runtime.
Internet Access policy authority is the SQLite control plane via
drlink_runtime_policy; destination DNS/SSRF validation remains here.
"""
from __future__ import annotations

import importlib.util
import ctypes
import ipaddress
import json
import os
import platform
import select
import socket
import ssl
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Optional

ROOT = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")

CONNECT_TIMEOUT = 10.0
IDLE_TIMEOUT = 120.0
HAPPY_EYEBALLS_DELAY = 0.25
MAX_CONNECT_CANDIDATES = 8
OUTBOUND_CONNECT_ATTEMPTS = int(
    os.environ.get("FRP_EGRESS_OUTBOUND_CONNECT_ATTEMPTS", "64")
)
_OUTBOUND_CONNECT_SEM = threading.BoundedSemaphore(max(1, OUTBOUND_CONNECT_ATTEMPTS))
# One destination that does not answer leaves the other attempts to the others.
DESTINATION_CONNECT_SHARE = 4
# One source gets a quarter of these places and of the connections being set up. That has to be as many as the
# connections one source may have (32), or a browser that opens them together is refused.
DEFAULT_DNS_PENDING_LIMIT = 128
SETUP_WORKERS = 128
DEFAULT_DNS_WORKERS = 8
DNS_RESERVED_FACTOR = 4  # threads at most, as a multiple of the workers, with one for each further source
DNS_TIMEOUT = 5.0
DNS_POSITIVE_TTL = 30.0
DNS_NEGATIVE_TTL = 10.0
RELAY_BUF = 65536
RELAY_MAX_BUFFER = 256 * 1024
SESSION_REVALIDATE_INTERVAL = 2.0
AUDIT_HOSTNAME_REDACTED = "<invalid-or-redacted>"


_NATIVE_RELAY = None
_NATIVE_RELAY_CHECKED = False
_NATIVE_RELAY_LOCK = threading.Lock()
# Fixed-cardinality, per-process counters. No session IDs, addresses or payloads.
_RELAY_METRICS_LOCK = threading.Lock()
_RELAY_METRICS = dict.fromkeys((
    "rust_started", "rust_finished", "rust_failed",
    "python_explicit_started", "python_auto_fallback_started",
    "rust_required_unavailable", "python_tls_started",
), 0)


class NativeAcceptServerMixin:
    """Socketserver adapter; Rust owns accept, Python retains admission/setup."""
    _native_ingress = None

    def enable_native_accept(self, worker):
        if self._native_ingress is not None:
            raise RuntimeError("native listener already registered")
        self._native_ingress = worker.register_listener(self.socket)

    def fileno(self):
        if self._native_ingress is not None:
            return self._native_ingress.fileno()
        return super().fileno()

    def get_request(self):
        if self._native_ingress is not None:
            return self._native_ingress.take()
        return super().get_request()

    def server_close(self):
        try:
            if self._native_ingress is not None:
                self._native_ingress.close()
        finally:
            super().server_close()


def relay_runtime_snapshot() -> dict[str, int]:
    """Return a detached cumulative snapshot; reset only at process restart.

    rust_finished includes rust_failed; Python counters count dispatches.
    An explicit native load failure is never counted as Python fallback.
    """
    with _RELAY_METRICS_LOCK:
        return dict(_RELAY_METRICS)


def _relay_metric(key: str) -> None:
    with _RELAY_METRICS_LOCK:
        _RELAY_METRICS[key] += 1


def _relay_native_finished(code: int) -> None:
    with _RELAY_METRICS_LOCK:
        _RELAY_METRICS["rust_finished"] += 1
        if code == 4:
            _RELAY_METRICS["rust_failed"] += 1


def _native_relay():
    """Load the optional packaged Rust data-plane library once.

    `DRLINK_EGRESS_RUNTIME=python` is the scoped rollback switch. `rust`
    requires the native library and fails closed when it is unavailable;
    `auto` uses Rust only when the verified packaged library is present.
    """
    global _NATIVE_RELAY, _NATIVE_RELAY_CHECKED
    mode = os.environ.get("DRLINK_EGRESS_RUNTIME", "auto").strip().lower()
    if mode == "python":
        return None
    if mode not in ("auto", "rust"):
        raise ValueError("DRLINK_EGRESS_RUNTIME must be auto, python or rust")
    with _NATIVE_RELAY_LOCK:
        if _NATIVE_RELAY_CHECKED:
            return _NATIVE_RELAY
        _NATIVE_RELAY_CHECKED = True
        here = Path(__file__).resolve().parent
        configured = os.environ.get("DRLINK_EGRESS_NATIVE_LIBRARY", "").strip()
        candidates = [Path(configured)] if configured else []
        machine = platform.machine().lower()
        if sys.platform.startswith("linux") and machine in ("x86_64", "amd64"):
            target = "x86_64-unknown-linux-gnu"
        elif sys.platform.startswith("linux") and machine in ("aarch64", "arm64"):
            target = "aarch64-unknown-linux-gnu"
        elif sys.platform == "darwin" and machine in ("arm64", "aarch64"):
            target = "aarch64-apple-darwin"
        elif sys.platform == "darwin" and machine in ("x86_64", "amd64"):
            target = "x86_64-apple-darwin"
        else:
            target = ""
        if target:
            extension = ".dylib" if sys.platform == "darwin" else ".so"
            candidates.append(here / "native" / target / ("libdrlink_egress" + extension))
        candidates.extend((
            here / "native" / "libdrlink_egress.so",
            here / "native" / "libdrlink_egress.dylib",
            Path("/usr/local/lib/drlink/native/libdrlink_egress.so"),
            Path("/usr/local/lib/drlink/native/libdrlink_egress.dylib"),
        ))
        for candidate in candidates:
            try:
                library = ctypes.CDLL(str(candidate))
                relay = library.drlink_relay_bidirectional
                relay.argtypes = [
                    ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_uint64,
                    ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p), ctypes.c_void_p,
                    ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
                ]
                relay.restype = ctypes.c_int
                _NATIVE_RELAY = relay
                return relay
            except (OSError, AttributeError):
                continue
    return None


def _load_module(name: str, rel: str):
    import sys

    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None):
        return existing
    here = Path(__file__).resolve()
    candidates = [
        here.parent / rel,
        Path("/usr/local/lib/drlink") / rel,
    ]
    if ROOT:
        candidates.insert(1, Path(ROOT) / "usr/local/lib/drlink" / rel)
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location(name, str(path))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise ImportError("missing %s" % rel)


EG = _load_module("frp_egress_control", "frp_egress_control.py")
FP = _load_module("frp_policy_fingerprint", "frp_policy_fingerprint.py")
try:
    # The drlink-egress user can traverse the trusted library directory, but
    # its 0710 mode intentionally forbids listing it. Regular sibling imports
    # inside the canonical policy therefore need known-path preloading.
    _DB = _load_module("drlink_control_db", "drlink_control_db.py")
    _load_module("drlink_rule_expiry", "drlink_rule_expiry.py")
    _load_module("drlink_expiry_relay", "drlink_expiry_relay.py")
    _load_module("drlink_transitions", "drlink_transitions.py")
    _load_module("drlink_references", "drlink_references.py")
    _load_module("drlink_control_plane", "drlink_control_plane.py")
    _load_module("drlink_v24", "drlink_v24.py")
    RP = _load_module("drlink_runtime_policy", "drlink_runtime_policy.py")
except ImportError:
    RP = None


def audit_safe_hostname(hostname: Optional[str] = None) -> str:
    """Return a conn-log-safe hostname; never a raw request-target or URI."""
    host = str(hostname or "").strip()
    if not host or host == AUDIT_HOSTNAME_REDACTED:
        return AUDIT_HOSTNAME_REDACTED
    if any(ch in host for ch in ("/", "?", "#", "@", " ", "\t", "\r", "\n", "\\")):
        return AUDIT_HOSTNAME_REDACTED
    if "://" in host:
        return AUDIT_HOSTNAME_REDACTED
    if len(host) > 253:
        return AUDIT_HOSTNAME_REDACTED
    return host


def default_resolve(hostname: str) -> list[str]:
    """Resolve hostname once via getaddrinfo. Returns unique IP strings."""
    results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    seen = set()
    out = []
    for _family, _type, _proto, _canon, sockaddr in results:
        ip = sockaddr[0]
        if ip in seen:
            continue
        seen.add(ip)
        out.append(ip)
    return out


def default_connect(ip: str, port: int, hostname: str, timeout: float) -> socket.socket:
    """Connect to an already-validated IP. TCP only — no TLS / no re-resolve."""
    del hostname
    addr = (ip, port)
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(addr)
    except Exception:
        sock.close()
        raise
    return sock


class SourceSessions:
    """Per-source places and live sessions of one relay; the relay provides the limit, the lock and both tables."""

    def try_acquire_source(self, source_ip: str) -> bool:
        with self._lock:
            cur = int(self._per_source.get(source_ip, 0))
            if cur >= int(self.per_source_limit):
                return False
            self._per_source[source_ip] = cur + 1
            return True

    def release_source(self, source_ip: str) -> None:
        with self._lock:
            cur = int(self._per_source.get(source_ip, 0))
            if cur <= 1:
                self._per_source.pop(source_ip, None)
            else:
                self._per_source[source_ip] = cur - 1

    def register_session(self, session: dict) -> None:
        with self._lock:
            self._sessions[session["session_id"]] = session

    def unregister_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def update_session_generation(self, session_id: str, generation: int) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is not None:
                sess["policy_generation"] = int(generation)


def _native_worker_module(load_module):
    load_module("drlink_egress_handoff", "drlink_egress_handoff.py")
    load_module("drlink_egress_broker", "drlink_egress_broker.py")
    return load_module("drlink_egress_worker", "drlink_egress_worker.py")


def open_native_worker(load_module, executable, max_sessions):
    """Explicit native selection; legacy startup remains independent."""
    return _native_worker_module(load_module).NativeWorker(
        executable, max_sessions=max_sessions, setup_workers=min(SETUP_WORKERS, max_sessions),
        revalidate_ms=int(SESSION_REVALIDATE_INTERVAL * 1000), idle_ms=int(IDLE_TIMEOUT * 1000))


def select_packaged_worker(load_module, mode):
    if mode == "legacy":
        return None
    if mode != "worker":
        raise ValueError("invalid Egress relay mode")
    return _native_worker_module(load_module).packaged_worker(require_http_io=True)


class ConnectBudgetError(OSError):
    """No connection attempt was made: all places were taken until the deadline."""


class _DestinationPlaces:
    """The process-wide connection attempts, of which one destination gets a part."""

    def __init__(self, total, limit):
        self.total, self.limit = total, limit
        self.changed = threading.Condition()
        self.used: dict = {}

    def place(self, destination):
        return _DestinationPlace(self, destination)


class _DestinationPlace:
    def __init__(self, places, destination):
        self.places, self.destination = places, destination

    def acquire(self, blocking=True, timeout=None):
        places, key = self.places, self.destination
        end = None if timeout is None else time.monotonic() + timeout
        with places.changed:
            free = lambda: places.used.get(key, 0) < places.limit  # noqa: E731
            if not (free() or (blocking and places.changed.wait_for(free, timeout))):
                return False
            places.used[key] = places.used.get(key, 0) + 1
        left = None if end is None else max(0, end - time.monotonic())
        if places.total.acquire(blocking=blocking, timeout=left if blocking else None):
            return True
        self._leave()
        return False

    def _leave(self):
        places = self.places
        with places.changed:
            places.used[self.destination] -= 1
            if not places.used[self.destination]:
                del places.used[self.destination]
            places.changed.notify_all()

    def release(self):
        self.places.total.release()
        self._leave()


_DESTINATION_PLACES: dict = {}
_DESTINATION_PLACES_LOCK = threading.Lock()


def destination_place(total, hostname, port, attempts=OUTBOUND_CONNECT_ATTEMPTS):
    """The part of ``total`` that attempts to reach one destination may use."""
    with _DESTINATION_PLACES_LOCK:
        known = _DESTINATION_PLACES.get("places")
        if known is None or known.total is not total:
            known = _DESTINATION_PLACES["places"] = _DestinationPlaces(total, max(1, attempts // DESTINATION_CONNECT_SHARE))
    return known.place((str(hostname).lower(), int(port)))


class DnsResolver:
    """Bounded DNS worker pool with coalescing and validated-only caches.

    Security order is preserved by callers:
      resolve ALL → validate ALL → if ANY unsafe DENY ALL → connect only to validated IPs.

    Never serves stale-while-revalidate for authorization decisions.
    """

    def __init__(
        self,
        *,
        resolve_fn: Callable[[str], list[str]],
        pending_limit: int = DEFAULT_DNS_PENDING_LIMIT,
        worker_limit: int = DEFAULT_DNS_WORKERS,
        timeout: float = DNS_TIMEOUT,
        positive_ttl: float = DNS_POSITIVE_TTL,
        negative_ttl: float = DNS_NEGATIVE_TTL,
    ):
        self.resolve_fn = resolve_fn
        self.pending_limit = max(1, int(pending_limit))
        self.worker_limit = max(1, int(worker_limit))
        self.timeout = float(timeout)
        self.positive_ttl = float(positive_ttl)
        self.negative_ttl = float(negative_ttl)
        self._lock = threading.Lock()
        self._pending = 0
        self._workers_busy = 0
        self._queue: deque[tuple[str, str, float]] = deque()  # name, source, when nobody waits for it any more
        self._running: dict[str, int] = {}  # lookups at work for each source
        self._inflight: dict[str, threading.Event] = {}
        self._inflight_result: dict[str, object] = {}
        self._pos: dict[str, tuple[float, list[str]]] = {}
        self._neg: dict[str, tuple[float, str]] = {}

    @property
    def pending_count(self) -> int:
        with self._lock:
            return self._pending

    @property
    def workers_busy(self) -> int:
        with self._lock:
            return self._workers_busy

    @property
    def positive_cache_size(self) -> int:
        with self._lock:
            return len(self._pos)

    def known(self, hostname: str) -> bool:
        """True when an answer is at hand, so that nothing would be asked."""
        with self._lock:
            pos = self._pos.get(str(hostname).lower().strip())
            return bool(pos and pos[0] > time.monotonic())

    def resolve_validated(self, hostname: str, source: str = "") -> list[str]:
        host = str(hostname).lower().strip()
        now = time.monotonic()
        ev: Optional[threading.Event] = None
        with self._lock:
            neg = self._neg.get(host)
            if neg and neg[0] > now:
                raise EG.EgressError(neg[1])
            if neg and neg[0] <= now:
                self._neg.pop(host, None)
            pos = self._pos.get(host)
            if pos and pos[0] > now:
                return list(pos[1])
            if pos and pos[0] <= now:
                self._pos.pop(host, None)

            if host in self._inflight:
                ev = self._inflight[host]
            else:
                self._drop_abandoned_unlocked(now)
                waiting = sum(1 for item in self._queue if item[1] == source) if source else 0
                if self._pending >= self.pending_limit or waiting >= max(1, self.pending_limit // 4):
                    raise EG.EgressError("DNS pending limit reached")
                ev = threading.Event()
                self._inflight[host] = ev
                self._inflight_result.pop(host, None)
                self._pending += 1
                self._queue.append((host, source, now + self.timeout + 1.0))
                self._dispatch_unlocked()

        assert ev is not None
        if not ev.wait(timeout=self.timeout + 1.0):
            raise EG.EgressError("DNS resolution timeout")

        with self._lock:
            pos = self._pos.get(host)
            if pos and pos[0] > time.monotonic():
                return list(pos[1])
            neg = self._neg.get(host)
            if neg and neg[0] > time.monotonic():
                raise EG.EgressError(neg[1])
            result = self._inflight_result.get(host)
            if isinstance(result, Exception):
                raise result
            if isinstance(result, list):
                return list(result)
        raise EG.EgressError("DNS resolution failed")

    def _drop_abandoned_unlocked(self, now: float) -> None:
        """Who asked has left: such a lookup takes neither a place in the queue nor a worker."""
        while self._queue and self._queue[0][2] <= now:
            host = self._queue.popleft()[0]
            self._pending = max(0, self._pending - 1)
            event = self._inflight.pop(host, None)
            if event is not None:
                event.set()

    def _next_unlocked(self, reserved: bool = False) -> Optional[tuple[str, str]]:
        """The oldest lookup of the source with the fewest at work. No source gets more than half of the workers.

        ``reserved``: all workers are busy, so only a source that has none at work gets one more.
        """
        self._drop_abandoned_unlocked(time.monotonic())
        best = None
        for item in self._queue:
            busy = self._running.get(item[1], 0)
            if reserved and (not item[1] or busy):
                continue
            if (not item[1] or busy < max(1, self.worker_limit // 2)) and (best is None or busy < best[0]):
                best = (busy, item)
        if best is None:
            return None
        self._queue.remove(best[1])
        return best[1][:2]

    def _finished_unlocked(self, source: str) -> None:
        self._workers_busy = max(0, self._workers_busy - 1)
        self._pending = max(0, self._pending - 1)
        left = self._running.get(source, 0) - 1
        if left > 0:
            self._running[source] = left
        else:
            self._running.pop(source, None)

    def _dispatch_unlocked(self) -> None:
        # The OS decides when a lookup that nobody answers returns. Such lookups can hold every worker,
        # so a source that has none at work still gets one, up to a fixed number of threads.
        while self._workers_busy < self.worker_limit * DNS_RESERVED_FACTOR:
            item = self._next_unlocked(reserved=self._workers_busy >= self.worker_limit)
            if item is None:
                return
            host, source = item
            self._workers_busy += 1
            self._running[source] = self._running.get(source, 0) + 1
            try:
                threading.Thread(
                    target=self._run_job,
                    args=(host, source),
                    name=f"drlink-dns-{host[:48]}",
                    daemon=True,
                ).start()
            except (RuntimeError, OSError):
                # Thread creation can fail under OS resource pressure.
                # Release the reservation and wake every coalesced waiter
                # with a bounded negative result; never leave a dead slot.
                self._finished_unlocked(source)
                self._cache_negative_unlocked(host, "DNS worker unavailable")
                self._inflight_result.pop(host, None)
                event = self._inflight.pop(host, None)
                if event is not None:
                    event.set()

    def _cache_negative_unlocked(self, host, reason):
        self._neg[host] = (time.monotonic() + self.negative_ttl, reason)
        if len(self._neg) > 256:
            for k, _ in sorted(self._neg.items(), key=lambda kv: kv[1][0])[:64]:
                self._neg.pop(k, None)

    def _run_job(self, host: str, source: str = "") -> None:
        err: Optional[BaseException] = None
        validated: Optional[list[str]] = None
        try:
            raw = self.resolve_fn(host)
            validated = EG.validate_resolved_addresses(raw)
        except Exception as exc:  # noqa: BLE001 — surface to waiters fail-closed
            err = exc
        with self._lock:
            self._finished_unlocked(source)
            ev = self._inflight.pop(host, None)
            if err is not None:
                self._cache_negative_unlocked(host, str(err))
            else:
                ips = list(validated or [])
                self._pos[host] = (time.monotonic() + self.positive_ttl, ips)
                if len(self._pos) > 512:
                    for k, _ in sorted(self._pos.items(), key=lambda kv: kv[1][0])[:64]:
                        self._pos.pop(k, None)
            self._inflight_result.pop(host, None)
            if ev is not None:
                ev.set()
            self._dispatch_unlocked()


def happy_eyeballs_connect(
    connect_fn: Callable[..., socket.socket],
    validated_ips: list[str],
    port: int,
    hostname: str,
    *,
    total_timeout: float = CONNECT_TIMEOUT,
    stagger: float = HAPPY_EYEBALLS_DELAY,
    max_candidates: int = MAX_CONNECT_CANDIDATES,
    connect_sem: Optional[threading.BoundedSemaphore] = None,
    native_io=None, cancelled=lambda: False,
) -> socket.socket:
    """Race validated IPv6/IPv4 candidates only. First success wins; losers closed."""
    if not validated_ips:
        raise OSError("no validated addresses")
    sem = destination_place(connect_sem if connect_sem is not None else _OUTBOUND_CONNECT_SEM, hostname, port)
    if native_io is not None and connect_fn is default_connect:
        try:
            return native_io.connect(validated_ips, port, timeout=total_timeout,
                stagger=stagger, max_candidates=max_candidates, semaphore=sem,
                cancelled=cancelled)
        except OSError as exc:
            if "budget exhausted" in str(exc):
                raise ConnectBudgetError(str(exc)) from exc
            raise
    # Explicit internal fixture connectors are not replaced with real network
    # dials. Installed native mode always uses the canonical default connector.
    v6 = [ip for ip in validated_ips if ":" in ip]
    v4 = [ip for ip in validated_ips if ":" not in ip]
    ordered = []
    while v6 or v4:
        if v6:
            ordered.append(v6.pop(0))
        if v4:
            ordered.append(v4.pop(0))
    ordered = ordered[: max(1, int(max_candidates))]

    winner: dict = {}
    lock = threading.Lock()
    stop = threading.Event()
    threads = []

    def attempt(ip: str, delay: float):
        if delay > 0 and stop.wait(delay):
            return
        if stop.is_set():
            return
        sock = None
        remaining = deadline - time.monotonic()
        if remaining <= 0 or stop.is_set():
            return
        acquired = sem.acquire(timeout=remaining)
        if not acquired:
            with lock:
                winner.setdefault("errors", []).append(
                    ConnectBudgetError("outbound connect attempt budget exhausted")
                )
            return
        try:
            if stop.is_set():
                return
            remaining = deadline - time.monotonic()
            if remaining < 0.05:  # too late for an attempt that could succeed
                return
            winner["attempted"] = True
            sock = connect_fn(ip, port, hostname, remaining)
            with lock:
                if "sock" not in winner and not stop.is_set():
                    winner["sock"] = sock
                    sock = None
                    stop.set()
        except OSError as exc:
            with lock:
                winner.setdefault("errors", []).append(exc)
        finally:
            sem.release()
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    deadline = time.monotonic() + total_timeout
    for idx, ip in enumerate(ordered):
        delay = idx * stagger
        if time.monotonic() + delay >= deadline:
            break
        t = threading.Thread(target=attempt, args=(ip, delay), daemon=True)
        threads.append(t)
        t.start()

    end = deadline
    while time.monotonic() < end:
        with lock:
            if "sock" in winner:
                break
        if all(not t.is_alive() for t in threads):
            break
        time.sleep(0.01)
    stop.set()
    # In-flight connects use the same deadline, so a short join releases their
    # outbound-attempt slots before this request returns.
    for t in threads:
        t.join(timeout=1.0)
    with lock:
        if "sock" in winner:
            return winner["sock"]
        errs = winner.get("errors") or []
    if not winner.get("attempted"):
        raise ConnectBudgetError("outbound connect attempt budget exhausted")
    if errs:
        raise errs[-1]
    raise OSError("connect failed")


class PolicyCache:
    """Canonical Internet Access policy load plane (SQLite SSOT).

    egress-control.json is not authoritative. Invalid/mismatched control-plane
    reload enters unhealthy fail-closed (all authorize DENY).
    """

    def __init__(self, config_path: Path):
        self.config_path = config_path
        self.lock = threading.RLock()
        self.fingerprint = None
        self.mtime = None
        self.path = None
        self.cfg = {}
        self.load_error = "not loaded"
        self._decisions = _DB.Turns(1) if RP is not None else None
        self.engine = EG.PolicyEngine()
        self._cp = None
        self.plane = None
        self._RP = RP
        if RP is not None:
            try:
                self._cp = RP.ControlPlaneCache(config_path, access_plane="internet")
            except Exception as exc:
                self.load_error = "control plane unavailable: %s" % exc
        else:
            self.load_error = "control plane unavailable: drlink_runtime_policy missing"
        self.reload(force=True)

    def reload(self, force: bool = False) -> None:
        with self.lock:
            if self._cp is None or self._RP is None:
                self.engine.mark_unhealthy(self.load_error or "control plane unavailable")
                return
            try:
                self._cp.reload(force=force)
                self.cfg = dict(self._cp.cfg)
                self.plane = self._cp.plane
                self.fingerprint = self._cp.fingerprint
                self.load_error = self._cp.load_error
                if self.load_error or self.plane is None:
                    self.engine.mark_unhealthy(self.load_error or "control plane unavailable")
                    return
                # ControlPlaneCache.reload already verified the DB fingerprint
                # and ran full integrity validation when it changed. Do not
                # re-scan the full database for every CONNECT.
                verified = self._cp.fingerprint
                gen = self._RP.cached_generation_status(
                    self.plane, "internet",
                    validated_revision=int(verified[0]) if verified else -1,
                )
                if not gen.get("healthy"):
                    self.load_error = gen.get("error") or "internet policy unhealthy"
                    self.engine.mark_unhealthy(self.load_error)
                    return
                # Keep PolicyEngine generation aligned with DB revision for session revalidation.
                rev = int(gen.get("revision") or 0)
                with self.engine._lock:
                    self.engine._generation = rev
                    self.engine._snapshot = EG.compile_policy_snapshot(
                        {
                            "schema_version": EG.EGRESS_SCHEMA_VERSION,
                            "egress_profiles": {},
                            "tcp_relays": {},
                        },
                        generation=rev,
                        healthy=True,
                    )
                    self.engine._last_good = self.engine._snapshot
                self.path = self._RP.runtime_dir(self.plane.root) / "internet-access.json"
                self.load_error = None
            except Exception as exc:
                self.load_error = str(exc)
                self.engine.mark_unhealthy(str(exc))

    def snapshot(self):
        """Return (plane_or_None, load_error, cfg, policy_snapshot)."""
        with self.lock:
            self.reload(force=False)
            snap = self.engine.snapshot()
            if self.plane is None or self.load_error or snap is None or not snap.healthy:
                return None, (self.load_error or "policy unhealthy"), dict(self.cfg), snap
            return self.plane, None, dict(self.cfg), snap

    def _deny_unhealthy(self, load_error, snap, candidate_ips, reason=None) -> dict:
        return {
            "decision": EG.DECISION_DENY,
            "reason": reason
            or (
                EG.REASON_POLICY_UNHEALTHY
                if hasattr(EG, "REASON_POLICY_UNHEALTHY")
                else "POLICY_UNHEALTHY"
            ),
            "load_error": load_error,
            "policy_generation": snap.generation if snap else None,
            "authorized_candidates": [],
            "candidate_ips": list(candidate_ips or []),
        }

    def authorize(
        self,
        *,
        source_ip: str,
        hostname: str,
        port: int,
        protocol: str,
        method=None,
        candidate_ips=None,
        admitted: bool = False,
    ) -> dict:
        """Authorize on a request-private SQLite connection. Fail closed.

        ``admitted=True`` re-authorizes a live session (expiry is admission-only).

        The cached plane is shared and is only safe while the cache lock is
        held. authorize_internet runs SQL; using that plane after the lock
        drops raises InterfaceError under concurrent CONNECT and can wedge
        later requests. Callers must not see that as a client syntax error.
        """
        if self._decisions is None:
            return self._deny_unhealthy(self.load_error, None, candidate_ips)
        # Only one request connection may be open at a time anyway. A connected
        # session that cannot prove its authorization in time is cut off, so its
        # decision does not wait behind a burst of new connections.
        with self._decisions.turn(first=admitted):
            return self._authorize(source_ip, hostname, port, protocol, method, candidate_ips, admitted)

    def _authorize(self, source_ip, hostname, port, protocol, method, candidate_ips, admitted) -> dict:
        isolated = None
        snap = None
        load_error = None
        try:
            with self.lock:
                self.reload(force=False)
                load_error = self.load_error
                snap = self.engine.snapshot()
                verified = self._cp.fingerprint if self._cp is not None else None
                unhealthy = (
                    self.plane is None
                    or self._RP is None
                    or self._cp is None
                    or verified is None
                    or load_error
                    or snap is None
                    or not snap.healthy
                )
            if unhealthy:
                return self._deny_unhealthy(load_error, snap, candidate_ips)
            isolated, iso_err, _cfg = self._cp.open_isolated(reloaded=True)
            if isolated is None:
                return self._deny_unhealthy(
                    iso_err or load_error or "control DB unavailable",
                    snap,
                    candidate_ips,
                )
            decision = self._RP.authorize_internet(
                isolated,
                source_ip=source_ip,
                hostname=hostname,
                port=int(port),
                protocol=protocol,
                candidate_ips=candidate_ips,
                validated_revision=int(isolated._validated_revision),
                admitted=admitted,
            )
            if decision.get("decision") == self._RP.DECISION_ALLOW:
                decision["decision"] = EG.DECISION_ALLOW
            else:
                decision["decision"] = EG.DECISION_DENY
            if method is not None:
                decision["method"] = method
            return decision
        except Exception as exc:
            sys.stderr.write(
                "[drlink-egress] internet authorize failed; fail-closed: %s\n" % exc
            )
            return self._deny_unhealthy(
                str(exc),
                snap,
                candidate_ips,
                reason=EG.REASON_AUTHORIZATION_ERROR
                if hasattr(EG, "REASON_AUTHORIZATION_ERROR")
                else "AUTHORIZATION_ERROR",
            )
        finally:
            if isolated is not None:
                try:
                    isolated.close()
                except Exception as close_exc:
                    sys.stderr.write(
                        "[drlink-egress] isolated policy snapshot close failed: %s\n"
                        % type(close_exc).__name__
                    )


def normalize_ip(value) -> str:
    """Canonical compressed form of an IP literal, or "" when not an IP."""
    try:
        return ipaddress.ip_address(str(value or "").strip()).compressed
    except ValueError:
        return ""


def session_still_authorized(
    *,
    cache: PolicyCache,
    session: dict,
    update_generation: Optional[Callable[[str, int], None]] = None,
) -> bool:
    """Option B: re-authorize the live peer against current Internet Access policy.

    The session is bound to the address the gateway actually connected to
    (``connected_ip``). Another still-authorized candidate address must never
    keep a session alive once its own peer lost authorization, and a session
    that does not record its peer fails closed.
    """
    if not hasattr(cache, "authorize"):
        return False
    peer = normalize_ip(session.get("connected_ip"))
    if not peer:
        return False
    decision = cache.authorize(
        source_ip=session["source_ip"],
        hostname=session["hostname"],
        port=int(session["port"]),
        protocol=session["protocol"],
        method=session.get("method"),
        candidate_ips=[peer],
        admitted=True,
    )
    if decision.get("decision") != EG.DECISION_ALLOW:
        return False
    now = {normalize_ip(ip) for ip in decision.get("authorized_candidates") or []}
    if peer not in now:
        return False
    gen = decision.get("policy_generation")
    if gen is not None:
        if update_generation is not None:
            update_generation(session["session_id"], int(gen))
        session["policy_generation"] = int(gen)
    return True


def emit_policy_revoked(cache: Optional[PolicyCache], session: Optional[dict], cfg: Optional[dict]) -> None:
    """Record that a connection was ended because the policy no longer allows it."""
    if session is None or cfg is None:
        return
    snap = cache.engine.snapshot() if cache is not None else None
    EG.emit_conn_log({
        "timestamp": EG.utc_now_iso(),
        **{key: session.get(key) for key in (
            "connection_id", "session_id", "source_ip", "hostname", "port", "protocol", "method", "profile_id", "relay_id")},
        "decision": EG.DECISION_DENY, "reason": EG.REASON_POLICY_REVOKED, "outcome": EG.AUDIT_POLICY_REVOKED,
        "policy_generation": int(snap.generation) if snap is not None else -1,
    }, cfg=cfg)


def relay_bidirectional(
    client: socket.socket,
    upstream: socket.socket,
    *,
    cache: Optional[PolicyCache] = None,
    session: Optional[dict] = None,
    cfg: Optional[dict] = None,
    update_generation: Optional[Callable[[str, int], None]] = None,
    revalidate_interval: float = SESSION_REVALIDATE_INTERVAL,
    idle_timeout: float = IDLE_TIMEOUT,
    authorize_fn: Optional[Callable[..., bool]] = None,
) -> str:
    """Bidirectional relay with backpressure and Option B revalidation.

    Returns an audit outcome token.
    """
    # The packages of an Agent come over the TLS connection to the allocator. Its keys are in this
    # process: the native relay gets a descriptor and would pass on the encrypted records.
    tls = isinstance(client, ssl.SSLSocket) or isinstance(upstream, ssl.SSLSocket)
    native = None if tls else _native_relay()
    mode = os.environ.get("DRLINK_EGRESS_RUNTIME", "auto").strip().lower()
    native_requested = mode == "rust" and not tls
    if native is not None or native_requested:
        if native is None:
            # An explicitly selected native runtime must never silently become
            # a Python execution after package/load failure.
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass
            _relay_metric("rust_required_unavailable")
            _emit_native_relay_failure(session, cfg)
            return EG.AUDIT_RELAY_FAILURE
        client.setblocking(False)
        upstream.setblocking(False)

        def still_authorized(_context):
            try:
                if authorize_fn is not None:
                    return bool(authorize_fn())
                if cache is None or session is None:
                    # The product callers have already made the canonical
                    # initial decision before entering the transport seam.
                    return True
                return session_still_authorized(
                    cache=cache, session=session,
                    update_generation=update_generation,
                )
            except Exception:
                return False

        callback_type = native.argtypes[4]
        callback = callback_type(still_authorized)
        up_bytes = ctypes.c_uint64(0)
        down_bytes = ctypes.c_uint64(0)
        _relay_metric("rust_started")
        code = 4
        try:
            code = native(
                client.fileno(), upstream.fileno(),
                max(1, int(float(revalidate_interval) * 1000)),
                max(1, int(float(idle_timeout) * 1000)), callback, None,
                ctypes.byref(up_bytes), ctypes.byref(down_bytes),
            )
        except Exception:
            code = 4
        finally:
            _relay_native_finished(code)
            for sock in (client, upstream):
                try:
                    sock.close()
                except OSError:
                    pass
        if code == 3:
            outcome = EG.AUDIT_POLICY_REVOKED
            emit_policy_revoked(cache, session, cfg)
            return outcome
        if code == 1:
            return EG.AUDIT_UPSTREAM_CLOSED
        if code == 2:
            return EG.AUDIT_IDLE_TIMEOUT
        if code == 4:
            _emit_native_relay_failure(session, cfg)
            return EG.AUDIT_RELAY_FAILURE
        return EG.AUDIT_CLIENT_CLOSED

    client.setblocking(False)
    upstream.setblocking(False)
    _relay_metric("python_tls_started" if tls else "python_explicit_started" if mode == "python"
                  else "python_auto_fallback_started")
    not_now = (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError)
    c2u = bytearray()
    u2c = bytearray()
    client_open_r = True
    upstream_open_r = True
    client_open_w = True
    upstream_open_w = True
    last_data = time.monotonic()
    last_revalidate = time.monotonic()
    outcome = EG.AUDIT_CLIENT_CLOSED

    def _close_all():
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass

    def _still_ok() -> bool:
        if authorize_fn is not None:
            return bool(authorize_fn())
        if cache is None or session is None:
            return True
        return session_still_authorized(
            cache=cache,
            session=session,
            update_generation=update_generation,
        )

    try:
        while True:
            if authorize_fn is not None:
                now = time.monotonic()
                if now - last_revalidate >= float(revalidate_interval):
                    last_revalidate = now
                    if not _still_ok():
                        outcome = EG.AUDIT_POLICY_REVOKED
                        emit_policy_revoked(cache, session, cfg)
                        return outcome
            elif cache is not None and session is not None:
                now = time.monotonic()
                if now - last_revalidate >= float(revalidate_interval):
                    last_revalidate = now
                    snap = cache.engine.snapshot()
                    cur_gen = int(snap.generation) if snap is not None else -1
                    if cur_gen != int(session.get("policy_generation") or -1):
                        if not _still_ok():
                            outcome = EG.AUDIT_POLICY_REVOKED
                            if cfg is not None:
                                EG.emit_conn_log(
                                    {
                                        "timestamp": EG.utc_now_iso(),
                                        "connection_id": session.get("connection_id"),
                                        "session_id": session.get("session_id"),
                                        "source_ip": session.get("source_ip"),
                                        "hostname": session.get("hostname"),
                                        "port": session.get("port"),
                                        "protocol": session.get("protocol"),
                                        "method": session.get("method"),
                                        "profile_id": session.get("profile_id"),
                                        "relay_id": session.get("relay_id"),
                                        "decision": EG.DECISION_DENY,
                                        "reason": EG.REASON_POLICY_REVOKED,
                                        "outcome": EG.AUDIT_POLICY_REVOKED,
                                        "policy_generation": cur_gen,
                                    },
                                    cfg=cfg,
                                )
                            return outcome

            if not client_open_w and not upstream_open_w and not c2u and not u2c:
                return outcome
            if not client_open_r and not upstream_open_r and not c2u and not u2c:
                return outcome

            rlist = []
            wlist = []
            if client_open_r and len(c2u) < RELAY_MAX_BUFFER and upstream_open_w:
                rlist.append(client)
            if upstream_open_r and len(u2c) < RELAY_MAX_BUFFER and client_open_w:
                rlist.append(upstream)
            if c2u and upstream_open_w:
                wlist.append(upstream)
            if u2c and client_open_w:
                wlist.append(client)

            if not rlist and not wlist:
                return outcome

            # What TLS has already decrypted is no longer seen by select.
            decrypted = [sock for sock in rlist if isinstance(sock, ssl.SSLSocket) and sock.pending()]
            readable, writable, errored = select.select(
                rlist,
                wlist,
                list({client, upstream}),
                0 if decrypted else 1.0,
            )
            if errored:
                return outcome
            readable = list({*readable, *decrypted})
            if not readable and not writable:
                if time.monotonic() - last_data > float(idle_timeout):
                    outcome = EG.AUDIT_IDLE_TIMEOUT
                    return outcome
                continue

            for sock in readable:
                try:
                    data = sock.recv(RELAY_BUF)
                except not_now:
                    continue
                except OSError:
                    return outcome
                if not data:
                    if sock is client:
                        client_open_r = False
                        if not c2u and upstream_open_w:
                            try:
                                upstream.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            upstream_open_w = False
                    else:
                        upstream_open_r = False
                        if outcome == EG.AUDIT_CLIENT_CLOSED:
                            outcome = EG.AUDIT_UPSTREAM_CLOSED
                        if not u2c and client_open_w:
                            try:
                                client.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            client_open_w = False
                    continue
                last_data = time.monotonic()
                if sock is client:
                    c2u.extend(data)
                else:
                    u2c.extend(data)

            for sock in writable:
                buf = c2u if sock is upstream else u2c
                if not buf:
                    continue
                try:
                    sent = sock.send(buf)
                except not_now:
                    continue
                except OSError:
                    return outcome
                if sent:
                    del buf[:sent]
                    last_data = time.monotonic()

            if not client_open_r and not c2u and upstream_open_w:
                try:
                    upstream.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                upstream_open_w = False
            if not upstream_open_r and not u2c and client_open_w:
                try:
                    client.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                client_open_w = False
    finally:
        _close_all()


def native_relay_outcome(receipt, *, cache, session, cfg):
    """Map an authenticated terminal receipt to the existing audit contract."""
    if receipt is None or receipt.get("outcome") == 4:
        _emit_native_relay_failure(session, cfg)
        return EG.AUDIT_RELAY_FAILURE
    code = receipt.get("outcome")
    if code not in (0, 1, 2, 3):
        _emit_native_relay_failure(session, cfg)
        return EG.AUDIT_RELAY_FAILURE
    session["policy_generation"] = int(receipt["revision"])
    if code == 3:
        snap = cache.engine.snapshot()
        EG.emit_conn_log({
            "timestamp": EG.utc_now_iso(),
            **{key: session.get(key) for key in (
                "connection_id", "session_id", "source_ip", "hostname",
                "port", "protocol", "method", "profile_id", "relay_id")},
            "decision": EG.DECISION_DENY,
            "reason": EG.REASON_POLICY_REVOKED,
            "outcome": EG.AUDIT_POLICY_REVOKED,
            "policy_generation": int(snap.generation) if snap is not None else -1,
        }, cfg=cfg)
        return EG.AUDIT_POLICY_REVOKED
    return (EG.AUDIT_CLIENT_CLOSED, EG.AUDIT_UPSTREAM_CLOSED, EG.AUDIT_IDLE_TIMEOUT)[code]


def _emit_native_relay_failure(session, cfg):
    if not isinstance(session, dict) or cfg is None:
        return
    EG.emit_conn_log(
        {
            "timestamp": EG.utc_now_iso(),
            "connection_id": session.get("connection_id"),
            "session_id": session.get("session_id"),
            "source_ip": session.get("source_ip"),
            "hostname": session.get("hostname"),
            "port": session.get("port"),
            "protocol": session.get("protocol"),
            "method": session.get("method"),
            "profile_id": session.get("profile_id"),
            "relay_id": session.get("relay_id"),
            "decision": EG.DECISION_ALLOW,
            "reason": EG.REASON_RELAY_RUNTIME_FAILURE,
            "outcome": EG.AUDIT_RELAY_FAILURE,
            "policy_generation": session.get("policy_generation"),
        },
        cfg=cfg,
    )
