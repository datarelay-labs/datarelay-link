#!/usr/bin/env python3
"""FRP NewUserConn HTTP plugin for canonical Remote Access policy.

Listens on loopback only. frps POSTs NewUserConn events; this process
returns reject=true/false. SQLite control-plane policy is authoritative.
Connection logging is best-effort and never changes the authorization decision.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from pathlib import Path
from urllib.parse import urlparse, parse_qs

# Compatibility alias for tests / older call sites.
ThreadingHTTPServer = type(
    "ThreadingHTTPServer",
    (ThreadingMixIn, HTTPServer),
    {"daemon_threads": True},
)

ROOT = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")
_LOG = logging.getLogger(__name__)


def _load_module(name: str, rel: str):
    import importlib.util

    here = Path(__file__).resolve()
    candidates = [
        here.parent.parent / "lib" / rel,
        Path("/usr/local/lib/drlink") / rel,
    ]
    if ROOT:
        candidates.insert(1, Path(ROOT) / "usr/local/lib/drlink" / rel)
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location(name, str(path))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit("ERROR: missing %s" % rel)


RP = _load_module("drlink_runtime_policy", "drlink_runtime_policy.py")
# Optional audit helper — logging must never affect allow/deny.
try:
    ACL = _load_module("frp_access_control", "frp_access_control.py")
except SystemExit:
    ACL = None
try:
    _BOUNDED = _load_module("frp_bounded_server", "frp_bounded_server.py")
    _BOUNDED_LOAD_ERROR = None
except SystemExit as exc:
    _BOUNDED = None
    _BOUNDED_LOAD_ERROR = str(exc) or "ERROR: missing frp_bounded_server.py"

# NewUserConn bursts may require one independent auth request per new FRP
# connection. Preserve a finite overload reject rather than an unbounded
# thread pool; SQLite read-only reader capacity stays independently bounded
# below. 512 slots (listen backlog twice that) absorb the qualified 64-connection
# burst (P-006) with headroom; the 96-slot default of the CLI100 candidate lineage
# addressed the same finding with a smaller bound and is superseded by this one.
ACCESS_MAX_CONCURRENT = int(os.environ.get("FRP_ACCESS_MAX_CONCURRENT", "512"))
# NewUserConn authorization is read-only, but each SQLite reader owns a file
# descriptor, and each authorization (open, integrity/FK scan, proxy map, ACL) is CPU-bound. Keep a small DB-reader
# bound under the HTTP worker bound. Running many at once is SLOWER in total because the readers contend for the GIL
# and SQLite: on the live control DB (OBS-P005 B, 16 requesters) a bound of 1/2/4/8/unbounded gave 82/91/54/36/26
# authorizations per second, so the previous bound of 8 capped Relay Remote Service at ~28 new connections per second.
# 2 is the measured throughput optimum; the 512 HTTP slots above still absorb a burst and overload still fails closed.
# FRP_ACCESS_DB_MAX_CONCURRENT overrides it; invalid or non-positive values fall back to the default.
_ACCESS_DB_MAX_CONCURRENT_DEFAULT = 2


def _db_max_concurrent_from_env() -> int:
    try:
        value = int(os.environ.get("FRP_ACCESS_DB_MAX_CONCURRENT", "") or _ACCESS_DB_MAX_CONCURRENT_DEFAULT)
    except ValueError:
        return _ACCESS_DB_MAX_CONCURRENT_DEFAULT
    return value if value >= 1 else _ACCESS_DB_MAX_CONCURRENT_DEFAULT


ACCESS_DB_MAX_CONCURRENT = _db_max_concurrent_from_env()
# OPT-IN (owner decision), DEFAULT OFF. Opening + closing a read-only SQLite connection for every authorization
# (connect, PRAGMAs, schema parse, close) is ~60% of the per-request CPU. With FRP_ACCESS_CONNECTION_REUSE=1 a request
# that finished cleanly parks its connection for the next request (at most ACCESS_DB_MAX_CONCURRENT of them).
# Nothing about the POLICY is retained: every request still starts a fresh read transaction (new WAL snapshot),
# runs the complete integrity + foreign-key scan, re-reads the revision/generations and re-evaluates the policy.
# A replaced DB file, an open transaction or any fault discards the connection.
ACCESS_CONNECTION_REUSE = os.environ.get("FRP_ACCESS_CONNECTION_REUSE", "").strip().lower() in ("1", "true", "yes", "on")
# A verdict reached through one of these reasons means the request did NOT run on a healthy, consistent database.
_REUSE_FAULT_REASONS = frozenset(
    {RP.REASON_DB_UNAVAILABLE, RP.REASON_AUTHORIZATION_ERROR, RP.REASON_GENERATION_MISMATCH}
)
# Every NewUserConn verifies the integrity and foreign keys of everything its decision can read (drlink_control_db
# decision_integrity_check); stored history is excluded, so the cost does not grow with the control DB. DEFAULT 0 KEEPS
# THAT CONTRACT: one fail-closed verification per NewUserConn (test-access-control: test_newuserconn_integrity_scan_count).
# A value N>0 is an OPT-IN trade-off (owner decision): the verification then runs on the first request, whenever the
# DB/WAL file fingerprint changes, and at least every N seconds.
ACCESS_INTEGRITY_RECHECK_SECONDS = float(os.environ.get("FRP_ACCESS_INTEGRITY_RECHECK_SECONDS", "0"))
_ACCESS_REQUEST_SLOTS = threading.BoundedSemaphore(ACCESS_MAX_CONCURRENT)
# How long a new connection may wait for its decision before it is refused, and how many different (proxy, source)
# pairs one verified snapshot decides. The waiting line is shorter than the HTTP slots, so a crowded line is thinned
# out by DecisionQueue (heaviest first) and never by whoever finds the last HTTP slot taken.
ACCESS_DECISION_DEADLINE_SECONDS = 5.0
ACCESS_BATCH_MAX = 64


def _reject_busy(request, _client_address):
    """Return the fail-closed FRP plugin response for an overloaded server."""
    try:
        body = b'{"reject":true,"reject_reason":"server busy","unchange":true}'
        response = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: %d\r\n"
            b"Connection: close\r\n\r\n"
            % len(body)
            + body
        )
        request.sendall(response)
    except OSError:
        pass


if _BOUNDED is not None:
    class AccessServer(_BOUNDED.BoundedThreadingMixIn, HTTPServer):
        """Production bounded access-plugin server (module-level for regression tests)."""

        max_concurrent = ACCESS_MAX_CONCURRENT
        # HTTPServer inherits TCPServer's backlog of 5. That queues only a
        # fraction of the authorized worker capacity and makes connection
        # bursts wait for TCP retransmission before policy code even runs.
        request_queue_size = ACCESS_MAX_CONCURRENT * 2
        request_timeout = 30.0
        daemon_threads = True
        reject_callback = staticmethod(_reject_busy)
        max_parked = 0  # FRP callbacks have no held-claim lifecycle.

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            try:
                self.enable_native_ingress()
            except BaseException:
                self.server_close()
                raise
else:
    AccessServer = None


class PolicyCache:
    """SQLite-backed Remote Access policy cache (access-control.json is not authority).

    NewUserConn uses stateless request-private read-only connections. The
    generic runtime-policy cache intentionally keeps a long-lived connection
    for egress compatibility, but overlapping short-lived readers beside that
    connection retain SQLite DB descriptors. Access authorization therefore
    keeps only metadata between requests and bounds concurrent readers.
    """

    def __init__(self, config_path: Path):
        self.config_path = Path(config_path)
        self._inner = RP.ControlPlaneCache(config_path, access_plane="remote")
        self._reader_slots = threading.BoundedSemaphore(ACCESS_DB_MAX_CONCURRENT)
        self._meta_lock = threading.RLock()
        self._idle = []  # parked read-only planes (reuse mode only); never holds a reader slot
        self._idle_lock = threading.Lock()
        self._validate_lock = threading.Lock()
        self._validated = None  # (db/wal file fingerprint, revision, monotonic time) of the last healthy full scan
        self._root = None
        # Test-compat aliases (legacy fingerprint fields unused for authority).
        self.access_fp = None
        self.registry_fp = None
        self.access_mtime = None
        self.registry_mtime = None
        self.access_state = {}
        self.registry = {"schema_version": 2, "clients": {}}
        self.access_path = None
        self.registry_path = None
        self.cfg = {}
        self.load_error = None
        self.fingerprint = None
        self.reload(force=True)

    def _release_reader_slot(self):
        try:
            self._reader_slots.release()
        except ValueError:
            pass

    def _close_inner_plane(self):
        plane = self._inner.plane
        if plane is not None:
            self._root = plane.root
        self._inner._close_cached_plane()

    def reload(self, force: bool = False) -> None:
        """Validate current config/DB, then drop the long-lived SQLite handle."""
        if force:
            self._validated = None
        self._inner.reload(force=force)
        self.cfg = dict(self._inner.cfg)
        self.load_error = self._inner.load_error
        self.fingerprint = self._inner.fingerprint
        self._close_inner_plane()
        self._drop_idle()

    def snapshot(self):
        """Compatibility snapshot for non-threaded tests/legacy callers."""
        plane, load_error, cfg = self._inner.snapshot()
        self.cfg = dict(cfg)
        self.load_error = load_error
        self.fingerprint = self._inner.fingerprint
        return plane, load_error, cfg

    def open_isolated(self):
        """Open one bounded request-private read-only ControlPlane.

        No long-lived cached SQLite connection is retained on this production
        path, so parallel readers close back to the baseline FD count.
        """
        with self._meta_lock:
            try:
                cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
                root = RP.root_from_cfg(cfg)
                db = RP.db_path(root)
                if not db.is_file():
                    raise RuntimeError("control DB missing")
            except Exception as exc:
                self.cfg = {}
                self.load_error = "config/control DB unavailable: %s" % exc
                return None, self.load_error, {}
            self.cfg = dict(cfg)
            self.load_error = None
            self._root = root

        if not self._reader_slots.acquire(timeout=ACCESS_DECISION_DEADLINE_SECONDS):
            return None, "authorization readers busy", cfg
        plane = None
        try:
            plane = self._checkout_idle(root, db)
            if plane is None:
                plane = RP.ControlPlane(root, read_only=True)
        except Exception as exc:
            if plane is not None:
                try:
                    plane.close()
                except Exception as close_exc:
                    _LOG.warning("failed to close rejected isolated access plane (%s)", type(close_exc).__name__)
            self._release_reader_slot()
            self.load_error = str(exc)
            return None, self.load_error, cfg

        # ControlPlane.close() already supports a release callback for
        # request-private readers. Reuse that lifecycle hook for this slot.
        plane._release_isolated_conn_lock = self._release_reader_slot
        try:
            plane._access_validated_revision = self._validated_revision_for(plane, root)
        except Exception:
            plane._access_validated_revision = None  # fail closed to the complete scan
        return plane, None, cfg

    def _checkout_idle(self, root, db):
        """Return a parked plane that is still safe to reuse, else None (caller opens a fresh one).

        Called with a reader slot held. A parked plane is discarded unless its connection is outside any transaction,
        its database path and file identity (st_dev, st_ino) are unchanged (a restore/rollback replaces the file), and
        it belongs to the same root.
        """
        if not ACCESS_CONNECTION_REUSE:
            return None
        while True:
            with self._idle_lock:
                if not self._idle:
                    return None
                plane = self._idle.pop()
            try:
                conn = plane.conn
                ident = plane._db_file_ident()
                if (
                    conn is not None
                    and not conn.in_transaction
                    and plane.root == root
                    and plane.db_file == db
                    and ident is not None
                    and ident == plane._db_ident
                ):
                    return plane
            except Exception as exc:
                _LOG.debug("discarding invalid parked access plane (%s)", type(exc).__name__)
            self._discard(plane)

    @staticmethod
    def _discard(plane):
        try:
            plane.close()
        except Exception as exc:
            _LOG.warning("failed to close discarded access plane (%s)", type(exc).__name__)

    def _drop_idle(self):
        with self._idle_lock:
            stale, self._idle = self._idle, []
        for plane in stale:
            self._discard(plane)

    def release_isolated(self, plane, reusable=False):
        """End one request's use of a plane from open_isolated(): park it for reuse, or close it.

        ``reusable`` is True only for a request that completed without a fault. The reader slot is always given back
        here, so a parked connection never holds one.
        """
        if plane is None:
            return
        if not (ACCESS_CONNECTION_REUSE and reusable) or not self._park(plane):
            self._discard(plane)

    def _park(self, plane):
        try:
            conn = plane.conn
            if conn is None or conn.in_transaction or plane._db_file_ident() != plane._db_ident:
                return False
            with self._idle_lock:
                if len(self._idle) >= ACCESS_DB_MAX_CONCURRENT:
                    return False
                # The slot is handed back explicitly below; close() must not release it a second time.
                plane._release_isolated_conn_lock = None
                self._idle.append(plane)
        except Exception:
            return False
        self._release_reader_slot()
        return True

    @staticmethod
    def _db_fingerprint(root):
        """Change detector for the authoritative DB: main file + WAL (inode, size, mtime_ns)."""
        base = RP.db_path(root)
        parts = []
        for candidate in (Path(base), Path(str(base) + "-wal")):
            try:
                st = candidate.stat()
                parts.append((st.st_ino, st.st_size, st.st_mtime_ns))
            except OSError:
                parts.append(None)
        return tuple(parts) if parts[0] is not None else None

    def _validated_revision_for(self, plane, root):
        """Return the revision proven healthy by a full scan of this exact DB state, or None.

        None makes authorize_remote run the complete scan itself (first request, changed DB/WAL, stale
        validation, or any unhealthy result), so unhealthy state is never cached and always fails closed.
        The fingerprint is taken BEFORE the scan so a commit racing the scan forces another full scan.
        """
        if ACCESS_INTEGRITY_RECHECK_SECONDS <= 0:
            return None  # strict default: authorize_remote runs its own complete scan, exactly as before
        fingerprint = self._db_fingerprint(root)
        if fingerprint is None:
            return None

        def fresh():
            state = self._validated
            if (
                state is not None
                and state[0] == fingerprint
                and (time.monotonic() - state[2]) < ACCESS_INTEGRITY_RECHECK_SECONDS
            ):
                return state[1]
            return None

        revision = fresh()
        if revision is not None:
            return revision
        with self._validate_lock:  # one scanner; concurrent requests then reuse its result
            revision = fresh()
            if revision is not None:
                return revision
            started = time.monotonic()
            gen = RP.generation_status(plane, "remote")  # verifies all that the decision reads
            if gen.get("healthy") and gen.get("revision") is not None:
                self._validated = (fingerprint, int(gen["revision"]), started)
                return int(gen["revision"])
            self._validated = None
            return None


class Overloaded(Exception):
    """No decision was reached for this connection; it must be refused."""


class _Ticket:
    __slots__ = ("key", "remote_addr", "wake", "verdict", "cfg", "state")

    def __init__(self, key, remote_addr):
        self.key, self.remote_addr = key, remote_addr
        self.wake = threading.Event()
        self.verdict = self.cfg = None
        self.state = "waiting"  # waiting -> (deciding ->) done | dropped; or waiting -> leading


class DecisionQueue:
    """Decides waiting connections together, in turn, and within a deadline.

    One slow or flooded port must not take the authorization of the others with it. A connection that gave up is
    not visible here (frps does not cancel its callback), so a queue that serves strictly in order and one by one
    spends its time on connections nobody waits for any more.

    * All connections of one source to one proxy that are waiting when a decision starts share that decision. Every
      decision still reads a snapshot taken after the connection arrived; nothing is kept for later connections.
    * One verified read snapshot decides up to ``ACCESS_BATCH_MAX`` different (proxy, source) pairs, taken in turn
      over the proxies and, within a proxy, over the sources.
    * When the queue is crowded, the proxy and source with the most waiting connections lose one for each newcomer.
    * A connection without a decision after ``ACCESS_DECISION_DEADLINE_SECONDS`` is refused and leaves the queue.
    """

    def __init__(self, decide, leaders, limit, deadline):
        self._decide, self._max_leaders = decide, leaders
        self._limit, self._deadline = limit, deadline
        self._lock = threading.Lock()
        self._waiting = OrderedDict()  # proxy -> OrderedDict(source -> [tickets]); front = next in turn
        self._count = 0
        self._leaders = 0

    def submit(self, proxy, source, remote_addr):
        """Return ``(verdict, cfg)``; raise Overloaded when this connection must be refused undecided."""
        ends = time.monotonic() + self._deadline
        ticket = _Ticket((proxy, source), remote_addr)
        with self._lock:
            if self._count >= self._limit:
                self._drop_from_heaviest(ticket.key)
            self._waiting.setdefault(proxy, OrderedDict()).setdefault(source, []).append(ticket)
            self._count += 1
            if self._leaders < self._max_leaders:
                self._leaders += 1
                ticket.state = "leading"
        if ticket.state == "waiting":
            ticket.wake.wait(max(0.0, ends - time.monotonic()))
            with self._lock:
                if ticket.state in ("waiting", "deciding"):  # out of time: nobody may answer it any more
                    if ticket.state == "waiting":
                        self._remove(ticket)
                    ticket.state = "dropped"
        if ticket.state == "leading":
            self._lead(ticket)
        if ticket.state != "done":
            raise Overloaded("server busy")
        return ticket.verdict, ticket.cfg

    def _lead(self, own):
        """Decide batches until the own connection is answered, then hand over to a waiting one."""
        try:
            while own.verdict is None and own.cfg is None:
                with self._lock:
                    batch = self._take()
                if not batch:
                    return
                verdicts, cfg = {}, {}
                try:
                    verdicts, cfg = self._decide([(key, tickets[0].remote_addr) for key, tickets in batch])
                except Exception as exc:
                    _LOG.warning("access decision batch failed (%s)", type(exc).__name__)
                finally:
                    with self._lock:
                        for key, tickets in batch:
                            for ticket in tickets:
                                if ticket.state in ("deciding", "leading"):
                                    ticket.verdict, ticket.cfg = verdicts.get(key), cfg
                                    ticket.state = "done"
                                    ticket.wake.set()
        finally:
            with self._lock:
                heir = next((t for sources in self._waiting.values() for ts in sources.values() for t in ts), None)
                if heir is None:
                    self._leaders -= 1
                else:
                    heir.state = "leading"
                    heir.wake.set()

    def _take(self):
        batch = []
        while self._waiting and len(batch) < ACCESS_BATCH_MAX:
            proxy, sources = self._waiting.popitem(last=False)
            source, tickets = sources.popitem(last=False)
            if sources:
                self._waiting[proxy] = sources  # behind the other proxies
            for ticket in tickets:
                if ticket.state == "waiting":
                    ticket.state = "deciding"
            self._count -= len(tickets)
            batch.append(((proxy, source), tickets))
        return batch

    def _remove(self, ticket):
        proxy, source = ticket.key
        sources = self._waiting[proxy]
        sources[source].remove(ticket)
        self._count -= 1
        if not sources[source]:
            del sources[source]
            if not sources:
                del self._waiting[proxy]

    def _drop_from_heaviest(self, newcomer):
        """Make room by refusing one connection of the heaviest source of the heaviest proxy."""
        load = {proxy: sum(map(len, sources.values())) for proxy, sources in self._waiting.items()}
        load[newcomer[0]] = load.get(newcomer[0], 0) + 1
        proxy = max(load, key=load.get)
        sources = {source: len(tickets) for source, tickets in self._waiting.get(proxy, {}).items()}
        if proxy == newcomer[0]:
            sources[newcomer[1]] = sources.get(newcomer[1], 0) + 1
        source = max(sources, key=sources.get)
        tickets = self._waiting.get(proxy, {}).get(source, ())
        victim = next((t for t in tickets if t.state == "waiting"), None)
        if victim is None or (proxy, source) == newcomer:
            raise Overloaded("server busy")
        self._remove(victim)
        victim.state = "dropped"
        victim.wake.set()


def _decide_together(cache, asked):
    """Answer ``[((proxy, source), remote_addr)]`` from one verified read snapshot: ``({key: verdict}, cfg)``.

    A missing verdict means "authorization unavailable" and refuses the connection.
    """
    plane, load_error, cfg = cache.open_isolated()
    if load_error is not None or plane is None:
        unavailable = {"decision": RP.DECISION_DENY, "reason": RP.REASON_DB_UNAVAILABLE, "unavailable": True}
        return {key: dict(unavailable, proxy_name=key[0], source_ip=addr,
                          timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())) for key, addr in asked}, cfg
    verdicts, reusable = {}, False
    try:
        validated = getattr(plane, "_access_validated_revision", None)
        if len(asked) > 1:
            plane.conn.execute("BEGIN")  # one snapshot, so verifying it once covers every decision below
        failed = None
        for key, addr in asked:
            if failed is not None:
                verdicts[key] = dict(failed, proxy_name=key[0], source_ip=key[1])
                continue
            extra = {} if validated is None else {"validated_revision": validated}
            try:
                verdict = RP.authorize_remote(plane, proxy_name=key[0], source_ip=addr, **extra)
            except Exception as exc:
                # A DB/API fault must reject this connection, not drop the plugin response or fail open.
                _LOG.warning("access decision failed (%s)", type(exc).__name__)
                continue
            verdicts[key] = verdict
            reason = str(verdict.get("reason") or "")
            if len(asked) > 1 and reason in (RP.REASON_DB_UNAVAILABLE, RP.REASON_GENERATION_MISMATCH):
                failed = verdict  # the snapshot itself is not usable
            elif len(asked) > 1 and validated is None and reason not in _REUSE_FAULT_REASONS:
                validated = verdict.get("db_revision")
        reusable = len(verdicts) == len(asked) and not any(
            str(v.get("reason") or "") in _REUSE_FAULT_REASONS for v in verdicts.values())
    finally:
        try:
            if len(asked) > 1 and plane.conn.in_transaction:
                plane.conn.execute("ROLLBACK")
        except Exception as exc:
            reusable = False
            _LOG.warning("access snapshot was not closed (%s)", type(exc).__name__)
        _release_plane(cache, plane, reusable)
    return verdicts, cfg


def _release_plane(cache, plane, reusable=False):
    try:
        cache.release_isolated(plane, reusable)
    except Exception as release_exc:
        _LOG.warning("isolated access plane release failed (%s); closing directly", type(release_exc).__name__)
        try:
            plane.close()
        except Exception as close_exc:
            _LOG.warning("direct access plane close failed (%s)", type(close_exc).__name__)


def make_handler(cache: PolicyCache, plugin_path: str):
    decisions = DecisionQueue(lambda asked: _decide_together(cache, asked), leaders=ACCESS_DB_MAX_CONCURRENT,
                              limit=max(1, ACCESS_MAX_CONCURRENT * 3 // 4), deadline=ACCESS_DECISION_DEADLINE_SECONDS)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Keep journal noise low; authorization events go to access-conn.jsonl.
            sys.stderr.write("[drlink-access] %s - %s\n" % (self.address_string(), fmt % args))

        def _read_json(self):
            lengths = self.headers.get_all("Content-Length") or []
            # FRP sends one fixed-length JSON callback. Never interpret an
            # ambiguous framing as a successful policy request.
            if self.headers.get_all("Transfer-Encoding") or len(lengths)>1:
                return None
            raw_len = lengths[0] if lengths else "0"
            if not raw_len.isascii() or not raw_len.isdecimal():
                return None
            try:
                length = int(raw_len)
            except (TypeError, ValueError):
                return None
            if length < 0 or length > 1_048_576:
                return None
            try:
                native = getattr(self.server, "native_framed_stream", None)
                raw = ((native.read(self.rfile, length) if native is not None
                        else self.rfile.read(length)) if length else b"{}")
                if length and len(raw)!=length:
                    return None
            except Exception:
                return None
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def _with_slot(self, fn):
            # Connection-level bounding is enforced by BoundedThreadingMixIn in
            # process_request (before the worker thread is created). Do not
            # acquire a second semaphore here — that would deadlock under load.
            return fn()

        def _send_json(self, code: int, payload: dict):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            native = getattr(self.server, "native_framed_stream", None)
            if native is None:
                self.wfile.write(body)
            else:
                native.write(self.wfile.write, body, self.request)

        def _refuse(self, reason: str):
            self._send_json(200, {"reject": True, "reject_reason": reason, "unchange": True})

        def _log_decision(self, event, cfg):
            # Logging must not affect allow/deny.
            if ACL is None:
                return
            try:
                ACL.emit_conn_log(event, cfg=cfg)
            except Exception as exc:
                _LOG.warning("access decision connection log failed (%s)", type(exc).__name__)

        def do_GET(self):
            def _handle():
                parsed = urlparse(self.path)
                if parsed.path in ("/healthz", "/health"):
                    plane, load_error, _cfg = cache.open_isolated()
                    try:
                        ok = load_error is None and plane is not None
                        clients = 0
                        services = 0
                        if plane is not None:
                            try:
                                st = plane.status()
                                clients = int(st.get("clients") or 0)
                                services = int(st.get("services") or 0)
                            except Exception:
                                ok = False
                                load_error = load_error or "control DB unhealthy"
                        self._send_json(
                            200 if ok else 503,
                            {
                                "ok": ok,
                                "error": load_error,
                                "clients": clients,
                                "published_services": services,
                                "authority": "sqlite",
                            },
                        )
                    finally:
                        _release_plane(cache, plane)
                    return
                self._send_json(404, {"ok": False, "error": "not found"})

            self._with_slot(_handle)

        def do_POST(self):
            def _handle():
                parsed = urlparse(self.path)
                if parsed.path.rstrip("/") != plugin_path.rstrip("/"):
                    self._send_json(404, {"reject": True, "reject_reason": "not found"})
                    return
                query = parse_qs(parsed.query)
                op = (query.get("op") or [""])[0]
                req = self._read_json()
                if not isinstance(req, dict):
                    self._send_json(
                        200,
                        {"reject": True, "reject_reason": "malformed request", "unchange": True},
                    )
                    return
                op = op or str(req.get("op") or "")
                if op != "NewUserConn":
                    # Only NewUserConn is registered; ignore others safely.
                    self._send_json(200, {"reject": False, "unchange": True})
                    return
                content = req.get("content")
                if not isinstance(content, dict):
                    self._send_json(
                        200,
                        {"reject": True, "reject_reason": "malformed content", "unchange": True},
                    )
                    return

                proxy_name = str(content.get("proxy_name") or "")
                remote_addr = str(content.get("remote_addr") or "")
                try:
                    source = RP.parse_remote_addr(remote_addr)
                except Exception:
                    source = remote_addr  # refused by the decision itself
                try:
                    verdict, cfg = decisions.submit(proxy_name, source, remote_addr)
                except Overloaded as exc:
                    self._refuse(str(exc))
                    return
                if verdict is None:
                    self._refuse("authorization unavailable")
                    return
                self._log_decision(verdict, cfg)
                if verdict.get("unavailable"):
                    # Fail closed when authoritative SQLite policy cannot be loaded.
                    self._refuse("authorization unavailable")
                elif verdict.get("decision") == RP.DECISION_ALLOW:
                    self._send_json(200, {"reject": False, "unchange": True})
                else:
                    self._refuse(str(verdict.get("reason") or "denied"))

            self._with_slot(_handle)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Data Relay Link Remote Access Plugin (NewUserConn)")
    parser.add_argument(
        "--config",
        default="/etc/drlink/config.json",
        help="server config.json path",
    )
    parser.add_argument("--addr", default="", help="override listen addr host:port")
    parser.add_argument("--path", default="", help="override HTTP path")
    args = parser.parse_args()

    config_path = Path(args.config)
    if ROOT and not str(config_path).startswith(ROOT):
        if str(config_path).startswith("/"):
            config_path = Path(ROOT + str(config_path))
        else:
            config_path = Path(ROOT) / config_path

    cfg = {}
    if config_path.is_file():
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    listen = args.addr or str(cfg.get("access_plugin_addr") or ACL.DEFAULT_PLUGIN_ADDR)
    plugin_path = args.path or str(cfg.get("access_plugin_path") or ACL.DEFAULT_PLUGIN_PATH)
    if ":" not in listen:
        raise SystemExit("ERROR: access plugin addr must be host:port")
    host, port_s = listen.rsplit(":", 1)
    if host not in ("127.0.0.1", "::1", "localhost"):
        # Product requirement: local-only listener.
        print("WARNING: forcing loopback bind; refusing non-local %s" % host, file=sys.stderr)
        host = "127.0.0.1"
    port = int(port_s)

    cache = PolicyCache(config_path)
    handler = make_handler(cache, plugin_path)
    if AccessServer is None:
        raise SystemExit(
            _BOUNDED_LOAD_ERROR or "ERROR: missing frp_bounded_server.py; refusing unbounded server"
        )

    server = AccessServer((host, port), handler)
    print("drlink-access listening on http://%s:%s%s" % (host, port, plugin_path), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
