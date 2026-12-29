#!/usr/bin/env python3
"""FRP NewUserConn HTTP plugin for canonical Remote Access policy.

Listens on loopback only. frps POSTs NewUserConn events; this process
returns reject=true/false. SQLite control-plane policy is authoritative.
Connection logging is best-effort and never changes the authorization decision.

It also ends open connections of public ports once a change withdraws their
access (OpenConnections): frps itself asks once and keeps what it accepted.
"""
from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import pwd
import socket
import struct
import sys
import threading
import time
from collections import Counter, OrderedDict, deque
from pathlib import Path
from urllib.parse import urlparse, parse_qs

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

# How many new connections may wait for their access decision at once. One that waits costs a socket and its place in
# DecisionQueue, no thread; when the queue is full the busiest port loses connections, not whoever comes last.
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
# How long a new connection may wait for its decision before it is refused, and how many different (port, source)
# pairs one verified snapshot decides.
ACCESS_DECISION_DEADLINE_SECONDS = 5.0
ACCESS_BATCH_MAX = 64


if _BOUNDED is not None:
    class AccessServer(_BOUNDED.CallbackServer):
        """Production callback server of the access plugin (module-level for regression tests)."""

        max_waiting = ACCESS_MAX_CONCURRENT  # connections that may wait for a decision
        request_queue_size = ACCESS_MAX_CONCURRENT * 2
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


class _Ticket:
    __slots__ = ("path", "remote_addr", "request", "ends", "state")

    def __init__(self, path, remote_addr, request, ends):
        self.path, self.remote_addr, self.request, self.ends = path, remote_addr, request, ends
        self.state = "waiting"  # -> deciding -> answered, or waiting/deciding -> refused


class _Turn:
    """Connections waiting under one Agent, port or source; the parts of each take turns."""
    __slots__ = ("count", "parts")

    def __init__(self, parts):
        self.count, self.parts = 0, parts


class DecisionQueue:
    """Decides waiting connections together, in turn, and within a deadline.

    One slow or flooded port must not take the authorization of the others with it. frps does not cancel the
    callback of a visitor that gave up, so a queue that serves strictly in order and one by one spends its time on
    connections nobody waits for any more.

    * Agents take turns, then the ports of an Agent, then the sources of a port.
    * All connections of one source to one port that are waiting when a decision starts share that decision. Every
      decision still reads a snapshot taken after the connection arrived; nothing is kept for later connections.
    * One verified read snapshot decides up to ``ACCESS_BATCH_MAX`` different (port, source) pairs.
    * When the queue is full, each newcomer costs the busiest source of the busiest port of the busiest Agent its
      newest connection.
    * A connection without a decision after ``deadline`` seconds is refused, whatever the decision is doing.
    * Decisions pause as long as the last one took, so they cannot keep the callbacks from being read and answered.
      A second one starts beside a decision only when that one hangs.

    ``add`` and ``expire`` return the requests to refuse; ``decided([(ticket, verdict or None)], cfg)`` gets the others.
    """
    HANGING_SECONDS = 0.5

    def __init__(self, decide, decided, *, deciders, limit, deadline):
        self._decide, self._decided = decide, decided
        self._limit, self._deadline = limit, deadline
        self._cond = threading.Condition()
        self._waiting = _Turn(OrderedDict())  # Agent -> port -> source -> tickets
        self._order = deque()                 # every ticket, oldest first
        self._running, self._started, self._pause_until = 0, 0.0, 0.0
        self._closed = False
        self._threads = [threading.Thread(target=self._run, name="drlink-access-decide", daemon=True)
                         for _ in range(deciders)]
        for thread in self._threads:
            thread.start()

    def add(self, agent, proxy, source, remote_addr, request):
        """Queue one connection. Returns the request that lost its place to it (possibly itself), or None."""
        ticket = _Ticket((agent, proxy, source), remote_addr, request, time.monotonic() + self._deadline)
        with self._cond:
            turn = self._waiting
            turn.count += 1
            for part, inside in zip(ticket.path, (OrderedDict, OrderedDict, deque)):
                following = turn.parts.get(part)
                if following is None:
                    following = turn.parts[part] = _Turn(inside())
                turn = following
                turn.count += 1
            turn.parts.append(ticket)
            self._order.append(ticket)
            if self._waiting.count == 1:
                self._cond.notify_all()
            return self._drop_from_busiest() if self._waiting.count > self._limit else None

    def expire(self, now):
        """Returns ``(requests whose time is up, when the next one is)``."""
        refused = []
        with self._cond:
            while self._order:
                ticket = self._order[0]
                if ticket.state in ("waiting", "deciding"):
                    if ticket.ends > now:
                        return refused, ticket.ends
                    if ticket.state == "waiting":
                        self._remove(ticket, oldest=True)
                    ticket.state = "refused"
                    refused.append(ticket.request)
                self._order.popleft()
        return refused, None

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    @property
    def waiting(self):
        return self._waiting.count

    def _drop_from_busiest(self):
        turn = self._waiting
        for _ in range(3):
            turn = max(reversed(turn.parts.values()), key=lambda part: part.count)  # among equals the newest
        ticket = turn.parts[-1]
        self._remove(ticket, oldest=False)
        ticket.state = "refused"
        return ticket.request

    def _remove(self, ticket, oldest):
        """The deadline takes the oldest connection of a source, a full queue the newest."""
        agent, proxy, source = ticket.path
        proxies = self._waiting.parts[agent]
        sources = proxies.parts[proxy]
        tickets = sources.parts[source]
        tickets.parts.popleft() if oldest else tickets.parts.pop()
        for turn in (self._waiting, proxies, sources, tickets):
            turn.count -= 1
        self._forget_empty(self._waiting, agent, proxies, proxy, sources, source, tickets)

    @staticmethod
    def _forget_empty(waiting, agent, proxies, proxy, sources, source, tickets):
        if not tickets.count:
            del sources.parts[source]
        if not sources.count:
            del proxies.parts[proxy]
        if not proxies.count:
            del waiting.parts[agent]

    def _take(self):
        """The next batch: ``{(proxy, source): tickets}``."""
        batch = {}
        while self._waiting.count and len(batch) < ACCESS_BATCH_MAX:
            waiting = self._waiting
            agent, proxies = next(iter(waiting.parts.items()))
            proxy, sources = next(iter(proxies.parts.items()))
            source, tickets = next(iter(sources.parts.items()))
            for turn in (waiting, proxies, sources):
                turn.count -= tickets.count
            waiting.parts.move_to_end(agent)
            proxies.parts.move_to_end(proxy)
            for ticket in tickets.parts:
                ticket.state = "deciding"
            batch.setdefault((proxy, source), []).extend(tickets.parts)
            tickets.count = 0
            self._forget_empty(waiting, agent, proxies, proxy, sources, source, tickets)
        return batch

    def _next_batch(self):
        with self._cond:
            while not self._closed:
                if not self._waiting.count:
                    self._cond.wait()
                    continue
                now = time.monotonic()
                wait = (self._started + self.HANGING_SECONDS if self._running else self._pause_until) - now
                if wait <= 0:
                    self._running += 1
                    self._started = now
                    return self._take()
                self._cond.wait(wait)
        return None

    def _run(self):
        while True:
            batch = self._next_batch()
            if batch is None:
                return
            started, verdicts, cfg = time.monotonic(), {}, {}
            try:
                verdicts, cfg = self._decide([(key, tickets[0].remote_addr) for key, tickets in batch.items()])
            except Exception as exc:
                _LOG.warning("access decision batch failed (%s)", type(exc).__name__)
            answered = []
            with self._cond:
                now = time.monotonic()
                self._running -= 1
                self._pause_until = now + min(now - started, self.HANGING_SECONDS)
                self._cond.notify_all()
                for key, tickets in batch.items():
                    for ticket in tickets:
                        if ticket.state == "deciding":
                            ticket.state = "answered"
                            answered.append((ticket, verdicts.get(key)))
            try:
                self._decided(answered, cfg)
            except Exception as exc:
                _LOG.warning("access answers failed (%s)", type(exc).__name__)


def _decide_together(cache, asked):
    """Answer ``[((proxy, source), remote_addr)]`` from one verified read snapshot: ``({key: verdict}, cfg)``.

    A missing verdict means "authorization unavailable" and refuses the connection.
    """
    plane, load_error, cfg = cache.open_isolated()
    if load_error is not None or plane is None:
        unavailable = {"decision": RP.DECISION_DENY, "reason": RP.REASON_DB_UNAVAILABLE, "unavailable": True}
        return {key: dict(unavailable, proxy_name=key[0], source_ip=addr,
                          timestamp=_utc_now()) for key, addr in asked}, cfg
    verdicts = {}
    try:
        validated = getattr(plane, "_access_validated_revision", None)
        requests = [(key[0], addr) for key, addr in asked]
        for (key, _addr), verdict in zip(asked, RP.authorize_remote_together(plane, requests, validated)):
            if isinstance(verdict, Exception):
                # A DB/API fault must reject this connection, not drop the plugin response or fail open.
                _LOG.warning("access decision failed (%s)", type(verdict).__name__)
            else:
                verdicts[key] = verdict
    finally:
        _release_plane(cache, plane, len(verdicts) == len(asked) and not any(
            str(v.get("reason") or "") in _REUSE_FAULT_REASONS for v in verdicts.values()))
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


class AccessCallbacks:
    """Turns frps callbacks into access decisions and answers them (application of the callback server)."""
    HEALTH_CHECKS = 4
    REPORT_SECONDS = 60.0

    def __init__(self, cache, plugin_path):
        self._cache, self._plugin_path = cache, plugin_path.rstrip("/")
        self._server = self._queue = self._undecided = self._decided = None
        self._health_slots = threading.BoundedSemaphore(self.HEALTH_CHECKS)
        self._refused, self._report_at = Counter(), 0.0
        self.open_connections = None  # set by main(): it acts on the frps of this machine
        self.not_watched = "open connections are not watched"

    def attach(self, server):
        self._server = server
        self._decided = DecidedLog()
        self._undecided = UndecidedLog(lambda: getattr(self._cache, "cfg", None))
        self._queue = DecisionQueue(lambda asked: _decide_together(self._cache, asked), self._answer,
                                    deciders=ACCESS_DB_MAX_CONCURRENT, limit=server.max_waiting,
                                    deadline=ACCESS_DECISION_DEADLINE_SECONDS)

    def close(self):
        if self._queue is not None:
            self._queue.close()
        for log in (self._decided, self._undecided):
            if log is not None:
                log.close()

    def tick(self, now):
        overdue, next_deadline = self._queue.expire(now)
        for req in overdue:
            self._refuse_undecided(req, RP.REASON_DECISION_TIMEOUT)
        if self._refused and now >= self._report_at:
            self._report_at = now + self.REPORT_SECONDS
            _LOG.warning("access overload: %d connections refused without a decision; most for %s",
                         sum(self._refused.values()), self._refused.most_common(1)[0][0])
            self._refused.clear()
        return 0.5 if next_deadline is None else next_deadline - now

    def request(self, req):
        parsed = urlparse(req.target)
        if req.method == "GET":
            if parsed.path in ("/healthz", "/health"):
                self._start_health_check(req)
            else:
                self._server.reply(req, 404, {"ok": False, "error": "not found"})
        elif req.method != "POST" or parsed.path.rstrip("/") != self._plugin_path:
            self._server.reply(req, 404, {"reject": True, "reject_reason": "not found"})
        else:
            self._callback(req, (parse_qs(parsed.query).get("op") or [""])[0])

    def _callback(self, req, op):
        try:
            message = json.loads((req.body or b"{}").decode("utf-8")) if req.body is not None else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            message = None
        if not isinstance(message, dict):
            self._refuse(req, "malformed request")
            return
        if (op or str(message.get("op") or "")) != "NewUserConn":
            # Only NewUserConn is registered; ignore others safely.
            self._server.reply(req, 200, {"reject": False, "unchange": True})
            return
        content = message.get("content")
        if not isinstance(content, dict):
            self._refuse(req, "malformed content")
            return
        session = content.get("user")
        agent = str(session.get("run_id") or "") if isinstance(session, dict) else ""
        proxy, remote_addr = str(content.get("proxy_name") or ""), str(content.get("remote_addr") or "")
        try:
            source = RP.parse_remote_addr(remote_addr)
        except Exception:
            source = remote_addr  # refused by the decision itself
        req.body = (proxy, str(source))  # for the overload report
        crowded_out = self._queue.add(agent, proxy, source, remote_addr, req)
        if crowded_out is not None:
            self._refuse_undecided(crowded_out, RP.REASON_OVERLOAD)

    def _refuse(self, req, reason):
        self._server.reply(req, 200, {"reject": True, "reject_reason": reason, "unchange": True})

    def _refuse_undecided(self, req, reason):
        proxy, source = req.body
        self._refused[proxy] += 1
        self._undecided.add(proxy, source, reason)
        self._refuse(req, "server busy")

    def _answer(self, answered, cfg):
        """Answer and record decided connections (on a decision thread). The visitor does not wait for the disk."""
        self._decided.add([verdict for _ticket, verdict in answered if verdict is not None], cfg)
        for ticket, verdict in answered:
            if verdict is None:  # the decision failed: there is no verdict to log
                self._undecided.add(ticket.path[1], str(ticket.path[2]), RP.REASON_AUTHORIZATION_ERROR)
            # Fail closed when the policy could not be read.
            if verdict is None or verdict.get("unavailable"):
                self._refuse(ticket.request, "authorization unavailable")
            elif verdict.get("decision") == RP.DECISION_ALLOW:
                self._server.reply(ticket.request, 200, {"reject": False, "unchange": True})
            else:
                self._refuse(ticket.request, str(verdict.get("reason") or "denied"))

    def _start_health_check(self, req):
        def check():
            status, payload = 503, {"ok": False, "error": "health check failed"}
            try:
                status, payload = self._health()
            except Exception as exc:
                _LOG.warning("access health check failed (%s)", type(exc).__name__)
            finally:
                self._health_slots.release()
                self._server.reply(req, status, payload)
        if not self._health_slots.acquire(blocking=False):
            self._server.reply(req, 503, {"reject": True, "reject_reason": "server busy", "unchange": True})
            return
        try:
            threading.Thread(target=check, name="drlink-access-health", daemon=True).start()
        except RuntimeError as exc:
            self._health_slots.release()
            _LOG.warning("access health check could not start (%s)", exc)
            self._server.reply(req, 503, {"ok": False, "error": "server busy"})

    def _health(self):
        plane, load_error, _cfg = self._cache.open_isolated()
        try:
            state = {}
            if plane is not None:
                try:
                    state = plane.status()
                except Exception:
                    load_error = load_error or "control DB unhealthy"
            ok = load_error is None and plane is not None
            revocation = self.open_connections.status() if self.open_connections is not None else {
                "state": "unavailable", "reason": self.not_watched, "checked_at": None}
            # New connections are decided whatever happens to the open ones, so that alone is no 503.
            return 200 if ok else 503, {
                "ok": ok, "error": load_error, "clients": int(state.get("clients") or 0),
                "published_services": int(state.get("services") or 0), "authority": "sqlite",
                "degraded": revocation["state"] != "ok", "revocation": revocation,
                "access_log": self._decided.status() if self._decided is not None else None}
        finally:
            _release_plane(self._cache, plane)


class DecidedLog:
    """Writes the decisions to the access log on a thread of its own, in their order.

    A disk that does not answer holds this thread only, and what it refused is written again later. Beyond ``LIMIT``
    waiting lines the oldest are left out and counted; ``close`` waits for what is there.
    """
    LIMIT = 20000
    AGAIN_SECONDS = 5.0

    def __init__(self):
        self._cond, self._lines, self._cfg = threading.Condition(), deque(), None
        self._lost, self._closed = 0, False
        self._lost_ever, self._failing = 0, False
        self._thread = threading.Thread(target=self._run, name="drlink-access-decided", daemon=True)
        self._thread.start()

    def add(self, verdicts, cfg):
        with self._cond:
            self._lines.extend(verdicts)
            self._cfg = cfg
            self._shorten()
            self._cond.notify_all()

    def _shorten(self):
        while len(self._lines) > self.LIMIT:
            self._lines.popleft()
            self._lost += 1
            self._lost_ever += 1

    def status(self):
        """For /healthz: lines that wait, lines lost since the start, and whether the last attempt to write failed."""
        with self._cond:
            return {"waiting": len(self._lines), "lost": self._lost_ever, "failing": self._failing}

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        self._thread.join(timeout=5)

    def _run(self):
        while True:
            with self._cond:
                self._cond.wait_for(lambda: self._closed or self._lines)
                if not self._lines:
                    return
                lines, cfg, lost, self._lost = list(self._lines), self._cfg, self._lost, 0
                self._lines.clear()
            if lost:
                _LOG.warning("access log: %d decisions were not recorded because the disk is too slow or refuses them", lost)
            written = True
            try:
                if ACL is not None:
                    written = ACL.emit_conn_logs(lines, cfg=cfg) is not False
            except Exception as exc:
                written = False
                _LOG.warning("access decision connection log failed (%s)", type(exc).__name__)
            with self._cond:
                self._failing = not written
                if written:
                    continue
                self._lines.extendleft(reversed(lines))
                self._shorten()
                if self._closed:
                    _LOG.warning("access log: %d decisions were not recorded, the service ends", len(self._lines))
                    return
                self._cond.wait_for(lambda: self._closed, timeout=self.AGAIN_SECONDS)


class UndecidedLog:
    """Puts connections that were refused without a decision into the access log.

    An overload must not cost a write for each connection it refuses, so the log gets one line for each (port,
    source, reason) and interval, with the number of connections. The writer is a thread of its own: neither the
    callbacks nor the decisions wait for the disk. Beyond ``KEYS`` sources the line names the port only.
    """
    INTERVAL_SECONDS = 10.0
    KEYS = 1000

    def __init__(self, cfg):
        self._cfg = cfg  # () -> the current configuration
        self._cond = threading.Condition()
        self._counts, self._closed = {}, False
        self._thread = threading.Thread(target=self._run, name="drlink-access-undecided", daemon=True)
        self._thread.start()

    def add(self, proxy, source, reason):
        with self._cond:
            key = (proxy, source, reason)
            if key not in self._counts and len(self._counts) >= self.KEYS:
                key = (proxy, "", reason)
                if key not in self._counts and len(self._counts) >= 2 * self.KEYS:
                    key = ("", "", reason)
            count, first = self._counts.get(key) or (0, _utc_now())
            self._counts[key] = (count + 1, first)
            if len(self._counts) == 1:
                self._cond.notify_all()

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()
        self._thread.join(timeout=5)

    def _run(self):
        closed = False
        while not closed:
            with self._cond:
                self._cond.wait_for(lambda: self._closed or self._counts)
                self._cond.wait_for(lambda: self._closed, timeout=self.INTERVAL_SECONDS)
                counts, self._counts, closed = self._counts, {}, self._closed
            if counts and ACL is not None:
                now = _utc_now()
                ACL.emit_conn_logs([{
                    "decision": RP.DECISION_DENY, "reason": reason, "proxy_name": proxy, "source_ip": source or None,
                    "count": count, "first_seen": first, "timestamp": now}
                    for (proxy, source, reason), (count, first) in counts.items()], cfg=self._cfg())


class TcpSockets:
    """The TCP sockets of one account, read and ended through the kernel's socket diagnosis (as ``ss -K`` does).

    Ending a socket of another process needs CAP_NET_ADMIN, which drlink-access.service grants for this only.
    """
    STATES = 1 << 1 | 1 << 4 | 1 << 5 | 1 << 8  # ESTABLISHED, FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT: data may still flow
    BY_FAMILY, DESTROY = 20, 21                 # SOCK_DIAG_BY_FAMILY, SOCK_DESTROY
    REQUEST, ACK, DUMP = 1, 4, 0x300
    ERROR, DONE = 2, 3

    def __init__(self, uid):
        self._uid = uid

    def _ask(self, kind, flags, family, states, sockid):
        """Every answer to one request as ``(message type, payload)``."""
        body = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, states) + sockid
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as link:  # NETLINK_SOCK_DIAG
            link.settimeout(5)
            link.bind((0, 0))
            link.sendto(struct.pack("=IHHII", 16 + len(body), kind, self.REQUEST | flags, 1, 0) + body, (0, 0))
            while True:
                data = link.recv(1 << 18)
                while len(data) >= 16:
                    size, message, _flags, _number, _port = struct.unpack_from("=IHHII", data)
                    if message == self.DONE:
                        return
                    yield message, data[16:size]
                    if message == self.ERROR:
                        return
                    data = data[(size + 3) & ~3:]

    def open(self):
        """``[(local port, peer address, handle)]``; the handle stays valid for this very socket only."""
        found = []
        for family in (socket.AF_INET, socket.AF_INET6):
            for message, payload in self._ask(self.BY_FAMILY, self.DUMP, family, self.STATES, bytes(48)):
                if message == self.ERROR:
                    code = -struct.unpack_from("=i", payload)[0]
                    raise OSError(code, os.strerror(code))
                sockid = payload[4:52]
                if struct.unpack_from("=I", payload, 64)[0] != self._uid:
                    continue
                port = struct.unpack_from("!H", sockid)[0]
                peer = socket.inet_ntop(family, sockid[20:24] if family == socket.AF_INET else sockid[20:36])
                found.append((port, str(RP.canonical_ip(peer)), (family, sockid)))
        return found

    def end(self, handle):
        """Reset one connection; False when it had already ended."""
        family, sockid = handle
        for _message, payload in self._ask(self.DESTROY, self.ACK, family, self.STATES, sockid):
            code = -struct.unpack_from("=i", payload)[0]
            if code in (errno.ENOENT, errno.ESTALE):
                return False
            if code:
                raise OSError(code, os.strerror(code))
            return True
        return False

    def problem(self):
        """Why connections could not be ended here; empty when they can."""
        try:
            self.end((socket.AF_INET, bytes(48)))  # no socket has these addresses: a kernel that can says so
        except OSError as exc:
            return "this kernel cannot end a connection of another process (%s)" % exc
        with open("/proc/self/status", encoding="ascii") as status:
            capabilities = next(int(line.split()[1], 16) for line in status if line.startswith("CapEff:"))
        return "" if capabilities >> 12 & 1 else "the service has no CAP_NET_ADMIN"


class OpenConnections:
    """Ends open connections of public ports that a change of the configuration no longer allows.

    The kernel's table of the sockets of frps is the list of open connections, so nothing is lost when this process
    or frps restarts. It is compared with the policy when the configuration revision changes, and every
    ``FULL_SECONDS`` whatever the database says: that also finds a change without a revision and a connection that
    was admitted while the policy changed. Connections that are still allowed are not touched.
    """
    POLL_SECONDS = 1.0
    FULL_SECONDS = 15.0
    LATE_SECONDS = 15.0

    def __init__(self, cache, sockets):
        self._cache, self._sockets = cache, sockets
        self._checked_at, self._checked, self._failure = None, time.monotonic(), None
        self._seen, self._revision, self._looked_at, self._warned = None, None, 0.0, None
        self.problem = sockets.problem()
        if self.problem:
            _LOG.warning("open connections stay when their access is withdrawn: %s", self.problem)

    def start(self):
        threading.Thread(target=self._run, name="drlink-access-open", daemon=True).start()
        return self

    def _run(self):
        while True:
            time.sleep(self.POLL_SECONDS)
            try:
                self.look()
                self._warned = None
            except Exception as exc:
                if str(exc) != self._warned:
                    self._warned = str(exc)
                    _LOG.warning("open connections could not be checked: %s", exc)

    def status(self):
        """Whether withdrawn access really ends. ``checked_at`` is when the last complete comparison began: every
        change that was stored before it has been applied to the open connections."""
        late = time.monotonic() - self._checked > self.LATE_SECONDS
        reason = self.problem or self._failure or ("the last comparison is too long ago" if late else "")
        return {"state": "unavailable" if self.problem else "degraded" if reason else "ok",
                "reason": reason, "checked_at": self._checked_at}

    def look(self):
        """One comparison; returns how many connections were ended. What fails is tried again the next time."""
        began = time.time()
        try:
            ended = self._look()
        except Exception as exc:
            self._failure = str(exc) or type(exc).__name__
            raise
        self._checked_at, self._checked, self._failure = began, time.monotonic(), None
        return ended

    def _look(self):
        root = RP.root_from_cfg(json.loads(self._cache.config_path.read_text(encoding="utf-8")))
        seen = self._cache._db_fingerprint(root)  # taken first: a commit during the work causes another look
        due = time.monotonic() - self._looked_at >= self.FULL_SECONDS
        if seen == self._seen and not due:
            return 0
        open_now = self._sockets.open()
        if not open_now:
            self._seen, self._revision, self._looked_at = seen, None, time.monotonic()
            return 0
        plane, load_error, cfg = self._cache.open_isolated()
        if plane is None:
            raise RuntimeError(load_error)
        try:
            revision = plane.current_revision()
            if revision == self._revision and not due:
                return 0  # an Agent reported something; the configuration is the same
            withdrawn = RP.withdrawn_port_connections(plane, [(port, source) for port, source, _handle in open_now])
        finally:
            _release_plane(self._cache, plane)
        if withdrawn is None:
            raise RuntimeError("the policy cannot be read now")
        lost = [((port, source), handle) for port, source, handle in open_now if (port, source) in withdrawn]
        ended = Counter(key for key, handle in lost if self._sockets.end(handle))
        if lost:
            still = {handle for _port, _source, handle in self._sockets.open()}
            left = sum(handle in still for _key, handle in lost)
            if left:
                raise RuntimeError("%d open connection(s) without access could not be ended" % left)
        self._seen, self._revision, self._looked_at = seen, revision, time.monotonic()
        if ended and ACL is not None:
            ACL.emit_conn_logs([dict(
                {field: withdrawn[key].get(field) for field in ("client_id", "client_label", "service_id")},
                public_port=key[0], source_ip=key[1], decision=RP.DECISION_DENY, reason=RP.REASON_POLICY_REVOKED,
                policy_generation=revision, timestamp=_utc_now(), count=count) for key, count in sorted(ended.items())], cfg=cfg)
        return sum(ended.values())


def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def make_handler(cache: PolicyCache, plugin_path: str):
    return AccessCallbacks(cache, plugin_path)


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
            _BOUNDED_LOAD_ERROR or "ERROR: missing frp_bounded_server.py"
        )

    # Reading callbacks must not wait 5 ms for every system call while a decision runs.
    sys.setswitchinterval(0.001)
    server = AccessServer((host, port), handler)
    if not ROOT:
        try:
            handler.open_connections = OpenConnections(cache, TcpSockets(pwd.getpwnam("drlink-frps").pw_uid)).start()
        except Exception as exc:  # new connections are decided whatever happens here
            handler.not_watched = str(exc) or type(exc).__name__
            _LOG.warning("open connections stay when their access is withdrawn: %s", exc)
    print("drlink-access listening on http://%s:%s%s" % (host, port, plugin_path), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
