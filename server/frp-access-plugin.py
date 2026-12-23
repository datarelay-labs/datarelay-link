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
import re
import sys
import threading
import time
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
# The full SQLite integrity/foreign-key scan is O(control DB size): ~44 ms CPU at 7 MB, 94% of the per-connection
# cost measured on the shared Server (OBS-P005). DEFAULT 0 KEEPS THE EXISTING CONTRACT: one full fail-closed scan per
# NewUserConn (test-access-control: test_newuserconn_integrity_scan_count). A value N>0 is an OPT-IN trade-off (owner
# decision): the scan then runs on the first request, whenever the DB/WAL file fingerprint changes, and at least every
# N seconds; in between only the cheap revision/generation check runs. Corruption that changes no file would be
# noticed within N seconds instead of on the next connection.
ACCESS_INTEGRITY_RECHECK_SECONDS = float(os.environ.get("FRP_ACCESS_INTEGRITY_RECHECK_SECONDS", "0"))
_ACCESS_REQUEST_SLOTS = threading.BoundedSemaphore(ACCESS_MAX_CONCURRENT)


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
        self._inner = RP.ControlPlaneCache(config_path)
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

        self._reader_slots.acquire()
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
            gen = RP.generation_status(plane, "remote")  # complete integrity + foreign-key scan
            if gen.get("healthy") and gen.get("revision") is not None:
                self._validated = (fingerprint, int(gen["revision"]), started)
                return int(gen["revision"])
            self._validated = None
            return None


def make_handler(cache: PolicyCache, plugin_path: str, *, relay_fixture_binding=None,
                 relay_session_fence=None, relay_transport_check=None,
                 relay_authority_check=None, relay_native_inventory=None,
                 relay_source_bindings=None,relay_public_admission=None):
    # The ordinary installed handler never receives these internal callbacks.
    # An isolated session supervisor must provide all three trusted adapters.
    # Neither loopback nor a caller's headers are transport authentication.
    session_lane = relay_session_fence is not None
    adapters = (relay_transport_check, relay_authority_check, relay_native_inventory)
    if (session_lane and (relay_fixture_binding is not None or not all(callable(a) for a in adapters))
            or not session_lane and any(a is not None for a in adapters)):
        raise ValueError("incomplete private relay session callback boundary")
    if relay_public_admission is not None and (
            not session_lane or relay_source_bindings is None or not callable(relay_public_admission)):
        raise ValueError("invalid public Web admission boundary")
    if relay_source_bindings is not None:
        import frp_frontend as frontend
        if (not session_lane or not isinstance(relay_source_bindings,frontend.NativeWebIngressSourceBindings)):
            raise ValueError("invalid private relay ingress source boundary")
    # An isolated native fixture can further restrict the existing handler
    # to one reviewed publication/proxy. This is not a production CLI option,
    # identity credential, activation receipt or alternate policy engine.
    if relay_fixture_binding is not None:
        scope = dict(relay_fixture_binding)
        if (not ROOT or Path(ROOT).resolve() == Path("/") or
                Path(ROOT).resolve() not in cache.config_path.resolve().parents or
                not all(isinstance(scope.get(k),str) and scope[k] for k in
                        ("publication_id","owner_id","proxy_name","server_epoch")) or
                scope.get("target_mode") != "self" or scope.get("target_host") != "127.0.0.1" or
                type(scope.get("target_port")) is not int or not 1<=scope["target_port"]<=65535 or
                not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",scope["proxy_name"]) or
                type(scope.get("generation")) is not int or scope["generation"]<1 or
                type(scope.get("relay_port")) is not int or not 1024<scope["relay_port"]<=65535):
            raise ValueError("invalid isolated relay fixture binding")
    else:
        scope = None

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            # Keep journal noise low; authorization events go to access-conn.jsonl.
            if session_lane:
                # Private callback paths and auth payloads must not enter logs.
                sys.stderr.write("[drlink-access] private relay callback\n")
            else:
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

        def _close_plane(self, plane, reusable=False):
            if plane is None:
                return
            try:
                cache.release_isolated(plane, reusable)
            except Exception as release_exc:
                _LOG.warning("isolated access plane release failed (%s); closing directly", type(release_exc).__name__)
                try:
                    plane.close()
                except Exception as close_exc:
                    _LOG.warning("direct access plane close failed (%s)", type(close_exc).__name__)

        def do_GET(self):
            def _handle():
                if session_lane:
                    self._send_json(404, {"ok":False,"error":"not found"})
                    return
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
                        self._close_plane(plane)
                    return
                self._send_json(404, {"ok": False, "error": "not found"})

            self._with_slot(_handle)

        def do_POST(self):
            def _handle():
                parsed = urlparse(self.path)
                if session_lane:
                    try:
                        if relay_transport_check(self.request) is not True:
                            raise ValueError("private relay transport identity unavailable")
                    except Exception:
                        self._send_json(403, {"reject":True,"reject_reason":"relay session unavailable","unchange":True})
                        return
                    try:
                        if relay_authority_check() is not True:
                            raise ValueError("private relay authority no longer current")
                    except Exception:
                        relay_session_fence.retire()
                        self._send_json(403, {"reject":True,"reject_reason":"relay session unavailable","unchange":True})
                        return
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
                request_scope = scope
                if session_lane:
                    try:
                        content=req.get("content")
                        if req.get("op")!=op or not isinstance(content,dict):
                            raise ValueError("relay callback operation mismatch")
                        if op=="Login":
                            # Pre-auth, one-shot reservation only; no RunID adoption.
                            relay_session_fence.review_login(content)
                            self._send_json(200, {"reject":False,"unchange":True})
                            return
                        # Inventory comes from the exact private native process,
                        # never from the callback body. Loss retires this lane.
                        try:
                            inventory=relay_native_inventory()
                        except Exception:
                            relay_session_fence.retire()
                            raise
                        relay_session_fence.bind_native_control(inventory)
                        request_scope=relay_session_fence.callback_binding(op,content)
                        if op!="NewUserConn":
                            self._send_json(200, {"reject":False,"unchange":True})
                            return
                    except Exception as exc:
                        from drlink_mcp_tls import relay_failure_reason
                        _LOG.warning("private relay callback refused (%s: %s)",op,relay_failure_reason(exc))
                        self._send_json(200, {"reject":True,"reject_reason":"relay session binding mismatch","unchange":True})
                        return
                if scope is not None:
                    # NewProxy is registered only on the isolated FRPS lane.
                    # Reject unsupported operations, cross-route names, group
                    # sharing and requested dynamic/alternate port allocation.
                    content = req.get("content")
                    if (op not in ("NewProxy","NewUserConn") or req.get("op") != op
                            or not isinstance(content,dict)
                            or content.get("proxy_name") != scope["proxy_name"]
                            or content.get("proxy_type") != "tcp"):
                        self._send_json(200, {"reject":True,"reject_reason":"relay fixture binding mismatch","unchange":True})
                        return
                    if op == "NewProxy":
                        if (type(content.get("remote_port")) is not int
                                or content["remote_port"] != scope["relay_port"]
                                or content.get("group") or content.get("group_key")):
                            self._send_json(200, {"reject":True,"reject_reason":"relay fixture port mismatch","unchange":True})
                        else:
                            self._send_json(200, {"reject":False,"unchange":True})
                        return
                op = op or str(req.get("op") or "")
                if not session_lane and scope is None and op in ("NewProxy","CloseProxy"):
                    plane=None
                    try:
                        if req.get("op")!=op or not isinstance(req.get("content"),dict):
                            raise ValueError("main FRPS operation mismatch")
                        plane,load_error,_cfg=cache.open_isolated()
                        if plane is None or load_error is not None:
                            raise ValueError("main FRPS policy unavailable")
                        import frp_frontend as frontend
                        ids=self.headers.get_all("X-Frp-Reqid") or []
                        if len(ids)>1:
                            raise ValueError("ambiguous main FRPS request identity")
                        allowed=frontend.main_frps_registration_callback(plane,op,req["content"],
                            ids[0] if ids else None,self.request)
                        self._send_json(200,{"reject":not allowed,"unchange":True,
                            **({} if allowed else {"reject_reason":"PORT_MIGRATION_LEGACY_FENCED"})})
                    except Exception:
                        self._send_json(200,{"reject":True,"unchange":True,
                            "reject_reason":"main FRPS registration authority unavailable"})
                    finally:
                        self._close_plane(plane)
                    return
                if op != "NewUserConn":
                    # Other operations are not registered on the main lane.
                    self._send_json(200, {"reject": False, "unchange": True})
                    return
                content = req.get("content")
                if not isinstance(content, dict):
                    self._send_json(
                        200,
                        {"reject": True, "reject_reason": "malformed content", "unchange": True},
                    )
                    return

                plane = None
                reusable = False
                proxy_name = str(content.get("proxy_name") or "")
                remote_addr = str(content.get("remote_addr") or "")
                downstream_addr=remote_addr
                def refuse_ingress(what,exc):
                    # Tell the waiting connection now, not at its deadline.
                    from drlink_mcp_tls import relay_failure_reason
                    _LOG.warning("published connection refused (%s: %s)",what,relay_failure_reason(exc))
                    try:
                        relay_source_bindings.complete(request_scope,downstream_addr,False)
                    except Exception as closing:
                        _LOG.debug("refused connection already closed: %s",type(closing).__name__)
                if relay_source_bindings is not None:
                    try:
                        remote_addr=relay_source_bindings.consume(request_scope,downstream_addr)
                    except Exception as exc:
                        refuse_ingress("source",exc)
                        self._send_json(200,{"reject":True,"reject_reason":"ingress source unavailable","unchange":True})
                        return
                verified_public_lease=None
                if relay_public_admission is not None:
                    # Observe the live scheduler before opening the request
                    # policy plane; never acquire a second plane inside it.
                    try:
                        verified_public_lease=relay_public_admission(request_scope)
                        if not isinstance(verified_public_lease,dict):
                            raise ValueError("verified public Web lease required")
                    except Exception as exc:
                        refuse_ingress("proof",exc)
                        self._send_json(200,{"reject":True,"reject_reason":"web ingress proof unavailable","unchange":True})
                        return
                try:
                    plane, load_error, cfg = cache.open_isolated()

                    if load_error is not None or plane is None:
                        # Fail closed when authoritative SQLite policy cannot be loaded.
                        event = {
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "proxy_name": proxy_name,
                            "source_ip": remote_addr,
                            "decision": RP.DECISION_DENY,
                            "reason": RP.REASON_DB_UNAVAILABLE,
                        }
                        if ACL is not None:
                            try:
                                ACL.emit_conn_log(event, cfg=cfg)
                            except Exception as exc:
                                _LOG.warning("access denial connection log failed (%s)", type(exc).__name__)
                        self._send_json(
                            200,
                            {
                                "reject": True,
                                "reject_reason": "authorization unavailable",
                                "unchange": True,
                            },
                        )
                        return

                    try:
                        extra = {}
                        validated = getattr(plane, "_access_validated_revision", None)
                        if validated is not None:
                            extra["validated_revision"] = validated
                        if session_lane:
                            extra["expected_relay_binding"] = request_scope
                            if verified_public_lease is not None:
                                extra["verified_public_relay_lease"]=verified_public_lease
                        elif scope is not None:
                            extra["expected_fixture_binding"] = scope
                        elif req.get("op")=="NewUserConn" and re.search(r"-rs-rb-[0-9a-f]{26}$",proxy_name):
                            # Candidate admission must authenticate the actual
                            # installed callback; never pass a caller proof.
                            extra["restart_callback"]=(content,self.request)
                        verdict = RP.authorize_remote(
                            plane,
                            proxy_name=proxy_name,
                            source_ip=remote_addr,
                            **extra,
                        )
                    except Exception:
                        # A DB/API fault must reject this connection, not drop
                        # the plugin response or fail open.
                        self._send_json(
                            200,
                            {
                                "reject": True,
                                "reject_reason": "authorization unavailable",
                                "unchange": True,
                            },
                        )
                        return
                    # A lost correlation must not produce an ALLOW audit.
                    allowed=verdict.get("decision")==RP.DECISION_ALLOW
                    if relay_source_bindings is not None:
                        try:
                            completed=relay_source_bindings.complete(request_scope,downstream_addr,allowed)
                        except Exception:
                            completed=False
                        if not completed:
                            allowed=False
                            verdict={**verdict,"decision":RP.DECISION_DENY,"reason":"INGRESS_SOURCE_CORRELATION_LOST"}
                    # Logging must not affect allow/deny.
                    reusable = str(verdict.get("reason") or "") not in _REUSE_FAULT_REASONS
                    if ACL is not None:
                        try:
                            ACL.emit_conn_log(verdict, cfg=cfg)
                        except Exception as exc:
                            _LOG.warning("access decision connection log failed (%s)", type(exc).__name__)
                    if allowed:
                        self._send_json(200, {"reject": False, "unchange": True})
                    else:
                        reason = str(verdict.get("reason") or "denied")
                        self._send_json(
                            200,
                            {"reject": True, "reject_reason": reason, "unchange": True},
                        )
                finally:
                    self._close_plane(plane, reusable)

            self._with_slot(_handle)

    return Handler



class PrivateWebRelaySupervisor:
    """Linux lifecycle for an exact issued private Relay lease.

    Reuses the access handler and stock FRPS. Installed construction is
    restricted to the canonical Allocator service and existing private
    runtime workspace. It does not enable installed management dispatch.
    A failed teardown quarantines the lease rather than admitting another
    process.
    """
    # Published connections of one Agent that are decided at the same time.
    LANE_ADMISSIONS=12

    def __init__(self,plane,allocator,cache,*,workspace,frps_binary,installed_observer=None,qualification_http_port=None):
        import stat
        import drlink_mcp_tls as tls
        root=Path(plane.root or '/').resolve()
        runtime=Path(workspace)
        binary=Path(frps_binary)
        if root==Path('/'):
            if (type(installed_observer) is not tls.NativeManagementSourceObserver
                    or installed_observer.root!=root
                    or installed_observer.installed_service!='drlink-allocator.service'
                    or Path(allocator.config_path)!=Path('/etc/drlink/config.json')
                    or cache.config_path!=Path('/etc/drlink/config.json')
                    or runtime!=Path('/run/drlink/allocator')
                    or binary!=Path('/usr/local/bin/frps')):
                raise ValueError("installed private relay requires canonical service-owned resources")
            tls._require_installed_source_service('drlink-allocator.service')
        elif installed_observer is not None or qualification_http_port is not None:
            raise ValueError("isolated relay cannot use installed service authority")
        if qualification_http_port is not None:
            from frp_frontend import _web_relay_forbidden_ports, relay_installed_http_port, installed_relay_selection
            from frp_infrastructure_ports import web_relay_port_pool
            public=(root==Path('/') and qualification_http_port==80
                    and relay_installed_http_port(allocator.cfg)==80 and installed_relay_selection()==80)
            if (type(qualification_http_port) is not int or not (public or 1024<qualification_http_port<=65535)
                    or qualification_http_port in {6443,6103}
                    or not web_relay_port_pool(allocator.cfg)):
                raise ValueError("installed relay qualification HTTP port unavailable")
            with allocator.registry_lock():
                state=allocator.load_registry()
                if public:
                    from frp_frontend import assert_public_web_ports_available
                    assert_public_web_ports_available(plane,state)
                elif qualification_http_port in (_web_relay_forbidden_ports(plane,registry=state)
                                                |web_relay_port_pool(allocator.cfg)):
                    raise ValueError("installed relay qualification HTTP port conflicts")
        self._qualification_http_port=qualification_http_port
        if (sys.platform!="linux" or not runtime.is_absolute()
                or runtime.resolve(strict=True)!=runtime or root not in runtime.parents
                or root not in cache.config_path.resolve().parents):
            raise ValueError("private relay supervisor requires exact native root")
        info=runtime.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError("private relay runtime workspace is not owner-only")
        binary=Path(frps_binary)
        if not binary.is_absolute() or binary.resolve(strict=True)!=binary:
            raise ValueError("relay FRPS binary path must be exact")
        info=binary.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or not info.st_mode&0o111):
            raise ValueError("relay FRPS binary must be root-controlled and executable")
        if AccessServer is None:
            raise ValueError("bounded private access server unavailable")
        self._plane=plane
        self._allocator=allocator
        self._cache=cache
        # A policy callback keeps one of the lane cache's few reader slots
        # while it waits for this supervisor's locks. Checks made under those
        # locks therefore need readers of their own, or a handful of parallel
        # requests would wait for each other forever.
        self._authority_reader=PolicyCache(cache.config_path) if type(cache) is PolicyCache else cache
        self._installed_observer=installed_observer
        self._workspace=runtime
        self._binary=binary
        self._binary_identity=(info.st_dev,info.st_ino)
        self._lanes={}
        self._lock=threading.RLock()
        self._ingress=None
        self._draining_ingress=None
        self._direct_ingress={}

    def _authority_stamp(self,lease,preparation,draining):
        import hashlib
        import frp_state_paths as paths
        root=Path(self._plane.root or "/")
        try:
            db=Path(RP.db_path(str(root) if root!=Path('/') else None))
            stamps=[]
            for path in (db,Path(str(db)+'-wal'),Path(self._cache.config_path),
                         root/'etc/drlink',root/paths.REMOTE_SERVICE_TLS_TREE.path,
                         Path(self._allocator.registry_file)):
                try:
                    # Not ctime: SQLite resets the WAL's owner on every open.
                    info=path.stat()
                    stamps.append((info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns))
                except FileNotFoundError:
                    stamps.append(None)
            try:
                # The WAL index header carries SQLite's own change counter.
                with open(str(db)+'-shm','rb') as stream:
                    stamps.append(stream.read(48))
            except FileNotFoundError:
                stamps.append(None)
            return (hashlib.sha256(json.dumps(lease,sort_keys=True).encode()).digest(),
                    preparation,draining,*stamps)
        except (OSError,ValueError,TypeError,AttributeError):
            return None

    def _authority_current(self,lane,*,preparation=False,draining=False):
        import frp_frontend as frontend
        if preparation and draining or lane.get("preparation_only",False)!=preparation:
            return False
        if lane["stopping"].is_set() or lane["fence"].retired:
            return False
        process=lane.get("process")
        if process is None or process.poll() is not None:
            return False
        try:
            selected=getattr(self,'_config_selected_qualification_port',None)
            if selected is not None and frontend.installed_relay_selection()!=selected:
                return False
            # One web connection asks for the same lease many times. A positive
            # answer is reused for at most one second, and only while every
            # store that can change it still has the stamp taken before it.
            # Parallel connections share one check instead of repeating it.
            if self._authority_reused(lane["lease"],preparation,draining):
                return True
            with self.__dict__.setdefault('_authority_check',threading.Lock()):
                if self._authority_reused(lane["lease"],preparation,draining):
                    return True
                return self._authority_checked(lane["lease"],preparation,draining)
        except Exception:
            return False

    def _authority_reused(self,lease,preparation,draining):
        stamp=self._authority_stamp(lease,preparation,draining)
        return (stamp is not None and self.__dict__.setdefault('_authority_known',{}).get(
            stamp,float('-inf'))>time.monotonic()-1)

    def _authority_checked(self,lease,preparation,draining):
        import frp_frontend as frontend
        plane=None
        try:
            stamp=self._authority_stamp(lease,preparation,draining)
            now=time.monotonic()
            plane,error,_=self._authority_reader.open_isolated()
            if error is not None or plane is None or Path(plane.root or "/").resolve()!=Path(self._plane.root).resolve():
                return False
            verify=(frontend.web_relay_preparation_current if preparation else
                    frontend.web_relay_draining_current if draining else frontend.web_relay_lease_current)
            current=verify(plane,self._allocator,lease)
            if current is True and stamp is not None:
                known=self.__dict__.setdefault('_authority_known',{})
                if len(known)>=1024:
                    known.clear()
                known[stamp]=now
            return current
        finally:
            if plane is not None:
                self._authority_reader.release_isolated(plane,False)

    def _control_authority_current(self,lane):
        if lane.get("preparation_only",False):
            return self._authority_current(lane,preparation=True)
        return (self._authority_current(lane)
                or lane.get("draining_only",False) and self._authority_current(lane,draining=True))

    def _inventory(self,lane):
        import frp_frontend as frontend
        peer=lane.get("peer")
        if peer is None or lane["stopping"].is_set():
            raise ValueError("private native relay process unavailable")
        return frontend.read_private_native_relay_inventory(lane["lease"]["scope"],peer,
            inventory_password=lane["inventory_password"])

    def _control_listener_current(self,lane,*,timeout=0.5):
        """Bounded accept-observation race, never substitute a free port.

        TCP connect can complete before FRPS accepts its reverse socket.
        Recheck the same connected tuple and exact child, not another port
        or a replaced process. Require listener ownership as well.
        """
        import socket
        peer=lane.get("peer")
        port=lane["lease"]["scope"]["control_port"]
        if peer is None or not peer.listening_ports_current([port]):
            return False
        deadline=time.monotonic()+timeout
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=timeout) as conn:
                while time.monotonic()<deadline:
                    if peer.owns(conn,peer_port=port):
                        return (lane.get("peer") is peer
                                and peer.listening_ports_current([port]))
                    if lane.get("peer") is not peer or not peer._current():
                        return False
                    time.sleep(0.01)
        except OSError:
            return False
        return False

    def _transport(self,lane,connection):
        peer=lane.get("peer")
        return (not lane["stopping"].is_set() and peer is not None
                and peer.callback(connection,callback_port=lane["lease"]["scope"]["callback_port"]))

    def _installed_qualification_owner(self,shared_frontend):
        import drlink_mcp_tls as tls
        if (getattr(self,'_qualification_http_port',None) is None
                or type(shared_frontend) is not SharedRelayFrontendOwner
                or shared_frontend.supervisor is not self
                or type(shared_frontend.generation) is not tls.NativeInstalledRelayFrontendGeneration
                or shared_frontend.generation.base!=Path('/')
                or shared_frontend.generation.verify_routes.management_contract.source_observer.allocator
                   is not self._installed_observer):
            raise ValueError("installed relay qualification requires exact lifecycle owner")
        tls._installed_control_transaction_owner(Path('/'),shared_frontend.generation.reload_exact,
                                                 shared_frontend.generation.verify_exact)
        selected=getattr(self,'_config_selected_qualification_port',None)
        if selected is not None:
            from frp_frontend import installed_relay_selection
            if installed_relay_selection()!=selected:
                raise ValueError("installed Relay selection changed; restart required")
        return shared_frontend

    def start(self,issued,*,startup_timeout=8.0,shared_frontend=None,preparation_predecessor=None):
        """Claim and stage exactly once; return metadata, never private material.

        Do not deliver Agent credentials until this succeeds. FRPS is bound
        only to its reviewed private addresses. Readiness authenticates the
        native registry socket; it does not imply a logged-in Agent or ALLOW.
        """
        import subprocess
        import frp_frontend as frontend
        installed=getattr(self,"_installed_observer",None) is not None
        if installed:
            self._installed_qualification_owner(shared_frontend)
        preparation=preparation_predecessor is not None
        if not isinstance(startup_timeout,(int,float)) or isinstance(startup_timeout,bool) or not 0<startup_timeout<=30:
            raise ValueError("invalid private relay startup bound")
        if (not isinstance(issued,dict) or set(issued)!={"lease","server_material","agent_response"}
                or not isinstance(issued["lease"],dict) or "material_receipt" not in issued["lease"]):
            raise ValueError("private relay requires exact issued material")
        with self._lock:
            lease=issued["lease"]
            lease_id=lease["lease_id"]
            if ("replacement" in lease)!=preparation:
                raise ValueError("private relay preparation identity required")
            if preparation:
                # Only the exact installed owner (or isolated native
                # fixture) can prepare a second private child.
                link=lease["replacement"]
                if not frontend._web_relay_predecessor_matches(preparation_predecessor,link):
                    raise ValueError("private relay preparation predecessor changed")
                prior=self._lanes.get(link["predecessor_lease_id"])
                if (prior is None or not frontend._web_relay_runtime_same(prior["lease"],preparation_predecessor)
                        or not self._authority_current(prior)):
                    raise ValueError("private relay preparation predecessor unavailable")
                if installed and not frontend._web_relay_runtime_same(
                        shared_frontend._owned_web_replacement_predecessor(lease["scope"]["owner_id"],link),
                        preparation_predecessor):
                    raise ValueError("installed relay preparation generation unconfirmed")
            elif installed and (shared_frontend.blocked or shared_frontend._web_stage is not None
                    or not shared_frontend.generation.verify_exact(shared_frontend._expected())):
                raise ValueError("installed relay qualification generation unconfirmed")
            if lease_id in self._lanes:
                raise ValueError("private relay runtime already owned")
            current=self._binary.stat()
            if (current.st_dev,current.st_ino)!=self._binary_identity or current.st_uid!=0 or current.st_mode&0o022:
                raise ValueError("private relay binary identity changed")
            claim_options=({"preparation_predecessor":preparation_predecessor} if preparation else {})
            claimed=frontend.claim_web_relay_runtime(self._plane,self._allocator,lease,**claim_options)
            scope=claimed["scope"]
            material=issued["server_material"]
            lane={"lease":claimed,"fence":frontend.WebRelaySessionFence(scope),
                  "stopping":threading.Event(),"peer":None,"process":None,
                  "server":None,"thread":None,"closed_callback":None,"directory":None,"inventory_password":None,
                  "material_staged":False,"material_removed":False,"child_group":None,
                  "preparation_only":preparation,
                  "server_ca_pem":issued["agent_response"].get("peer_ca"),"source_bindings":None}
            if "control_review" in claimed["material_receipt"]:
                lane["source_bindings"]=frontend.NativeWebIngressSourceBindings(scope,
                    authority_current=lambda:self._authority_current(lane),
                    peer_current=lambda:lane.get("peer"))
            self._lanes[lease_id]=lane
            try:
                directory,paths=frontend.stage_private_web_relay_material(self._workspace,material,
                    expected_certificate_sha256=claimed["material_receipt"]["server_certificate_sha256"])
                lane["directory"]=directory
                lane["material_staged"]=True
                config=frontend.render_web_relay_server_config(scope,server_material=paths,
                    callback_path=material["callback_path"],inventory_password=material["inventory_password"])
                lane["inventory_password"]=material["inventory_password"]
                path=directory.write_file("frps.toml",config.encode("utf-8"))
                handler=make_handler(self._cache,material["callback_path"],
                    relay_session_fence=lane["fence"],
                    relay_transport_check=lambda connection:self._transport(lane,connection),
                    relay_authority_check=lambda:self._control_authority_current(lane),
                    relay_native_inventory=lambda:self._inventory(lane),
                    relay_source_bindings=lane["source_bindings"],
                    relay_public_admission=(lambda route:self._verified_public_web_lease(lane,route))
                        if self._qualification_http_port==80 else None)
                # Shared policy cache; reuse bounded worker implementation.
                # Keep a small per-lane budget, not 512 workers per owner.
                class PrivateAccessServer(AccessServer):
                    # Twice the parallel admissions below: a decided callback
                    # may still be finishing while the next one arrives, and
                    # one refused here would leave its connection waiting.
                    max_concurrent=2*self.LANE_ADMISSIONS+8
                    request_queue_size=64
                    request_timeout=5.0
                server=PrivateAccessServer(("127.0.0.1",scope["callback_port"]),handler)
                lane["server"]=server
                thread=threading.Thread(target=server.serve_forever,
                    kwargs={"poll_interval":0.1},name="drlink-private-relay",daemon=True)
                thread.start()
                lane["thread"]=thread
                process=subprocess.Popen([str(self._binary),"-c",str(path)],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    cwd=directory.name,close_fds=True,start_new_session=True)
                lane["process"]=process
                lane["child_group"]=process.pid
                deadline=time.monotonic()+startup_timeout
                while time.monotonic()<deadline:
                    if process.poll() is not None or not thread.is_alive():
                        raise ValueError("private native relay exited during startup")
                    try:
                        if lane["peer"] is None:
                            lane["peer"]=frontend.LinuxRelayProcessPeer(process.pid,
                                expected_executable=self._binary,expected_uid=os.geteuid())
                        inventory=self._inventory(lane)
                    except (ValueError,OSError):
                        time.sleep(0.05)
                        continue
                    if inventory:
                        raise ValueError("private native relay not empty before delivery")
                    # Check the control listener belongs to this exact child,
                    # not merely that its inventory HTTP port is available.
                    if not self._control_listener_current(lane,timeout=min(0.5,max(0.01,deadline-time.monotonic()))):
                        time.sleep(0.05)
                        continue
                    if not self._control_authority_current(lane):
                        raise ValueError("private relay authority changed during startup")
                    return {"lease_id":lease_id,"scope_digest":scope["digest"],
                            "state":"PRIVATE_READY","activation":"NOT_ACTIVE"}
                raise ValueError("private native relay startup deadline exceeded")
            except BaseException:
                # Do not release a durable claim on ambiguous startup.
                # Keep the lane in memory even if teardown fails.
                try:
                    self.stop(lease_id)
                except Exception:
                    _LOG.warning("private relay startup cleanup incomplete; lease quarantined")
                raise

    def stop(self,lease_id):
        """Retire authority first, then stop only the child we spawned.

        No signal by stored PID, process enumeration or unknown-process kill.
        Keep the lease RETIRING even after cleanup; release is a separate
        operation with exact supervisor and ingress absence evidence.
        """
        import subprocess
        import frp_frontend as frontend
        with self._lock:
            lane=self._lanes.get(lease_id)
            if lane is None:
                raise ValueError("private relay runtime not owned by this supervisor")
            lane["stopping"].set()
            lane["fence"].retire()
            for ingress in (getattr(self,"_ingress",None),getattr(self,"_draining_ingress",None)):
                if ingress is not None and ingress.owns_lease(lease_id):
                    ingress.fence_lease(lease_id)
                    ingress.retire()
            for (owned_lease,_),owner in getattr(self,"_direct_ingress",{}).items():
                if owned_lease==lease_id:
                    owner.retire()
            bindings=lane.get("source_bindings")
            if bindings is not None:
                bindings.retire()
            retired=None
            authority_error=False
            try:
                retired=frontend.retire_web_relay_lease(self._plane,self._allocator,lease_id,
                    expected_scope_digest=lane["lease"]["scope"]["digest"])
                lane["lease"]=retired
            except Exception:
                authority_error=True
            process=lane["process"]
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            if process is not None and process.poll() is None:
                raise ValueError("private relay child teardown unconfirmed")
            group=lane.get("child_group")
            if group is not None:
                try:
                    os.killpg(group,0)
                except ProcessLookupError:
                    group_absent=True
                else:
                    group_absent=False
                if not group_absent:
                    raise ValueError("private relay process group remains")
            server,thread=lane["server"],lane["thread"]
            if server is not None:
                if thread is not None and thread.is_alive():
                    server.shutdown()
                    thread.join(timeout=3)
                    if thread.is_alive():
                        raise ValueError("private relay callback teardown unconfirmed")
                server.server_close()
                lane["closed_callback"]=server
                lane["server"]=None
                lane["thread"]=None
            callback=lane.get("closed_callback")
            if callback is not None:
                if not callback.closed_requests_drained():
                    # The caller may hold the supervisor lock that a worker
                    # needs for its final authority check. Reap on a later
                    # pass, never block or discard its receipt here.
                    return {"lease_id":lease_id,"state":"DRAINING","activation":"NOT_ACTIVE"}
                lane["closed_callback"]=None
            directory=lane["directory"]
            if directory is not None:
                directory.cleanup()
                if Path(directory.name).exists():
                    raise ValueError("private relay material teardown unconfirmed")
                lane["directory"]=None
                lane["material_removed"]=True
            lane["peer"]=None
            lane["inventory_password"]=None
            if authority_error:
                raise ValueError("private relay retirement persistence unavailable")
            return {"lease_id":lease_id,"state":"RETIRING","activation":"NOT_ACTIVE"}

    def reconcile(self):
        """Caller-driven expiry/revocation/fault scan, no autonomous retries."""
        with self._lock:
            retired=[]
            for lease_id,lane in list(self._lanes.items()):
                if (lane["lease"]["phase"]=="RETIRING" and lane["stopping"].is_set()
                        and lane["server"] is None and lane["directory"] is None
                        and lane.get("closed_callback") is None
                        and (lane["process"] is None or lane["process"].poll() is not None)):
                    continue
                if lane["stopping"].is_set() or not self._control_authority_current(lane):
                    retired.append(self.stop(lease_id))
            return retired

    def _local_retirement_complete(self,lease):
        """Nonblocking exact owned resource evidence; never infer cold absence."""
        lane=self._lanes.get(lease["lease_id"])
        if (lane is None or lane["lease"]!=lease or lease["phase"]!="RETIRING"
                or not lane["stopping"].is_set() or not lane["fence"].retired
                or not lane.get("material_staged") or not lane.get("material_removed")
                or lane["server"] is not None or lane.get("thread") is not None
                or lane.get("closed_callback") is not None or lane["directory"] is not None
                or lane.get("peer") is not None
                or (lane["process"] is not None and lane["process"].poll() is None)
                or (lane.get("source_bindings") is not None and not lane["source_bindings"].empty())):
            return False
        group=lane.get("child_group")
        if group is not None:
            try:
                os.killpg(group,0)
            except ProcessLookupError:
                group_absent=True
            except OSError:
                group_absent=False
            else:
                group_absent=False
            if not group_absent:return False
        for scheduler in (getattr(self,"_ingress",None),getattr(self,"_draining_ingress",None)):
            if scheduler is not None and scheduler.owns_lease(lease["lease_id"]):
                if not scheduler.reaped() or not scheduler.paths_absent():
                    return False
        return all(owner.absent() for key,owner in self._direct_ingress.items()
                   if key[0]==lease["lease_id"])

    def persist_local_retirement(self,lease):
        import frp_frontend as frontend
        with self._lock:
            updated=frontend.record_web_relay_runtime_retired(self._plane,self._allocator,lease,
                local_absence=self._local_retirement_complete)
            self._lanes[lease["lease_id"]]["lease"]=updated
            return updated

    def release(self,lease_id,*,ingress_absence):
        """Release only a locally owned, durably retired and fully reaped lane."""
        import frp_frontend as frontend
        if not callable(ingress_absence):
            raise ValueError("private relay ingress absence proof required")
        with self._lock:
            lane=self._lanes.get(lease_id)
            import drlink_mcp_tls as tls
            if (getattr(self,"_web_resources",None) is not None
                    or bool(tls._read_web_resource_inventory(Path(self._plane.root).resolve()))):
                raise ValueError("shared web generation resource retirement unconfirmed")
            for ingress in (getattr(self,"_ingress",None),getattr(self,"_draining_ingress",None)):
                if (ingress is not None and ingress.owns_lease(lease_id)
                        and (not ingress.reaped() or not ingress.paths_absent())):
                    raise ValueError("private relay ingress workers or listeners remain owned")
            if (lane is None or not lane["stopping"].is_set()
                    or lane["lease"]["phase"]!="RETIRING"
                    or lane["server"] is not None or lane["directory"] is not None
                    or lane.get("closed_callback") is not None or lane.get("thread") is not None
                    or (lane.get("source_bindings") is not None and not lane["source_bindings"].empty())
                    or (lane["process"] is not None and lane["process"].poll() is None)):
                raise ValueError("private relay teardown is not confirmed")
            direct={key:owner for key,owner in getattr(self,"_direct_ingress",{}).items()
                    if key[0]==lease_id}
            if any(not owner.absent() for owner in direct.values()):
                raise ValueError("direct fixture ingress retirement unconfirmed")
            result=frontend.release_retired_web_relay_lease(self._plane,self._allocator,lane["lease"],
                supervisor_absence=ingress_absence)
            for key in direct:
                del self._direct_ingress[key]
            del self._lanes[lease_id]
            return result



    def adopt_direct_ingress(self,lease_id,*,listener,proxy_name):
        """Internal isolated raw passthrough fixture, not public port allocation.

        Port publications still use existing installed authority. Do not
        bypass Host selection or TLS termination for an HTTP Web route.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        # The allocator's compound transaction supports same-thread
        # registry reads by the canonical lease authority check.
        with self._lock, self._allocator.remote_service_transaction():
            lane=self._lanes.get(lease_id)
            if lane is None or not self._authority_current(lane):
                raise ValueError("direct ingress lease authority unavailable")
            route=lane["lease"]["scope"]["routes"].get(proxy_name)
            plan=frontend.plan_pending_web_ingress(self._plane)
            matches=[r for r in plan["routes"] if route is not None
                and r["id"]==route["publication_id"] and r["state"]=="REVIEWED_INTENT"
                and r["selector_digest"]==route["selector_digest"]
                and r["generation"]==route["generation"]
                and r["owner_id"]==route["owner_id"]
                and r["tls_mode"]=="passthrough" and r["application"]=="https"]
            if (len(matches)!=1 or frontend.web_relay_effective_plan_digest(lane["lease"])!=plan["digest"]
                    or not isinstance(lane.get("source_bindings"),frontend.NativeWebIngressSourceBindings)):
                raise ValueError("direct fixture requires exact reviewed passthrough route")
            key=(lease_id,proxy_name)
            port=listener.getsockname()[1]
            forbidden=frontend._web_relay_forbidden_ports(
                self._plane,registry=self._allocator.load_registry())
            forbidden.update(frontend.web_relay_protected_ports(self._plane))
            for owner in self._direct_ingress.values():
                forbidden.add(owner.endpoint[1])
            resources=getattr(self,"_web_resources",None)
            if resources is not None:
                forbidden.add(resources.http_port)
            elif bool(tls._read_web_resource_inventory(Path(self._plane.root).resolve())):
                raise ValueError("web resource recovery required")
            if (getattr(self,"_ingress",None) is not None or key in self._direct_ingress
                    or port in forbidden):
                raise ValueError("direct fixture port or route conflicts with owned authority")
            owner=frontend.NativeDirectIngressListener(listener,route)
            try:
                retained=frontend.retain_direct_ingress(self._plane,self._allocator,lane["lease"],owner)
            except BaseException:
                owner.retire()
                raise
            lane["lease"]=retained
            self._direct_ingress[key]=owner
            return {"state":"OWNED","activation":"NOT_ACTIVE"}

    def start_direct_ingress(self,*,capacity=128):
        """Direct-only variant of the same bounded scheduler."""
        with self._lock:
            if self._ingress is not None or getattr(self,"_web_resources",None) is not None:
                raise ValueError("existing ingress generation owns acceptance")
            scheduler=SharedRelayIngressScheduler(self,None,{},capacity=capacity,
                direct=self._current_direct_ingress())
            self._ingress=scheduler
            scheduler.start()
            return {"state":"SCHEDULED","activation":"NOT_ACTIVE","routes":len(scheduler.direct)}

    def reap_direct_ingress(self):
        with self._lock:
            scheduler=self._ingress
            if (scheduler is None or scheduler.peer is not None
                    or not scheduler.reaped() or not scheduler.paths_absent()):
                raise ValueError("direct scheduler retirement unconfirmed")
            self._ingress=None
            return True

    def _current_direct_ingress(self):
        result={}
        for key,owner in self._direct_ingress.items():
            lease_id,proxy_name=key
            lane=self._lanes.get(lease_id)
            if owner.retired.is_set():
                continue
            if (lane is None or not self._authority_current(lane)
                    or not owner.current(lane["lease"]["scope"]["routes"].get(proxy_name))):
                raise ValueError("direct ingress route authority changed")
            receipt=lane["lease"].get("direct_ingress",{}).get(proxy_name)
            if (receipt is None or receipt["port"]!=owner.endpoint[1]
                    or (receipt["device"],receipt["inode"])!=owner.identity):
                raise ValueError("direct ingress durable receipt changed")
            result[key]=owner
        return result

    def relay_direct_ingress(self,lease_id,*,listener,proxy_name,scheduler,accepted):
        """Owned per-route native TCP accept path for isolated qualification.

        No listener is created here and no application bytes are relayed
        until the stock FRPS callback obtains the common policy decision.
        Shared hostname and HTTP termination adapters must select the route
        independently before entering a corresponding transport seam.
        """
        import frp_frontend as frontend
        with self._lock:
            lane=self._lanes.get(lease_id)
            bindings=lane.get("source_bindings") if lane else None
            owner=getattr(self,"_direct_ingress",{}).get((lease_id,proxy_name))
            if (not isinstance(bindings,frontend.NativeWebIngressSourceBindings)
                    or not isinstance(owner,frontend.NativeDirectIngressListener)
                    or owner.listener is not listener or not self._authority_current(lane)
                    or self._ingress is not scheduler or scheduler.direct.get((lease_id,proxy_name)) is not owner
                    or not scheduler.connection_current(accepted[0],lease_id,listener,proxy_name)):
                raise ValueError("isolated ingress source authority unavailable")
        accepted=bindings.accept_direct(listener,proxy_name,owner=owner,scheduler=scheduler,accepted=accepted)
        return self._relay_admitted_ingress(lane,bindings,accepted,scheduler=scheduler,
            listener=listener,proxy_name=proxy_name,frontend_peer=owner)

    def _verified_public_web_lease(self,lane,route):
        """Only the current, proven installed public scheduler can enter policy.

        The policy caller must separately consume one-use source correlation.
        Read-only owner status and renewal can observe the same proof, but
        never derive policy admission from that observation. Request headers,
        ordinary callbacks, isolated fixtures and high-port qualification
        cannot supply this proof.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        from copy import deepcopy
        with self._lock:
            scheduler=self._ingress
            peer=scheduler.peer if scheduler is not None else None
            lease=lane["lease"]
            route=frontend.web_relay_policy_route(lease,route)
            item=scheduler.routes.get(route["publication_id"]) if scheduler is not None else None
            if (self._qualification_http_port!=80
                    or type(scheduler) is not SharedRelayIngressScheduler
                    or self._installed_observer is None
                    or Path(self._plane.root or "/").resolve()!=Path("/")
                    or self._lanes.get(lease["lease_id"]) is not lane
                    or lane.get("preparation_only",False) or lane.get("draining_only",False)
                    or "replacement" in lease and "promotion_commit" not in lease
                    or type(peer) is not frontend.NativeWebIngressFrontendPeer
                    or type(peer.generation) is not tls.NativeInstalledRelayFrontendGeneration
                    or not peer.installed_resources.transferred
                    or not scheduler.current()
                    or not scheduler.lease_admission_current(lease["lease_id"])
                    or item is None or item["lease_id"]!=lease["lease_id"] or item["route"]!=route
                    or not peer._route_listener_current(route)
                    or not self._authority_current(lane)):
                raise ValueError("installed public Web ingress proof unavailable (%s)"%(
                    getattr(peer,"refused",None) or "lease or route"))
            review=peer.generation.verified_web_review
            if (review is None or review.get("public_http") is not True or review["http_port"]!=80
                    or review["plan_digest"]!=frontend.web_relay_effective_plan_digest(lease)
                    or review["server_epoch"]!=lease["scope"]["server_epoch"]):
                raise ValueError("installed public Web generation review changed")
            return deepcopy(lease)

    def _observe_public_ingress(self,owner_id,request):
        """One live owner-scoped observation, never an access grant or target health check."""
        with self._lock:
            lane=self._lanes.get(request['lease_id'])
            if lane is None:
                return None
            lease=lane['lease']
            scope=lease['scope']
            if (scope['owner_id']!=owner_id or scope['server_epoch']!=request['server_epoch']
                    or scope['digest']!=request['scope_digest']):
                return None
            try:
                import frp_frontend as frontend
                effective=frontend._web_relay_effective_scope(lease)
                routes=[scope['routes'][proxy] for proxy in effective['routes']]
                if not routes or not lane['fence'].online_control_current(self._inventory(lane)):
                    return None
                self._verified_public_web_lease(lane,routes[0])
                scheduler=self._ingress
                for wire in routes:
                    route=frontend.web_relay_policy_route(lease,wire)
                    item=scheduler.routes.get(route['publication_id'])
                    if (item is None or item['lease_id']!=lease['lease_id']
                            or item['route']!=route or not scheduler.peer._route_listener_current(route)):
                        return None
                # Even a removed effective route retains its signed FRPS wire
                # listener until the original lease is independently retired.
                if not lane['peer'].listening_ports_current([r['relay_port'] for r in scope['routes'].values()]):
                    return None
                return self._verified_public_web_lease(lane,routes[0])
            except Exception:
                return None

    def relay_frontend_ingress(self,lease_id,*,listener,proxy_name,frontend_peer,mode,accepted,scheduler):
        """Only a reviewed, isolated Unix worker can supply a source frame."""
        import frp_frontend as frontend
        with self._lock:
            lane=self._lanes.get(lease_id)
            bindings=lane.get("source_bindings") if lane else None
            if (not isinstance(bindings,frontend.NativeWebIngressSourceBindings)
                    or not isinstance(frontend_peer,frontend.NativeWebIngressFrontendPeer)
                    or frontend_peer.generation.base!=Path(self._plane.root).resolve()
                    or not self._authority_current(lane)
                    or self._ingress is not scheduler or scheduler.peer is not frontend_peer
                    or scheduler.draining()
                    or not scheduler.connection_current(accepted[0],lease_id,listener,proxy_name)):
                raise ValueError("isolated frontend ingress authority unavailable")
            plane,error,_=self._authority_reader.open_isolated()
            try:
                if error is not None or plane is None or Path(plane.root or "/").resolve()!=Path(self._plane.root).resolve():
                    raise ValueError("isolated frontend plan unavailable")
                plan=frontend.plan_pending_web_ingress(plane)
            finally:
                if plane is not None:
                    self._authority_reader.release_isolated(plane,False)
            if plan["digest"]!=frontend_peer.plan_digest:
                raise ValueError("frontend ingress plan no longer current")
            candidates=[r for r in plan["routes"] if r.get("proxy_name")==proxy_name
                        and r["owner_id"]==lane["lease"]["scope"]["owner_id"]
                        and r["state"]=="REVIEWED_INTENT"]
            if len(candidates)!=1:
                raise ValueError("frontend ingress route no longer reviewed")
            route=candidates[0]
            expected=("TLS_PASSTHROUGH" if route["tls_mode"]=="passthrough" else
                      "HTTP" if route["application"] in ("http","https") else None)
            if mode!=expected or expected is None:
                raise ValueError("frontend ingress protocol mismatch")
            tls_origin=(route if expected=="HTTP" and route["application"]=="https" else None)
            policy_route=frontend.web_relay_policy_route(lane["lease"],lane["lease"]["scope"]["routes"][proxy_name])
            gate=lane.setdefault("admissions",threading.BoundedSemaphore(self.LANE_ADMISSIONS))
        # A burst waits here for its turn. The lane's callback server closes
        # what exceeds its workers, which would fail those requests instead.
        if not gate.acquire(timeout=10):
            raise ValueError("published connection admission is saturated")
        held=[gate]
        def admitted():
            if held:
                held.pop().release()
        try:
            accepted=bindings.accept_frontend(listener,proxy_name,frontend_peer=frontend_peer,mode=mode,accepted=accepted,
                policy_route=policy_route)
            return self._relay_admitted_ingress(lane,bindings,accepted,scheduler=scheduler,
                listener=listener,proxy_name=proxy_name,frontend_peer=frontend_peer,tls_origin=tls_origin,
                idle_timeout=plan["topology"]["idle_timeout_seconds"],admitted=admitted)
        finally:
            admitted()

    def _relay_admitted_ingress(self,lane,bindings,accepted,*,scheduler,listener,proxy_name,
                                frontend_peer=None,tls_origin=None,idle_timeout=None,admitted=None):
        import frp_frontend as frontend
        import frp_egress_runtime as runtime
        key,ingress,upstream=accepted
        try:
            allowed=bindings.wait_admission(key,ingress,upstream)
            if admitted is not None:
                admitted()
            if not allowed:
                return {"state":"DENIED","activation":"NOT_ACTIVE"}
            # Canonical callback admission is required before pinning. A
            # successor cannot inherit a pending or arbitrary connection.
            lease_id=lane["lease"]["lease_id"]
            web=isinstance(frontend_peer,frontend.NativeWebIngressFrontendPeer)
            if tls_origin is not None:
                options=({'installed_peer':frontend_peer}
                         if Path(self._plane.root).resolve()==Path('/') else {})
                context,hostname=frontend.native_origin_tls_context(self._plane.root,tls_origin,**options)
            if web and not scheduler.pin_admitted(ingress,lease_id,listener,proxy_name,frontend_peer):
                return {"state":"DENIED","activation":"NOT_ACTIVE"}
            def authorized():
                if not self._authority_current(lane):
                    # Only a socket already pinned by the canonical
                    # callback may use the predecessor's drain authority.
                    if not (web and scheduler.draining()
                            and lane.get("draining_only",False)
                            and self._authority_current(lane,draining=True)):
                        return False
                if web:
                    try:
                        if (getattr(self,"_ingress",None) is scheduler and not scheduler.draining()
                                and scheduler.connection_current(ingress,lease_id,listener,proxy_name)
                                and frontend_peer.current()):
                            return True
                    except (OSError,ValueError,KeyError,TypeError) as exc:
                        _LOG.debug('Current ingress proof unavailable: %s',type(exc).__name__)
                    # A proof may race the one-way admission fence. Retry
                    # only against the explicitly retained predecessor.
                    return (getattr(self,"_draining_ingress",None) is scheduler
                            and scheduler.draining()
                            and scheduler.draining_connection_current(
                                ingress,lease_id,listener,proxy_name,frontend_peer))
                return (getattr(self,"_ingress",None) is scheduler
                        and scheduler.connection_current(ingress,lease_id,listener,proxy_name)
                        and (frontend_peer is None or (
                            frontend_peer.current(frontend_peer.route)
                            if isinstance(frontend_peer,frontend.NativeDirectIngressListener)
                            else frontend_peer.current())))
            if not authorized():
                return {"state":"DENIED","activation":"NOT_ACTIVE"}
            timeout=idle_timeout if idle_timeout is not None else frontend.DEFAULT_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS
            if tls_origin is not None:
                outcome=frontend.relay_verified_https_origin(ingress,upstream,
                    context=context,hostname=hostname,authorize_fn=authorized,idle_timeout=timeout)
            else:
                outcome=runtime.relay_bidirectional(ingress,upstream,
                    authorize_fn=authorized,idle_timeout=timeout)
            return {"state":"CLOSED","outcome":outcome,"activation":"NOT_ACTIVE"}
        finally:
            bindings.close_connection(key,ingress,upstream)

    def shared_control_reviews(self,*,preparation_lease_id=None,retiring_predecessor_id=None):
        """Snapshot current private children for a reviewed frontend transition.

        The caller must still fence configuration replacement and confirm
        the exact rendered mapping before delivering Agent material. Never
        reconstruct a live mapping solely from persisted leases after restart.
        """
        from copy import deepcopy
        with self._lock:
            reviews=[]
            if retiring_predecessor_id is not None:
                lane=self._lanes.get(retiring_predecessor_id)
                if lane is None or not lane.get("draining_only",False):
                    raise ValueError("private relay predecessor is not draining")
            for lane in self._lanes.values():
                lease=lane["lease"]
                if lease["lease_id"]==retiring_predecessor_id:
                    continue
                review=lease.get("material_receipt",{}).get("control_review")
                preparation=lane.get("preparation_only",False)
                if preparation and lease["lease_id"]!=preparation_lease_id:
                    continue
                if review is None or not self._control_authority_current(lane):
                    continue
                if "runtime_claim" not in lease or lane["peer"] is None:
                    raise ValueError("private relay control ownership unavailable")
                port=review["private_port"]
                if port!=lease["scope"]["control_port"]:
                    raise ValueError("private relay control review changed")
                if not self._control_listener_current(lane):
                    raise ValueError("private relay control child identity mismatch")
                if not self._control_authority_current(lane):
                    raise ValueError("private relay control authority changed")
                reviews.append(deepcopy(review))
            return reviews


    def shared_control_route_peers(self):
        """Exact public certificate proof material; no private keys or tokens."""
        with self._lock:
            result={}
            for lane in self._lanes.values():
                lease=lane["lease"]
                receipt=lease.get("material_receipt",{})
                review=receipt.get("control_review")
                if review is not None:
                    result[review["control_tls_name"]]={"review":review,
                        "ca_pem":lane.get("server_ca_pem"),
                        "fingerprint":receipt["server_certificate_sha256"]}
            from copy import deepcopy
            return deepcopy(result)

    def shared_control_retired_names(self):
        """Include all durable retired routes, even after cold supervisor restart."""
        import frp_frontend as frontend
        with self._lock:
            with self._allocator.registry_lock():
                records,_=frontend._web_relay_leases_locked(self._plane)
                names={r["material_receipt"]["control_review"]["control_tls_name"]
                       for r in records.values() if r["phase"]=="RETIRING"
                       and "control_review" in r.get("material_receipt",{})}
                for sid,hold in frontend._port_rollback_holds(self._plane).items():
                    publication=frontend._rollback_publication_preparation(self._plane,sid,hold)
                    if publication is not None:
                        names.update(r["material_receipt"]["control_review"]["control_tls_name"]
                                     for r in publication.get("released_lanes",{}).values())
                        names.update(r["material_receipt"]["control_review"]["control_tls_name"]
                                     for r in publication.get("retired_leases",{}).values())
                return names

    def transition_shared_control_frontend(self,*,expected_sha256,previous_reviews,
                                           reload_exact,verify_exact):
        """Apply only the current supervised control mapping in an isolated root.

        The lifecycle's native frontend owner supplies exact reload and
        generation/worker verification; no caller-supplied HTTP flags.
        Never return Agent credentials from this operation.
        """
        import drlink_mcp_tls as tls
        with self._lock:
            current=self.shared_control_reviews()
            return tls.transition_private_relay_frontend(self._plane.root,
                expected_sha256=expected_sha256,previous_reviews=previous_reviews,
                current_reviews=current,review_current=self.shared_control_reviews,
                reload_exact=reload_exact,verify_exact=verify_exact)

    def recover_shared_control_frontend(self,*,generation):
        """Cold isolated recovery, never resume old private children."""
        import drlink_mcp_tls as tls
        if (not isinstance(generation,tls.NativeRelayFrontendGeneration)
                or generation.base!=Path(self._plane.root or '/').resolve()):
            raise ValueError("native frontend recovery authority mismatch")
        if generation.base==Path('/'):
            tls._installed_control_transaction_owner(generation.base,generation.reload_exact,
                                                     generation.verify_exact)
            if (generation.verify_routes.management_contract.source_observer.allocator
                    is not self._installed_observer):
                raise ValueError("installed relay recovery observer mismatch")
        with self._lock:
            retained=[]
            def quarantine():
                retained.extend(self.recover())
                return True
            def reviews():
                return [lease['material_receipt']['control_review'] for lease in retained
                    if 'control_review' in lease.get('material_receipt',{})]
            return tls.recover_private_relay_frontend(self._plane.root,
                quarantine=quarantine,reload_exact=generation.reload_exact,
                verify_exact=generation.verify_exact,retained_reviews=reviews,
                port_recovery=(self._plane,self._allocator) if generation.base==Path("/") else None)

    def open_recovered_frontend_owner(self,*,generation):
        """Explicit startup seam; quarantine before attaching dispatch.

        Recovery may remove an exact old frontend mapping but may not
        infer that an old FRPS child or its session material is absent.
        """
        import frp_frontend as frontend
        with self._lock:
            self.recover_shared_control_frontend(generation=generation)
            with self._allocator.registry_lock():
                records,_=frontend._web_relay_leases_locked(self._plane)
                if any(lease["phase"]!="RETIRING" for lease in records.values()):
                    raise ValueError("native relay cold reservation quarantine unconfirmed")
            return SharedRelayFrontendOwner(self,generation)

    def handle_private_management(self,method,path,headers,raw,*,verifier,private_ports,transport_check,shared_frontend=None):
        """Isolated lifecycle dispatch; installed allocator does not call this.

        The native harness must own the HTTPS transport check (not HTTP
        headers or a request flag). Without shared_frontend, the endpoint
        remains private loopback. With an exact isolated frontend owner,
        shared credentials are withheld until native route verification.
        """
        import drlink_mgmt_sync as mgmt
        import frp_frontend as frontend
        if (method!='POST' or path not in ('/v1/web-relay/review','/v1/web-relay/session','/v1/web-relay/material',
                                           '/v1/web-relay/status','/v1/web-relay/renew','/v1/web-relay/revoke','/v1/web-relay/promote')):
            return None
        try:
            installed=Path(self._plane.root or '/').resolve()==Path('/')
            trusted=(isinstance(verifier,mgmt.AllocatorMgmtVerifier)
                and verifier.allocator is self._allocator
                and callable(transport_check) and transport_check() is True)
            if installed and trusted:
                self._installed_qualification_owner(shared_frontend)
        except Exception:
            trusted=False
        if (not trusted or shared_frontend is not None and (
                not isinstance(shared_frontend,SharedRelayFrontendOwner)
                or shared_frontend.supervisor is not self)):
            return 403,{'error':'private relay transport unavailable'}
        with self._lock:
            issued=None
            try:
                import drlink_mcp_tls as tls
                port_hold=(installed and path in ('/v1/web-relay/review','/v1/web-relay/session','/v1/web-relay/material')
                    and shared_frontend._port_finalization_blocks_successor())
                if port_hold and path!='/v1/web-relay/review':
                    raise ValueError("Port finalization quarantine must resolve before new Relay authority")
                unavailable=port_hold or (path in ('/v1/web-relay/review','/v1/web-relay/session','/v1/web-relay/material')
                        and shared_frontend is not None and (shared_frontend.blocked
                        or getattr(shared_frontend,"_web_stage",None) is not None
                        or bool(tls._read_web_resource_inventory(shared_frontend.generation.base))))
                if path=='/v1/web-relay/review':
                    return 200,frontend.review_authenticated_web_relay_plan(self._plane,
                        verifier,headers,raw,private_ports=private_ports,
                        available=shared_frontend is not None and not unavailable)
                replacement=False
                request=None
                if path in ('/v1/web-relay/session','/v1/web-relay/material',
                            '/v1/web-relay/status','/v1/web-relay/promote') and isinstance(raw,bytes) and len(raw)<=4096:
                    import json
                    request=json.loads(raw,object_pairs_hook=frontend._unique_json)
                    replacement=isinstance(request,dict) and (
                        path=='/v1/web-relay/session' and request.get('protocol_version')==4
                        or path=='/v1/web-relay/material' and request.get('protocol_version')==2)
                if path in ('/v1/web-relay/session','/v1/web-relay/material') and unavailable and not replacement:
                    raise ValueError('shared relay frontend requires recovery')
                if path=='/v1/web-relay/session':
                    options={}
                    if replacement:
                        if (not installed or shared_frontend is None or shared_frontend.blocked
                                or shared_frontend._web_stage is None
                                or getattr(shared_frontend,'_web_successor',None) is not None
                                or getattr(self,'_draining_ingress',None) is not None
                                or self._ingress is None or self._ingress.direct):
                            raise ValueError('managed replacement requires current installed Web owner')
                        options['owned_predecessor']=shared_frontend._owned_web_replacement_predecessor
                    plan=frontend.plan_pending_web_ingress(self._plane)
                    from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
                    with ExclusiveFileLock(lifecycle_lock_path(self._plane.root),timeout=0):
                        _,reply=frontend.reserve_authenticated_web_relay_lease(self._plane,
                            verifier,headers,raw,plan=plan,private_ports=private_ports,
                            shared_control=shared_frontend is not None,**options)
                    return 200,reply
                if path=='/v1/web-relay/material':
                    if replacement:
                        if not installed or shared_frontend is None or shared_frontend.blocked:
                            raise ValueError('managed replacement material requires installed qualification owner')
                        return 200,shared_frontend.publish_web_replacement_material(verifier,headers,raw)
                    options=({'control_tls_name':'127.0.0.1','isolated_control':True}
                             if shared_frontend is None else {'shared_control':True})
                    issued=frontend.issue_authenticated_web_relay_material(self._plane,
                        verifier,headers,raw,**options)
                    lease=issued['lease']
                    ready=self.start(issued,**({'shared_frontend':shared_frontend} if installed else {}))
                    if (ready!={'lease_id':lease['lease_id'],'scope_digest':lease['scope']['digest'],
                                'state':'PRIVATE_READY','activation':'NOT_ACTIVE'}
                            or not self._authority_current(self._lanes[lease['lease_id']])):
                        raise ValueError('private relay delivery readiness changed')
                    if shared_frontend is not None:
                        shared_frontend.refresh()
                        if (not shared_frontend.contains(lease)
                                or not self._authority_current(self._lanes[lease['lease_id']])):
                            raise ValueError('shared relay delivery generation changed')
                    return 200,issued['agent_response']
                if (path in ('/v1/web-relay/status','/v1/web-relay/promote')
                        and isinstance(request,dict) and request.get('protocol_version')==7):
                    if not installed or shared_frontend is None or shared_frontend.blocked:
                        raise ValueError('Port rollback requires installed qualification owner')
                    return 200,shared_frontend.rollback_publication_request(verifier,headers,raw,
                        authorize=path.endswith('/promote'))
                if (path in ('/v1/web-relay/status','/v1/web-relay/promote')
                        and isinstance(request,dict) and request.get('protocol_version')==6):
                    if not installed or shared_frontend is None or shared_frontend.blocked:
                        raise ValueError('Port finalization requires installed qualification owner')
                    return 200,shared_frontend.port_finalization_request(verifier,headers,raw,
                        authorize=path.endswith('/promote'))
                if (path in ('/v1/web-relay/status','/v1/web-relay/promote')
                        and isinstance(request,dict) and request.get('protocol_version')==5):
                    if not installed or shared_frontend is None or shared_frontend.blocked:
                        raise ValueError('certificate successor requires installed qualification owner')
                    if path.endswith('/status'):
                        return 200,frontend.observe_authenticated_web_certificate_successor(self._plane,
                            verifier,headers,raw,observe=shared_frontend.observe_certificate_successor)
                    return 200,shared_frontend.authorize_staged_web_certificate_successor(verifier,headers,raw)
                if path=='/v1/web-relay/promote' or (path=='/v1/web-relay/status'
                        and isinstance(request,dict) and request.get('protocol_version')==4):
                    if not installed or shared_frontend is None or shared_frontend.blocked:
                        raise ValueError('managed promotion requires installed qualification owner')
                    return 200,frontend.authenticated_web_relay_promotion(self._plane,verifier,headers,raw,
                        promote=shared_frontend.promote_verified_web_replacement if path.endswith('/promote') else None,
                        observe=self._observe_public_ingress)
                if path=='/v1/web-relay/renew':
                    if not installed or shared_frontend is None or shared_frontend.blocked:
                        raise ValueError('installed public renewal unavailable')
                    def owned(lease_id):
                        lane=self._lanes.get(lease_id)
                        if lane is None or not shared_frontend.contains(lane['lease']):
                            raise ValueError('renewal runtime not owned')
                        route=next(iter(lane['lease']['scope']['routes'].values()))
                        return self._verified_public_web_lease(lane,route)
                    updated,reply=frontend.renew_authenticated_web_relay_lease(
                        self._plane,verifier,headers,raw,owned_lease=owned)
                    self._lanes[updated['lease_id']]['lease']=updated
                    return 200,reply
                action=path.rsplit('/',1)[1]
                reply=frontend.authenticated_web_relay_lease_action(self._plane,verifier,headers,raw,
                    action=action,observe_ingress=self._observe_public_ingress if installed and
                    shared_frontend is not None and not shared_frontend.blocked else None,
                    observe_preparation=shared_frontend.observe_web_replacement_preparation if installed and
                    shared_frontend is not None and not shared_frontend.blocked else None)
                if action=='revoke' and reply['lease_id'] in self._lanes:
                    # The signed reply acknowledges durable retirement, not
                    # listener absence or port release. An owned Web stage
                    # requires generation drain/recovery, not control refresh.
                    if shared_frontend is not None:
                        try:
                            shared_frontend.reconcile_lifecycle()
                        except Exception:
                            shared_frontend.blocked=True
                            shared_frontend.retire_ingress()
                            _LOG.warning('private relay retirement incomplete; ports quarantined')
                    else:
                        try:
                            self.stop(reply['lease_id'])
                        except Exception:
                            _LOG.warning('private relay retirement incomplete; ports quarantined')
                return 200,reply
            except Exception as exc:
                from drlink_mcp_tls import relay_failure_reason
                _LOG.warning('private relay request %s refused (%s)',path.rsplit('/',1)[1],relay_failure_reason(exc))
                if issued is not None:
                    lease=issued['lease']
                    try:
                        if lease['lease_id'] in self._lanes:
                            try:
                                if shared_frontend is not None:
                                    lane=self._lanes[lease['lease_id']]
                                    lane['lease']=frontend.retire_web_relay_lease(
                                        self._plane,self._allocator,lease['lease_id'],
                                        expected_scope_digest=lease['scope']['digest'])
                                    if not shared_frontend.blocked:
                                        shared_frontend.refresh()
                            finally:
                                self.stop(lease['lease_id'])
                        else:
                            frontend.retire_web_relay_lease(self._plane,self._allocator,
                                lease['lease_id'],expected_scope_digest=lease['scope']['digest'])
                    except Exception as cleanup:
                        _LOG.warning('private relay delivery cleanup incomplete; ports quarantined (%s)',
                                     relay_failure_reason(cleanup))
                # Do not return exceptions containing transport or key material.
                return 409,{'error':'private relay request rejected or retirement required'}


    def recover(self):
        """Cold start: persisted claims are quarantined, never resumed or reaped blindly."""
        import frp_frontend as frontend
        with self._lock:
            if self._lanes or getattr(self,"_direct_ingress",{}):
                raise ValueError("cold recovery requires an empty supervisor")
            return frontend.recover_web_relay_leases(self._plane,self._allocator)



class SharedRelayIngressScheduler:
    """One isolated generation owns a bounded set of accepted connections.

    Existing bounded workers execute the same policy/admission transport.
    A single readiness loop consumes listeners; no per-route accept thread,
    no unbounded executor backlog and no direct-to-FRPS fallback. The caller
    transfers pre-provisioned listeners; no account or permission mutation.
    """
    UNPROVEN_SECONDS=3

    def __init__(self,supervisor,peer,routes,*,capacity=128,direct=None):
        import socket
        import frp_frontend as frontend
        from copy import deepcopy
        direct={} if direct is None else dict(direct)
        if (not isinstance(supervisor,PrivateWebRelaySupervisor)
                or getattr(supervisor,"_ingress",None) is not None
                or peer is not None and (not isinstance(peer,frontend.NativeWebIngressFrontendPeer)
                    or peer.generation.base!=Path(supervisor._plane.root).resolve())
                or not isinstance(routes,dict) or set(routes)!=set(peer.listeners if peer is not None else {})
                or not routes and not direct
                or type(capacity) is not int or not 1<=capacity<=256
                or len(routes)+len(direct)>256):
            raise ValueError("invalid shared ingress scheduler authority")
        self.supervisor=supervisor
        self.peer=peer
        self.routes=deepcopy(routes)
        self.direct=direct
        self._web_listeners=peer.listeners if peer is not None else {}
        self._lock=threading.Lock()
        self._stop=threading.Event()
        # Listener generation and accepted connection ownership are separate.
        # A fenced lease cannot acquire a new connection on this scheduler;
        # its recorded listeners remain owned until the generation retires.
        self._active={}
        self._receipts={}
        self._admitted=set()
        self._drain_receipt=None
        self._drain_resource=None
        self._predecessor=getattr(supervisor,"_draining_ingress",None)
        if self._predecessor is not None and (not self._predecessor.draining()
                or self._predecessor is self or direct or peer is None
                or self._predecessor._capacity!=capacity):
            raise ValueError("invalid successor scheduler capacity authority")
        self._fenced_leases=set()
        self._capacity=capacity
        self._closed=False
        self._failed=False
        self._selector=None
        self._thread=threading.Thread(target=self._dispatch,name="drlink-web-ingress",daemon=True)
        for publication_id,(listener,_,_) in self._web_listeners.items():
            route=self.routes[publication_id]["route"]
            if not peer._route_listener_current(route,listener):
                raise ValueError("shared ingress listener review changed")
            if listener.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)!=1:
                raise ValueError("shared ingress listener unavailable")
        for key,owner in self.direct.items():
            if (not isinstance(owner,frontend.NativeDirectIngressListener)
                    or supervisor._direct_ingress.get(key) is not owner
                    or not owner.current(owner.route)):
                raise ValueError("direct ingress ownership changed")
        descriptors=[l.fileno() for l,_,_ in self._web_listeners.values()]
        descriptors.extend(o.listener.fileno() for o in self.direct.values())
        if len(descriptors)!=len(set(descriptors)) or -1 in descriptors:
            raise ValueError("duplicate ingress descriptor")
        self._pool=_BOUNDED.IngressWorkers(capacity)
        # All listener ownership checks precede nonblocking accept mode.
        changed=[]
        claimed=[]
        try:
            for listener,_,_ in self._web_listeners.values():
                previous=listener.gettimeout()
                listener.setblocking(False)
                changed.append((listener,previous))
            for owner in self.direct.values():
                owner.claim_scheduler(self)
                claimed.append(owner)
        except BaseException:
            for owner in claimed:
                owner.retire()
            for listener,previous in changed:
                listener.settimeout(previous)
            self._pool.close()
            raise

    def start(self):
        """Register the exact endpoint cohort before acknowledging startup."""
        import selectors
        if self._thread.ident is not None or self._closed or self._selector is not None:
            raise ValueError("ingress scheduler cannot be restarted")
        try:
            selector=selectors.DefaultSelector()
            self._selector=selector
            for publication_id,(listener,_,_) in self._web_listeners.items():
                selector.register(listener,selectors.EVENT_READ,("web",publication_id))
            for key,owner in self.direct.items():
                selector.register(owner.listener,selectors.EVENT_READ,("direct",key))
            if not self._authority_current():
                raise ValueError("ingress listener authority changed before startup")
            # Only the dispatch thread closes a selector it has started using.
            self._thread.start()
        except BaseException:
            if self._thread.ident is None:
                self.abort_unstarted()
            else:
                self.retire()
            raise

    def abort_unstarted(self):
        if self._thread.ident is not None:
            raise ValueError("started ingress scheduler requires drain")
        self._failed=True
        self.retire()
        try:
            if self._selector is not None:
                self._selector.close()
        finally:
            self._selector=None
            self._close_listeners()
            self._pool.close()
        with self._lock:
            self._closed=True

    def _close_listeners(self):
        for listener,_,_ in self._web_listeners.values():
            listener.close()
        for owner in self.direct.values():
            owner.retire()

    def owns_lease(self,lease_id):
        return (any(item["lease_id"]==lease_id for item in self.routes.values())
                or any(key[0]==lease_id for key in self.direct))

    def lease_admission_current(self,lease_id):
        with self._lock:
            return (not self._stop.is_set() and not self._failed
                    and self._drain_receipt is None
                    and lease_id not in self._fenced_leases and self.owns_lease(lease_id))

    def connection_current(self,conn,lease_id,listener,proxy_name):
        """Pin every accepted socket to its original scheduler and exact route."""
        with self._lock:
            if (self._stop.is_set() or self._failed or lease_id in self._fenced_leases
                    or self._active.get(conn)!=(lease_id,listener,proxy_name)):
                return False
            direct=self.direct.get((lease_id,proxy_name))
            if direct is not None and direct.listener is listener:
                return True
            return any(item["lease_id"]==lease_id and item["route"]["proxy_name"]==proxy_name
                       and self._web_listeners[rid][0] is listener
                       for rid,item in self.routes.items())

    def _forget_connection(self,conn):
        # Caller holds scheduler lock.
        self._active.pop(conn,None)
        self._receipts.pop(conn,None)
        self._admitted.discard(conn)

    def active_count(self):
        with self._lock:
            return len(self._active)

    def draining(self):
        return self._drain_receipt is not None

    def pin_admitted(self,conn,lease_id,listener,proxy_name,peer):
        """Pin the accepted receipt only after the existing callback decision."""
        if peer is not self.peer or not peer.current():
            return False
        with self._lock:
            if (self._drain_receipt is not None or self._stop.is_set() or self._failed
                    or lease_id in self._fenced_leases
                    or self._active.get(conn)!=(lease_id,listener,proxy_name)
                    or conn not in self._receipts):
                return False
            self._admitted.add(conn)
            return True

    def begin_drain(self,receipt,resources):
        """Freeze accepts and all non-admitted sockets before native HUP."""
        import socket
        import drlink_mcp_tls as tls
        from copy import deepcopy
        if (self.direct or self.peer is not resources.peer or not resources.transferred
                or self.supervisor._ingress is not self
                or getattr(self.supervisor,"_draining_ingress",None) is not self):
            return False
        journal=tls._read_private_relay_frontend_journal(self.peer.generation.base)
        if (journal is None or journal["resource_phase"]!="APPLYING"
                or journal.get("worker_predecessor")!=receipt
                or journal["web_predecessor"]["resource_record"]["digest"]!=resources.record_digest
                or receipt["prior_sha256"]!=self.peer.digest):
            return False
        with self._lock:
            if self._stop.is_set() or self._failed or self._drain_receipt is not None:
                return False
            self._drain_resource=resources
            self._drain_receipt=deepcopy(receipt)
            for conn in self._active:
                if conn not in self._admitted:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError as exc:
                        _LOG.debug('Drain socket shutdown unconfirmed; retain ownership until closed: %s',type(exc).__name__)
        return True

    def _drain_authority(self):
        import drlink_mcp_tls as tls
        import time
        try:
            receipt=self._drain_receipt
            resources=self._drain_resource
            generation=self.peer.generation
            journal=tls._read_private_relay_frontend_journal(generation.base)
            if (receipt is None or resources is None or self._stop.is_set() or self._failed
                    or self.supervisor._draining_ingress is not self
                    or time.monotonic_ns()>=receipt["deadline_ns"]
                    or receipt["boot_id"]!=tls._native_boot_id()
                    or not generation._master_current()
                    or journal is None or journal["resource_phase"] not in ("APPLYING","ACTIVE")
                    or journal.get("worker_predecessor")!=receipt
                    or journal["web_predecessor"]["reaped"]
                    or journal["web_predecessor"]["resource_record"]["digest"]!=resources.record_digest
                    or generation.path.read_bytes() not in (
                        (journal["candidate"],) if journal["resource_phase"]=="ACTIVE"
                        else (journal["previous"],journal["candidate"]))):
                return False
            if journal["resource_phase"]=="ACTIVE":
                workers=generation._admission_workers()
                if (not workers or generation.reload_pending
                        or generation.verified_generation!=(journal["candidate_sha256"],frozenset(workers))
                        or generation.verified_web_review!=journal["current_web_review"]
                        or generation.verified_web_peer is None
                        or generation.verified_web_peer.digest!=journal["candidate_sha256"]):
                    return False
            resources.assert_record_current()
            return resources._directory_current() and resources._material_current()
        except (OSError,ValueError,KeyError,TypeError,AttributeError,tls.McpTlsError):
            return False

    def draining_connection_current(self,conn,lease_id,listener,proxy_name,peer):
        """No new policy admission: revalidate only the frozen accepted peer."""
        import socket
        import struct
        from drlink_frpc_supervisor import process_start
        if peer is not self.peer or not self._drain_authority():
            return False
        with self._lock:
            if (lease_id in self._fenced_leases or conn not in self._admitted
                    or self._active.get(conn)!=(lease_id,listener,proxy_name)):
                return False
            original=self._receipts.get(conn)
        try:
            route=next(item["route"] for item in self.routes.values()
                       if item["lease_id"]==lease_id and item["route"]["proxy_name"]==proxy_name)
            pid,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            start=process_start(pid)
            return (original==(pid,uid,start) and uid==peer.uid and bool(start)
                    and [pid,start] in self._drain_receipt["workers"]
                    and (pid,start) in peer.generation._workers()
                    and peer.generation._worker_title((pid,start)) in (
                        b"nginx: worker process",b"nginx: worker process is shutting down")
                    and conn.family==socket.AF_UNIX
                    and conn.getsockname()==peer.listeners[route["publication_id"]][1]
                    and peer._route_listener_current(route,listener)
                    and self._drain_authority()
                    and self.connection_current(conn,lease_id,listener,proxy_name))
        except (OSError,ValueError,KeyError,TypeError,StopIteration):
            return False

    def _drain_wait(self):
        # No accept loop runs while draining. Keep listener ownership until
        # all admitted sockets close, or the exact bounded receipt expires.
        while not self._stop.is_set() and self.active_count():
            if not self._drain_authority():
                break
            self._stop.wait(0.05)

    def fence_lease(self,lease_id):
        """Reject new traffic and interrupt only this lease's accepted sockets.

        Listener ownership and durable port quarantine are NOT released by
        this operation. The frontend owner still controls generation teardown.
        """
        import socket
        with self._lock:
            if not self.owns_lease(lease_id):
                return False
            self._fenced_leases.add(lease_id)
            for conn,identity in self._active.items():
                if identity[0]==lease_id:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except OSError as exc:
                        _LOG.debug('Fenced socket shutdown unconfirmed; retain until closed: %s',type(exc).__name__)
            return True

    def lease_connections_drained(self,lease_id):
        with self._lock:
            return (lease_id in self._fenced_leases
                    and not any(identity[0]==lease_id for identity in self._active.values()))

    def _authority_current(self):
        return ((self.peer is None or self.peer.current())
                and all(owner.current(owner.route) for owner in self.direct.values()))

    def current(self):
        return (not self._stop.is_set() and not self._failed and not self.draining()
                and self._thread.is_alive() and self._authority_current())

    def _dispatch(self):
        checked=float('-inf')
        unproven=None
        try:
            with self._selector as selector:
                self._admit_visitors()
                while not self._stop.is_set():
                    if self.draining():
                        self._drain_wait()
                        break
                    ready=selector.select(timeout=0.1)
                    # The complete proof precedes every accept. An idle
                    # listener admits nothing and is proven once a second.
                    if not ready and time.monotonic()-checked<1:
                        continue
                    try:
                        current=self._authority_current()
                    except ValueError:
                        # An observation started before the admission fence
                        # can finish after the exact successor has armed.
                        # Continue into the bounded drain, never new accepts.
                        if self.draining():
                            continue
                        raise
                    if not current:
                        if self.draining():
                            continue
                        # Nothing is accepted without the proof. One failed
                        # observation of a busy host is not a lost owner, so
                        # it is repeated before the whole ingress is retired.
                        now=time.monotonic()
                        unproven=unproven or now
                        if now-unproven<self.UNPROVEN_SECONDS:
                            self._stop.wait(0.1)
                            continue
                        _LOG.warning("shared ingress scheduler stopped (%s no longer proven)",
                                     getattr(self.peer,"refused",None) or "direct listener")
                        break
                    unproven=None
                    checked=time.monotonic()
                    for key,_ in ready:
                        if self._stop.is_set() or self.draining():
                            break
                        kind,route_key=key.data
                        owner=self.direct[route_key] if kind=="direct" else None
                        item=({"lease_id":route_key[0],"route":owner.route,"mode":"DIRECT"}
                              if owner is not None else self.routes[route_key])
                        listener=key.fileobj
                        try:
                            conn,receipt=(owner.accept(item["route"],self) if owner is not None
                                          else self.peer.accept(listener,item["route"]))
                        except BlockingIOError:
                            # No accepted socket was obtained. Re-enter the
                            # bounded scheduler poll rather than dispatching.
                            conn=None
                            continue
                        except (OSError,ValueError):
                            # An invalid peer is not a valid application
                            # connection. If the owned listener changed,
                            # stop the whole generation instead of spinning.
                            if not (owner.current(item["route"]) if owner is not None else
                                    self.peer._route_listener_current(item["route"],listener)):
                                raise ValueError("shared ingress listener replaced")
                            continue
                        self._admit(conn,receipt,listener,item)
        except Exception as exc:
            self._failed=True
            _LOG.warning("shared ingress scheduler stopped (%s)",type(exc).__name__)
        finally:
            self.retire()
            # No worker accepts from a listener. The dispatch owner alone
            # closes them; queued sockets are tracked until worker cleanup.
            self._close_listeners()
            self._pool.close()
            with self._lock:
                self._closed=True

    def _admit(self,conn,receipt,listener,item):
        try:
            conn.settimeout(3)
            with self._lock:
                if (self._stop.is_set() or self._drain_receipt is not None
                        or item["lease_id"] in self._fenced_leases
                        or len(self._active)+(self._predecessor.active_count()
                            if self._predecessor is not None else 0)>=self._capacity):
                    conn.close()
                    return
                self._active[conn]=(item["lease_id"],listener,item["route"]["proxy_name"])
                self._receipts[conn]=receipt
            if not self._pool.submit(lambda: self._serve(conn,receipt,listener,item)):
                with self._lock:
                    self._forget_connection(conn)
                conn.close()
        except BaseException:
            with self._lock:
                self._forget_connection(conn)
            conn.close()
            raise

    def _admit_visitors(self):
        """Serve who connected while this generation was being proven.

        They pass the same peer check and policy decision as any other
        accepted connection.
        """
        if self.peer is None:
            return
        visitors,self.peer.visitors=list(self.peer.visitors),()
        for route_key,conn in visitors:
            item=self.routes.get(route_key)
            try:
                if item is None or not self.peer.current():
                    raise ValueError("ingress route unavailable")
                receipt=self.peer.receipt(conn,item["route"])
            except (OSError,ValueError):
                conn.close()
                continue
            self._admit(conn,receipt,self._web_listeners[route_key][0],item)

    def _serve(self,conn,receipt,listener,item):
        try:
            if not self.connection_current(conn,item["lease_id"],listener,item["route"]["proxy_name"]):
                return
            if item["mode"]=="DIRECT":
                self.supervisor.relay_direct_ingress(item["lease_id"],listener=listener,
                    proxy_name=item["route"]["proxy_name"],scheduler=self,accepted=(conn,receipt))
            else:
                self.supervisor.relay_frontend_ingress(item["lease_id"],
                    listener=listener,proxy_name=item["route"]["proxy_name"],
                    frontend_peer=self.peer,mode=item["mode"],accepted=(conn,receipt),scheduler=self)
        except (OSError,ValueError) as exc:
            # No raw fallback; reject this connection.
            _LOG.debug('Native ingress connection rejected: %s',type(exc).__name__)
        finally:
            conn.close()
            with self._lock:
                self._forget_connection(conn)

    def retire(self):
        import socket
        self._stop.set()
        with self._lock:
            for conn in self._active:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError as exc:
                    _LOG.debug('Retired socket shutdown unconfirmed; retain until owner exits: %s',type(exc).__name__)

    def reaped(self):
        with self._lock:
            return (self._closed and not self._active and not self._thread.is_alive()
                    and self._pool.drained()
                    and all(listener.fileno()==-1 for listener,_,_ in self._web_listeners.values())
                    and all(owner.listener.fileno()==-1 for owner in self.direct.values()))

    def paths_absent(self):
        # lstat distinguishes a missing path from inaccessible or replaced
        # filesystem entries; permission failures must not imply absence.
        if any(not owner.absent() for owner in self.direct.values()):
            return False
        for _,path,_ in self._web_listeners.values():
            from frp_control_locks import lstat_if_present
            try:
                if lstat_if_present(path) is not None:return False
            except OSError:
                return False
        return True


class SharedRelayFrontendOwner:
    """One supervisor owns a verified frontend generation.

    Start only from an empty, verified mapping after cold recovery. State
    advances only after the exact generation transaction succeeds. A failed
    transition blocks subsequent delivery; never infer state from disk alone
    or automatically retry a potentially applied management operation.
    """
    def __init__(self,supervisor,generation):
        import hashlib
        import drlink_mcp_tls as tls
        if (not isinstance(supervisor,PrivateWebRelaySupervisor)
                or not isinstance(generation,tls.NativeRelayFrontendGeneration)
                or not isinstance(generation.verify_routes,tls.NativeRelayRouteProof)
                or not isinstance(generation.verify_routes.management_contract,tls.NativeRelayManagementContract)
                or not isinstance(generation.verify_routes.management_contract.source_observer,
                                  tls.NativeManagementSourceObservers)
                or generation.verify_routes.management_contract.source_observer.root!=generation.base
                or generation.base!=Path(supervisor._plane.root).resolve()):
            raise ValueError("shared relay requires isolated native frontend authority")
        if generation.base==Path('/'):
            tls._installed_control_transaction_owner(generation.base,generation.reload_exact,
                                                     generation.verify_exact)
            if (generation.verify_routes.management_contract.source_observer.allocator
                    is not supervisor._installed_observer):
                raise ValueError("installed shared relay observer mismatch")
        self.supervisor=supervisor
        self.generation=generation
        self.reviews=[]
        self.blocked=False
        self._web_stage=None
        self._web_successor=None
        self._web_predecessor=None
        self._retained_web_stages=[]
        self._reported_deferrals=set()
        with supervisor._lock:
            raw=generation.path.read_bytes()
            if (tls._relay_frontend_marker(raw) is not None
                    or tls._web_frontend_marker(raw) is not None
                    or tls._read_web_resource_record(generation.base) is not None
                    or tls._read_private_relay_frontend_journal(generation.base) is not None
                    or supervisor.shared_control_reviews()):
                raise ValueError("shared relay requires recovered empty frontend")
            self.sha256=hashlib.sha256(raw).hexdigest()
            if generation.verify_exact(self._expected()) is not True:
                raise tls.RelayBaselineUnconfirmed("shared relay baseline frontend unconfirmed")

    def _expected(self):
        import drlink_mcp_tls as tls
        from copy import deepcopy
        return {"config_sha256":self.sha256,"review_digest":tls._relay_frontend_review_digest(self.reviews),
                "reviews":deepcopy(self.reviews)}

    def refresh(self):
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            if self.blocked:
                raise ValueError("shared relay frontend requires recovery")
            if getattr(self,"_web_stage",None) is not None:
                raise ValueError("shared web candidate owns frontend lifecycle")
            try:
                current=self.supervisor.shared_control_reviews()
                if tls._relay_frontend_review_digest(current)==tls._relay_frontend_review_digest(self.reviews):
                    if self.generation.verify_exact(self._expected()) is not True:
                        raise ValueError("shared relay current generation unconfirmed")
                    return self._expected()
                # A generation transition invalidates its public ingress
                # receipt. Fence before replacement; worker drain is
                # observed separately, never joined under this lock.
                self.retire_ingress()
                result=self.supervisor.transition_shared_control_frontend(
                    expected_sha256=self.sha256,previous_reviews=self.reviews,
                    reload_exact=self.generation.reload_exact,verify_exact=self.generation.verify_exact)
                if result["review_digest"]!=tls._relay_frontend_review_digest(current):
                    raise ValueError("shared relay transition review changed")
                self.sha256=result["config_sha256"]
                self.reviews=current
                return self._expected()
            except Exception:
                self.blocked=True
                self.retire_ingress()
                raise

    # Bounded wait for interrupted connections when the owner is released.
    SHUTDOWN_DRAIN_SECONDS=10.0

    def fence_service_shutdown(self):
        """Stop owned children without claiming an unavailable frontend proof.

        The allocator is closing, so a full management verification cannot
        be inferred. Retain journal and leases for cold recovery.
        """
        with self.supervisor._lock:
            self.blocked=True
            self.retire_ingress()
            if self._web_stage is not None and not self._web_stage["resources"].transferred:
                self._web_stage["resources"].close_untransferred()
            successor=getattr(self,"_web_successor",None)
            if successor is not None and not successor["resources"].transferred:
                successor["resources"].close_untransferred()
            errors=[]
            # Connections were interrupted above; their workers and the lane
            # processes need a moment to finish before the lane is reaped.
            until=time.monotonic()+self.SHUTDOWN_DRAIN_SECONDS
            for lease_id in list(self.supervisor._lanes):
                try:
                    while self.supervisor.stop(lease_id)["state"]=="DRAINING":
                        if time.monotonic()>=until:
                            errors.append(lease_id)
                            break
                        time.sleep(0.1)
                except Exception:
                    errors.append(lease_id)
            if errors:
                raise ValueError("native relay shutdown incomplete; leases quarantined")
            return {"state":"RETIRE_REQUIRED","activation":"NOT_ACTIVE"}

    def _owned_web_replacement_predecessor(self,owner,link):
        """Exact serving lane, never an owner/lease assertion from the request."""
        supervisor=self.supervisor
        with supervisor._lock:
            if (self.blocked or self._web_stage is None
                    or getattr(self,"_web_successor",None) is not None
                    or getattr(supervisor,"_draining_ingress",None) is not None
                    or supervisor._ingress is None or supervisor._ingress.direct):
                raise ValueError("managed replacement requires current Web owner")
            lane=supervisor._lanes.get(link["predecessor_lease_id"])
            if (lane is None or lane["lease"]["scope"]["owner_id"]!=owner
                    or not self.contains(lane["lease"])
                    or lane["lease"]["scope"]["digest"]!=link["predecessor_scope_digest"]):
                raise ValueError("managed replacement predecessor unavailable")
            route=next(iter(lane["lease"]["scope"]["routes"].values()))
            return supervisor._verified_public_web_lease(lane,route)

    def prepare_web_replacement(self,verifier,headers,raw):
        """Internal material/child preparation; no credentials delivered yet.

        Control SNI and Web generation coexistence must be proven by the
        later lifecycle before returning the Agent response to HTTPS.
        """
        import frp_frontend as frontend
        supervisor=self.supervisor
        with supervisor._lock:
            supervisor._installed_qualification_owner(self)
            import json
            if (not isinstance(raw,bytes) or not 0<len(raw)<=8192
                    or json.loads(raw,object_pairs_hook=frontend._unique_json).get("protocol_version")!=2):
                raise ValueError("managed replacement material protocol required")
            issued=frontend.issue_authenticated_web_relay_material(supervisor._plane,
                verifier,headers,raw,shared_control=True,
                owned_predecessor=self._owned_web_replacement_predecessor)
            lease=issued["lease"]
            link=lease.get("replacement")
            if link is None:
                raise ValueError("managed replacement material receipt required")
            try:
                prior=self._owned_web_replacement_predecessor(lease["scope"]["owner_id"],link)
                result=supervisor.start(issued,shared_frontend=self,preparation_predecessor=prior)
                if result!={"lease_id":lease["lease_id"],"scope_digest":lease["scope"]["digest"],
                            "state":"PRIVATE_READY","activation":"NOT_ACTIVE"}:
                    raise ValueError("managed replacement child proof changed")
                lane=supervisor._lanes[lease["lease_id"]]
                if not lane["preparation_only"] or not supervisor._control_authority_current(lane):
                    raise ValueError("managed replacement child authority changed")
                # Never carry Server private material into the subsequent
                # frontend transition. The Agent response stays internal
                # until independent control-route proof succeeds.
                return {"lease":lane["lease"],"agent_response":issued["agent_response"]}
            except BaseException:
                # Candidate failure must not stop the serving scheduler.
                if lease["lease_id"] in supervisor._lanes:
                    supervisor.stop(lease["lease_id"])
                else:
                    frontend.retire_web_relay_lease(supervisor._plane,supervisor._allocator,
                        lease["lease_id"],expected_scope_digest=lease["scope"]["digest"])
                raise

    def _verified_web_replacement_control(self,lease):
        """Observe candidate control ownership without granting public admission.

        The existing authenticated native frontend proof checks both SNI
        peers, management identity and the unchanged serving Web binding.
        A candidate's private inventory alone is not a publication receipt.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        from copy import deepcopy
        supervisor=self.supervisor
        with supervisor._lock:
            supervisor._installed_qualification_owner(self)
            link=frontend._validate_web_relay_replacement(lease.get("replacement"))
            lid=lease["lease_id"]
            lane=supervisor._lanes.get(lid)
            prior=supervisor._lanes.get(link["predecessor_lease_id"])
            stage=self._web_stage
            scheduler=getattr(supervisor,"_ingress",None)
            if (self.blocked or stage is None or scheduler is None
                    or getattr(self,"_web_successor",None) is not None
                    or lane is None or prior is None or not lane.get("preparation_only",False)
                    or not frontend._web_relay_runtime_same(lane["lease"],lease)
                    or "runtime_claim" not in lease
                    or not frontend._web_relay_predecessor_matches(prior["lease"],link)
                    or not frontend._web_relay_same_replacement_scope(prior["lease"],lane["lease"])
                    or not supervisor._authority_current(prior)
                    or not supervisor._control_authority_current(lane)
                    or supervisor._authority_current(lane)
                    or self._published_preparation_id()!=lid
                    or not self.contains(lane["lease"]) or not self.contains(prior["lease"])
                    or scheduler.peer is not stage["peer"] or scheduler.direct
                    or not scheduler.current()
                    or not scheduler.lease_admission_current(prior["lease"]["lease_id"])
                    or scheduler.owns_lease(lid) or scheduler.lease_admission_current(lid)):
                raise ValueError("managed replacement control ownership unavailable")
            routes=prior["lease"]["scope"]["routes"]
            if not routes or any(not supervisor._verified_public_web_lease(prior,r)
                                 for r in routes.values()):
                raise ValueError("managed replacement serving Web proof unavailable")
            observed=self.recheck_web_ingress()
            record=tls._read_private_relay_frontend_journal(self.generation.base)
            raw=self.generation.path.read_bytes()
            current=supervisor.shared_control_reviews(preparation_lease_id=lid)
            resources=stage["resources"]
            if (record is None or record["schema_version"]!=3
                    or record["resource_phase"]!="ACTIVE"
                    or record["candidate"]!=raw or record["candidate_sha256"]!=self.sha256
                    or observed["config_sha256"]!=self.sha256
                    or record["current_reviews"]!=self.reviews or current!=self.reviews
                    or record["current_web_review"]!=self.generation.verified_web_review
                    or self.generation.verified_web_peer is not stage["peer"]
                    or record["resource_record"]["digest"]!=resources.record_digest
                    or not resources.transferred
                    or not supervisor._control_authority_current(lane)
                    or not supervisor._control_listener_current(lane)
                    or not supervisor._authority_current(prior)
                    or supervisor._ingress is not scheduler or not scheduler.current()
                    or tls._read_private_relay_frontend_journal(self.generation.base)!=record):
                raise ValueError("managed replacement control generation changed")
            return deepcopy(lane["lease"])

    def promote_verified_web_replacement(self,lease):
        """Explicit qualified owner action; never a status side effect."""
        supervisor=self.supervisor
        with supervisor._lock:
            supervisor._installed_qualification_owner(self)
            if (getattr(self,"_web_predecessor",None) is not None
                    or getattr(supervisor,"_draining_ingress",None) is not None):
                raise ValueError("managed promotion predecessor scheduler still draining")
            current=self.verified_web_replacement_ready(lease)
            self.stage_web_serving_promotion(current["lease_id"])
            result=self.apply_staged_web_serving_promotion()
            if (result.get("state")!="SCHEDULED" or result.get("activation")!="NOT_ACTIVE"
                    or result.get("config_sha256")!=self.sha256):
                raise ValueError("managed promotion result unconfirmed")
            return result

    def publish_web_replacement_material(self,verifier,headers,raw):
        """Internal signed material handoff, not an installed dispatch route.

        Complete the existing preparation and exact control-SNI transaction
        before returning the MAC-bound Agent response. Only the explicitly selected installed qualification owner may
        dispatch this operation; no uncertain write is retried or released.
        """
        supervisor=self.supervisor
        with supervisor._lock:
            supervisor._installed_qualification_owner(self)
            prepared=self.prepare_web_replacement(verifier,headers,raw)
            lease=prepared["lease"]
            lid=lease["lease_id"]
            try:
                self.stage_web_control_successor(lid)
                result=self.apply_staged_web_successor()
                if (result["state"]!="SCHEDULED" or result["activation"]!="NOT_ACTIVE"
                        or result["config_sha256"]!=self.sha256):
                    raise ValueError("managed replacement publication unconfirmed")
                current=self._verified_web_replacement_control(lease)
                response=prepared["agent_response"]
                if (response.get("protocol_version")!=2
                        or response.get("replacement")!=current["replacement"]
                        or response.get("lease_id")!=lid
                        or response.get("owner_id")!=current["scope"]["owner_id"]
                        or response.get("server_epoch")!=current["scope"]["server_epoch"]
                        or response.get("scope_digest")!=current["scope"]["digest"]
                        or response.get("expires_at")!=current["expires_at"]):
                    raise ValueError("managed replacement material receipt changed")
                return response
            except BaseException:
                # Only a proven unpublished candidate may be locally
                # stopped here. Applied/ambiguous SNI evidence remains
                # owned by the existing recovery lifecycle.
                if not self.blocked and self._published_preparation_id() is None:
                    try:
                        if getattr(self,"_web_successor",None) is not None:
                            self.discard_staged_web_successor()
                        supervisor.stop(lid)
                    except Exception:
                        _LOG.warning("replacement material cleanup incomplete; ports quarantined")
                raise

    def _replacement_native_child_ready(self,current):
        """Exact live candidate Login and listeners, never a public grant."""
        import frp_frontend as frontend
        supervisor=self.supervisor
        lane=supervisor._lanes[current["lease_id"]]
        routes=current["scope"]["routes"]
        ports=[r["relay_port"] for r in routes.values()]
        def exact():
            return (supervisor._lanes.get(current["lease_id"]) is lane
                    and frontend._web_relay_runtime_same(lane["lease"],current)
                    and lane.get("preparation_only",False)
                    and supervisor._control_authority_current(lane)
                    and lane["fence"].online_control_current(supervisor._inventory(lane))
                    and lane["peer"].listening_ports_current(ports))
        return bool(routes) and exact() and exact()

    def _replacement_native_ready(self,current):
        """Readiness while the predecessor remains the active scheduler."""
        supervisor=self.supervisor
        scheduler=supervisor._ingress
        def exact():
            return (supervisor._ingress is scheduler and scheduler.current()
                    and not scheduler.owns_lease(current["lease_id"]))
        return exact() and self._replacement_native_child_ready(current) and exact()

    def verified_web_replacement_ready(self,lease):
        """Candidate Login + exact FRPS proxy listeners; no serving switch."""
        with self.supervisor._lock:
            current=self._verified_web_replacement_control(lease)
            if not self._replacement_native_ready(current):
                raise ValueError("managed replacement Agent readiness unconfirmed")
            return current

    def observe_web_replacement_preparation(self,owner,request):
        """Authenticated status observation only, never a serving lease grant."""
        supervisor=self.supervisor
        with supervisor._lock:
            lane=supervisor._lanes.get(request["lease_id"])
            if lane is None:
                return None
            lease=lane["lease"]
            scope=lease["scope"]
            if (scope["owner_id"]!=owner or scope["server_epoch"]!=request["server_epoch"]
                    or scope["digest"]!=request["scope_digest"]
                    or lease.get("replacement")!=request.get("replacement")):
                return None
            current=self._verified_web_replacement_control(lease)
            # A live control candidate may not yet have completed Login.
            # A failed ownership observation returns no current authority.
            ready=(getattr(self,"_web_predecessor",None) is None
                   and getattr(supervisor,"_draining_ingress",None) is None
                   and self._replacement_native_ready(current))
            if (not supervisor._control_authority_current(lane)
                    or not supervisor._ingress.current()
                    or supervisor._ingress.owns_lease(current["lease_id"])):
                return None
            return {"lease":current,"ready":ready}

    def _cancelled_web_preparation(self,lease_id):
        """Resolve a durably revoked/expired exact preparation, never a serving lane."""
        import time
        import frp_frontend as frontend
        supervisor=self.supervisor
        lane=supervisor._lanes.get(lease_id)
        if lane is None or not lane.get("preparation_only",False):
            raise ValueError("published preparation ownership unavailable")
        observed=lane["lease"]
        link=frontend._validate_web_relay_replacement(observed.get("replacement"))
        prior=supervisor._lanes.get(link["predecessor_lease_id"])
        if (prior is None or not supervisor._authority_current(prior)
                or not frontend._web_relay_predecessor_matches(prior["lease"],link)
                or "promotion_commit" in observed
                or not frontend._web_relay_same_replacement_scope(prior["lease"],observed)):
            raise ValueError("published preparation predecessor changed")
        with supervisor._allocator.registry_lock():
            records,_=frontend._web_relay_leases_locked(supervisor._plane)
        current=records.get(lease_id)
        if (current is None or not frontend._web_relay_runtime_same(current,
                {**observed,"phase":current["phase"]})
                or "promotion_commit" in current
                or frontend._web_relay_role(records,current)!="PREPARING"
                or (current["phase"]!="RETIRING"
                    and time.time()<frontend.web_relay_operational_deadline(current))):
            raise ValueError("published preparation cancellation is not durable or expired")
        if current["phase"]!="RETIRING":
            current=frontend.retire_web_relay_lease(supervisor._plane,supervisor._allocator,
                lease_id,expected_scope_digest=current["scope"]["digest"])
        lane["lease"]=current
        return current

    def _cancel_staged_web_promotion(self,lease):
        """Remove only a never-applied resource referenced by a retired intent.

        The intent stays in the quarantined lease until exact release. The
        ACTIVE predecessor journal and its scheduler must remain unchanged.
        """
        stage=getattr(self,"_web_successor",None)
        if stage is None:
            return
        intent=lease.get("promotion_intent")
        if (lease["phase"]!="RETIRING" or "promotion_commit" in lease
                or intent is None or stage.get("promotion_lease_id")!=lease["lease_id"]
                or stage.get("promotion_intent")!=intent
                or stage["resources"].transaction_id!=intent["transaction_id"]
                or stage["candidate_sha256"]!=intent["candidate_sha256"]
                or stage["prior_sha256"]!=intent["prior_sha256"]):
            raise ValueError("cancelled promotion stage identity changed")
        self._discard_staged_web_successor(cancelled=lease)

    def _stage_cancelled_web_preparation(self,lease):
        """Remove exactly the unused control SNI; serving bindings stay equal."""
        if (lease["phase"]!="RETIRING" or "promotion_commit" in lease
                or self._published_preparation_id()!=lease["lease_id"]):
            raise ValueError("published cancellation requires retired preparation")
        resources=self._web_stage["resources"]
        if resources.ipv6:
            raise ValueError("managed Web cancellation requires IPv4 owner")
        return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
            destinations=resources.destinations,successor=True,cancelled_preparation=lease)

    def _reap_cancelled_web_preparation(self):
        """Stop the removed child, then release only after exact old cohort absence.

        Negative SNI proof is furnished by the existing native generation
        verifier. The durable previous review identifies the removed lane.
        The candidate never owned a serving scheduler or Direct listener.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        stage=self._web_stage
        lid=stage.get("cancelled_preparation_id") if stage is not None else None
        if lid is None:
            return False
        lane=supervisor._lanes.get(lid)
        scheduler=supervisor._ingress
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        if (self.blocked or lane is None or scheduler is None
                or not lane.get("preparation_only",False)
                or "promotion_commit" in lane["lease"]
                or lane["lease"]["phase"]!="RETIRING"
                or record is None or record["resource_phase"]!="ACTIVE"
                or record["current_reviews"]!=self.reviews
                or record["candidate"]!=self.generation.path.read_bytes()
                or record["candidate_sha256"]!=self.sha256
                or record["resource_record"]["digest"]!=stage["resources"].record_digest
                or any(r["lease_id"]==lid for r in record["current_reviews"])
                or not any(r==lane["lease"]["material_receipt"]["control_review"]
                           for r in record["previous_reviews"])
                or any(r["lease_id"]==lid for r in record["current_web_review"]["routes"])
                or scheduler.peer is not stage["peer"]
                or not all(supervisor._authority_current(s) for s in supervisor._lanes.values()
                           if not s.get("preparation_only",False) and not s.get("draining_only",False))
                or any(key[0]==lid for key in supervisor._direct_ingress)
                or any(s is not None and s.owns_lease(lid) for s in
                       (scheduler,getattr(supervisor,"_draining_ingress",None)))):
            raise ValueError("published cancellation retirement proof unavailable")
        expected=tls._expected_relay_generation(record["candidate"],self.reviews,record["current_web_review"])
        if not scheduler.current() or not self.generation.verify_exact(expected):
            raise ValueError("published cancellation negative SNI proof unavailable")
        if "retirement_receipt" not in lane["lease"] and supervisor.stop(lid)["state"]=="DRAINING":
            return False
        retired=lane["lease"]
        if not supervisor._local_retirement_complete(retired):
            return False
        if "retirement_receipt" not in retired:
            retired=supervisor.persist_local_retirement(retired)
        # Older worker cohorts may still own control streams. Release is
        # stricter than closing the removed child and must await their
        # independently proven disappearance and resource reaping.
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        if (getattr(supervisor,"_draining_ingress",None) is not None
                or getattr(self,"_retained_web_stages",[])
                or not all(p["reaped"] for p in tls._retained_web_snapshots(record))
                or tls._read_web_resource_inventory(self.generation.base)!={
                    stage["resources"].transaction_id:record["resource_record"]}):
            return False
        if not self.generation.verify_exact(expected):
            raise ValueError("published cancellation final SNI proof unavailable")
        receipt=self.generation.verified_generation
        def absent(current):
            return (current==retired and supervisor._local_retirement_complete(current)
                    and self._web_stage is stage and supervisor._ingress is scheduler
                    and scheduler.current() and not scheduler.owns_lease(lid)
                    and self.generation.verified_generation==receipt and receipt is not None
                    and self.generation.path.read_bytes()==record["candidate"]
                    and tls._read_private_relay_frontend_journal(self.generation.base)==record)
        frontend.release_retired_web_relay_lease(supervisor._plane,supervisor._allocator,
            retired,supervisor_absence=absent)
        del supervisor._lanes[lid]
        del stage["cancelled_preparation_id"]
        return True

    def _committed_web_selection(self,lease_id):
        """Reobserve the live serving lease and exact durable promotion."""
        import frp_frontend as frontend
        supervisor=self.supervisor
        lane=supervisor._lanes.get(lease_id)
        if lane is None or not supervisor._authority_current(lane):
            raise ValueError("committed Web serving authority changed")
        with supervisor._allocator.registry_lock():
            records,_=frontend._web_relay_leases_locked(supervisor._plane)
            current=records.get(lease_id)
            if not frontend._web_relay_runtime_same(current,lane["lease"]):
                raise ValueError("committed Web serving lease changed")
            selection=frontend.web_relay_committed_control_projection(records,current)
            lid=selection["replacement"]["predecessor_lease_id"]
            prior=records.get(lid)
            if prior is not None:
                old=supervisor._lanes.get(lid)
                if (old is None or not old.get("draining_only",False)
                        or not frontend._web_relay_runtime_same(prior,{**old["lease"],"phase":prior["phase"]})):
                    raise ValueError("committed Web predecessor ownership changed")
        if not supervisor._authority_current(lane):
            raise ValueError("committed Web serving authority changed")
        return selection

    def _review_serving_anchors(self,anchors):
        import frp_frontend as frontend
        if anchors is None:
            return
        for anchor in anchors:
            review=anchor["material_receipt"]["control_review"]
            current=self._committed_web_selection(review["lease_id"])
            if "promotion_anchor" in anchor:
                lane=self.supervisor._lanes[review["lease_id"]]
                current=frontend.web_relay_serving_anchor_projection(lane["lease"])
            if current!=anchor:
                raise ValueError("shared Web serving anchor changed")

    def _reap_promoted_web_predecessor(self):
        """Retire a removed control only after new SNI and old drain proof."""
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        stage=self._web_stage
        selection=stage["committed_removal"]
        lid=stage["retiring_predecessor_id"]
        candidate=selection["material_receipt"]["control_review"]["lease_id"]
        old=supervisor._lanes.get(lid)
        new=supervisor._lanes.get(candidate)
        scheduler=supervisor._ingress
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        if (self.blocked or old is None or new is None or scheduler is None
                or self._committed_web_selection(candidate)!=selection
                or lid!=selection["replacement"]["predecessor_lease_id"]
                or not old.get("draining_only",False)
                or record is None or record["resource_phase"]!="ACTIVE"
                or record.get("committed_removal",{}).get("selection")!=selection
                or record.get("current_serving_anchors")!=stage["serving_anchors"]
                or record["candidate"]!=self.generation.path.read_bytes()
                or record["candidate_sha256"]!=self.sha256
                or record["current_reviews"]!=self.reviews
                or record["resource_record"]["digest"]!=stage["resources"].record_digest
                or any(r["lease_id"]==lid for r in self.reviews+record["current_web_review"]["routes"])
                or scheduler.peer is not stage["peer"]
                or not scheduler.lease_admission_current(candidate)
                or any(key[0]==lid for key in supervisor._direct_ingress)
                or any(s is not None and s.owns_lease(lid) for s in
                       (scheduler,getattr(supervisor,"_draining_ingress",None)))
                or any(not s.reaped() for _,s in getattr(self,"_retained_web_stages",[])
                       if s.owns_lease(lid))):
            raise ValueError("promoted predecessor removal proof unavailable")
        expected=tls._expected_relay_generation(record["candidate"],self.reviews,record["current_web_review"])
        if not scheduler.current() or not self.generation.verify_exact(expected):
            raise ValueError("promoted predecessor negative SNI proof unavailable")
        if "retirement_receipt" not in old["lease"] and supervisor.stop(lid)["state"]=="DRAINING":
            return False
        retired=old["lease"]
        if not supervisor._local_retirement_complete(retired):
            return False
        if "retirement_receipt" not in retired:
            retired=supervisor.persist_local_retirement(retired)
        if (getattr(self,"_web_predecessor",None) is not None
                or getattr(self,"_retained_web_stages",[])):
            self.reap_web_predecessor()
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        if (getattr(supervisor,"_draining_ingress",None) is not None
                or getattr(self,"_retained_web_stages",[])
                or not all(p["reaped"] for p in tls._retained_web_snapshots(record))
                or tls._read_web_resource_inventory(self.generation.base)!={
                    stage["resources"].transaction_id:record["resource_record"]}):
            return False
        if not self.generation.verify_exact(expected):
            raise ValueError("promoted predecessor final SNI proof unavailable")
        receipt=self.generation.verified_generation
        observed=new["lease"]
        def absent(prior,current):
            return (prior==retired and frontend._web_relay_runtime_same(current,observed)
                    and supervisor._local_retirement_complete(prior)
                    and self._web_stage is stage and supervisor._ingress is scheduler
                    and scheduler.current() and not scheduler.owns_lease(lid)
                    and self.generation.verified_generation==receipt and receipt is not None
                    and self.generation.path.read_bytes()==record["candidate"]
                    and tls._read_private_relay_frontend_journal(self.generation.base)==record)
        updated=frontend.release_promoted_web_relay_predecessor(supervisor._plane,supervisor._allocator,
            retired,observed,supervisor_absence=absent)
        new["lease"]=updated
        del supervisor._lanes[lid]
        del stage["retiring_predecessor_id"]
        return True

    def _reconcile_promoted_web_predecessor(self):
        """One nonblocking pass on the exact live committed pair."""
        stage=self._web_stage
        if stage is None or self.blocked:
            return None
        if "retiring_predecessor_id" in stage:
            released=self._reap_promoted_web_predecessor()
            return {"state":"PROMOTION_RETIRED" if released else "PROMOTION_DRAINING",
                    "activation":"NOT_ACTIVE"}
        candidate=stage.get("promotion_lease_id")
        if candidate is None:
            return None
        selection=self._committed_web_selection(candidate)
        if selection["promotion_intent"]!=stage.get("promotion_intent"):
            raise ValueError("promoted Web intent changed")
        if not self._detach_drained_web_predecessor():
            return {"state":"PROMOTION_DRAINING","activation":"NOT_ACTIVE"}
        staged=getattr(self,"_web_successor",None)
        if staged is not None:
            if staged.get("committed_removal")!=selection:
                raise ValueError("promoted Web successor ownership changed")
            self.discard_staged_web_successor()
        resources=stage["resources"]
        if resources.ipv6:
            raise ValueError("managed Web promoted retirement requires IPv4 owner")
        self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
            destinations=resources.destinations,successor=True,committed_removal=selection)
        self.apply_staged_web_successor()
        released=self._reap_promoted_web_predecessor()
        return {"state":"PROMOTION_RETIRED" if released else "PROMOTION_DRAINING",
                "activation":"NOT_ACTIVE"}

    def _reconcile_published_web_cancellation(self):
        """One nonblocking pass; preserve a healthy serving scheduler."""
        supervisor=self.supervisor
        if self._web_stage is None or self.blocked:
            return None
        if self._web_stage.get("cancelled_preparation_id") is not None:
            released=self._reap_cancelled_web_preparation()
            if not released and (getattr(self,"_web_predecessor",None) is not None
                                 or getattr(self,"_retained_web_stages",[])):
                if self.reap_web_predecessor():
                    released=self._reap_cancelled_web_preparation()
            return {"state":"CANCELLED" if released else "CANCELLATION_DRAINING",
                    "activation":"NOT_ACTIVE"}
        lid=self._published_preparation_id()
        if lid is None:
            return None
        lane=supervisor._lanes.get(lid)
        if lane is None or not lane.get("preparation_only",False):
            return None
        if supervisor._control_authority_current(lane):
            return None
        lease=self._cancelled_web_preparation(lid)
        if not self._detach_drained_web_predecessor():
            return {"state":"CANCELLATION_DRAINING","activation":"NOT_ACTIVE"}
        staged=getattr(self,"_web_successor",None)
        if staged is not None:
            if staged.get("cancelled_preparation_id")==lid:
                # A pre-apply refusal may leave a detached cancellation
                # resource. Discard only against the unchanged ACTIVE
                # journal, never replay an uncertain published write.
                self.discard_staged_web_successor()
            else:
                self._cancel_staged_web_promotion(lease)
        self._stage_cancelled_web_preparation(lease)
        self.apply_staged_web_successor()
        self._reap_cancelled_web_preparation()
        return {"state":"CANCELLATION_DRAINING","activation":"NOT_ACTIVE"}

    def _release_unpublished_web_replacements(self):
        """Reap only never-published candidates under exact current proof.

        For issued candidates require local runtime retirement receipt as
        well as the negative SNI proof in the current generation verification.
        A cold/unknown material owner is never inferred absent.
        """
        import time
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        if (self.blocked or self._web_stage is None
                or getattr(self,"_web_successor",None) is not None
                or getattr(supervisor,"_draining_ingress",None) is not None):
            return 0
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        if (record is None or record["resource_phase"]!="ACTIVE"
                or record["candidate"]!=self.generation.path.read_bytes()
                or record["current_reviews"]!=self.reviews):
            return 0
        receipt=self.generation.verified_generation
        if receipt is None or receipt[0]!=record["candidate_sha256"]:
            return 0
        with supervisor._allocator.registry_lock():
            records,_=frontend._web_relay_leases_locked(supervisor._plane)
        def unpublished(lease):
            lid=lease["lease_id"]
            return ("replacement" in lease
                    and not any(key[0]==lid for key in supervisor._direct_ingress)
                    and not any(r["lease_id"]==lid for r in record["previous_reviews"]+self.reviews)
                    and self.generation.verified_generation==receipt
                    and self.generation.path.read_bytes()==record["candidate"]
                    and tls._read_private_relay_frontend_journal(self.generation.base)==record
                    and supervisor._ingress is not None and supervisor._ingress.current()
                    and not supervisor._ingress.owns_lease(lid))
        def absent(lease):
            if not unpublished(lease):
                return False
            lane=supervisor._lanes.get(lease["lease_id"])
            if lane is None:
                return not any(k in lease for k in ("material_receipt","runtime_claim","direct_ingress"))
            return (lane.get("preparation_only",False)
                    and "retirement_receipt" in lease
                    and supervisor._local_retirement_complete(lease))
        def retirement_allowed(lease):
            if (not unpublished(lease) or "promotion_commit" in lease
                    or "promotion_intent" in lease and lease["phase"]!="RETIRING"):
                return False
            lane=supervisor._lanes.get(lease["lease_id"])
            return ((lane is None or lane.get("preparation_only",False))
                and (lease["phase"]=="RETIRING" or time.time()>=frontend.web_relay_operational_deadline(lease)))

        released=0
        for candidate in records.values():
            if not retirement_allowed(candidate):
                continue
            lid=candidate["lease_id"]
            lane=supervisor._lanes.get(lid)
            try:
                retired=frontend.retire_web_relay_lease(supervisor._plane,supervisor._allocator,
                    lid,expected_scope_digest=candidate["scope"]["digest"],expected_lease=candidate,
                    retirement_guard=retirement_allowed)
                if lane is not None:
                    if supervisor.stop(lid)["state"]=="DRAINING":
                        continue
                    retired=lane["lease"]
                    if not supervisor._local_retirement_complete(retired):
                        continue
                    retired=supervisor.persist_local_retirement(retired)
                if not absent(retired):
                    continue
                frontend.release_retired_web_relay_lease(supervisor._plane,supervisor._allocator,
                    retired,supervisor_absence=absent)
                if lane is not None:
                    del supervisor._lanes[lid]
                released+=1
            except (ValueError,OSError) as exc:
                # An incomplete candidate teardown retains its ports, never
                # restarts a child or retires an otherwise valid predecessor.
                _LOG.debug('Replacement teardown retains quarantine: %s',type(exc).__name__)
                continue
        return released

    def _retire_unissued_reservations(self):
        """Reclaim only expired/revoked reservations that never issued material.

        Every child, Direct listener and frontend mapping requires the
        durable material/runtime receipt first. A missing local lane alone
        is insufficient: issued or uncertain records remain quarantined.
        """
        import time
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        if (self.blocked or self._web_stage is not None or
                tls._read_web_resource_record(self.generation.base) is not None or
                tls._read_private_relay_frontend_journal(self.generation.base) is not None):
            return 0
        with supervisor._allocator.registry_lock():
            records,_=frontend._web_relay_leases_locked(supervisor._plane)
        def never_issued(lease):
            lease_id=lease["lease_id"]
            return (not any(k in lease for k in ("material_receipt","runtime_claim","direct_ingress"))
                    and lease_id not in supervisor._lanes
                    and not any(key[0]==lease_id for key in supervisor._direct_ingress)
                    and not any(review["lease_id"]==lease_id for review in self.reviews))
        released=0
        for lease in records.values():
            if not never_issued(lease) or (lease["phase"]!="RETIRING" and time.time()<frontend.web_relay_operational_deadline(lease)):
                continue
            retired=frontend.retire_web_relay_lease(supervisor._plane,supervisor._allocator,
                lease["lease_id"],expected_scope_digest=lease["scope"]["digest"])
            if not never_issued(retired):
                continue
            try:
                frontend.release_retired_web_relay_lease(supervisor._plane,supervisor._allocator,retired,
                    supervisor_absence=never_issued)
                released+=1
            except ValueError as exc:
                # The exact compare-and-release or port absence proof
                # failed; retain the reservation without guessing.
                _LOG.debug('Unissued reservation release deferred: %s',type(exc).__name__)
                continue
        return released

    def _release_retired_lanes(self):
        """Only this exact running owner may authorize issued lease release.

        Route proof runs outside the allocator transaction: its negative
        probe reads the durable retired-name inventory. The CAS callback
        only rechecks the same receipt and local identities, never performs
        another registry read or trusts request-supplied absence.
        """
        import hashlib
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        if (self.blocked or self._web_stage is not None
                or getattr(supervisor,"_web_resources",None) is not None
                or tls._read_web_resource_record(self.generation.base) is not None
                or tls._read_private_relay_frontend_journal(self.generation.base) is not None):
            return 0
        import frp_frontend as frontend
        with supervisor._allocator.registry_lock():
            records,_=frontend._web_relay_leases_locked(supervisor._plane)
        def unclaimed(lease):
            # Material issuance is not child-start authority. The durable
            # one-shot claim precedes every local path, callback and child.
            lid=lease["lease_id"]
            return ("material_receipt" in lease and "runtime_claim" not in lease
                    and "direct_ingress" not in lease and lid not in supervisor._lanes
                    and not any(key[0]==lid for key in getattr(supervisor,"_direct_ingress",{}))
                    and not any(r["lease_id"]==lid for r in self.reviews))
        def reboot_identity():
            if (self.generation.base!=Path("/") or supervisor._lanes
                    or getattr(supervisor,"_direct_ingress",{})
                    or getattr(supervisor,"_ingress",None) is not None
                    or getattr(supervisor,"_draining_ingress",None) is not None):
                return None
            try:
                identity=frontend.installed_relay_boot_identity()
                with os.scandir("/run/drlink/allocator") as entries:
                    # A current owner or leftover directory cannot be
                    # silently treated as absent, even after a real reboot.
                    for index,entry in enumerate(entries):
                        if index>=4096 or entry.name.startswith(("relay-","shared-web-")):
                            return None
                if frontend.installed_relay_boot_identity()!=identity:
                    return None
                return identity
            except (OSError,ValueError):
                return None
        cold=None
        if any(l["phase"]=="RETIRING" and l["lease_id"] not in supervisor._lanes
                and "retirement_receipt" not in l and "native_boot" in l.get("runtime_claim",{})
                for l in records.values()):
            cold=reboot_identity()
        retired=[lease for lease in records.values() if lease["phase"]=="RETIRING"
                 and (lease["lease_id"] in supervisor._lanes or "retirement_receipt" in lease
                      or unclaimed(lease)
                      or cold is not None and frontend.ended_web_relay_claim(supervisor._plane,lease,cold))]
        if not retired:
            return 0
        scheduler=getattr(supervisor,"_ingress",None)
        if scheduler is not None:
            if not scheduler.reaped() or not scheduler.paths_absent():
                return 0
            if scheduler.peer is None:
                supervisor.reap_direct_ingress()
            else:
                # A shared scheduler must have its explicit Web resource
                # owner retire the generation; no orphan peer is forgotten.
                return 0
        expected=self._expected()
        if not self.generation.verify_exact(expected):
            self.blocked=True
            raise ValueError("retired relay generation proof unavailable")
        receipt=self.generation.verified_generation
        def generation_absent(lease):
            review=lease.get("material_receipt",{}).get("control_review")
            lane=supervisor._lanes.get(lease["lease_id"])
            if ((lane is not None and lane["lease"]!=lease)
                    or review is None
                    or any(r["lease_id"]==lease["lease_id"] for r in self.reviews)
                    or self.blocked or self.generation.reload_pending
                    or self.generation.verified_generation!=receipt or receipt is None):
                return False
            raw=self.generation.path.read_bytes()
            return (hashlib.sha256(raw).hexdigest()==self.sha256==receipt[0]
                    and tls._web_frontend_marker(raw) is None
                    and tls._relay_frontend_marker(raw)==(
                        expected["review_digest"] if self.reviews else None)
                    and tls._read_web_resource_record(self.generation.base) is None
                    and tls._read_private_relay_frontend_journal(self.generation.base) is None
                    and frozenset(self.generation._workers())==receipt[1]
                    and self.generation._source_boundary_current(receipt[1],expected))
        def absence(lease):
            return (generation_absent(lease)
                    and ("retirement_receipt" in lease or unclaimed(lease)))
        def reboot_absent(lease):
            return (cold is not None and generation_absent(lease)
                    and reboot_identity()==cold
                    and frontend.ended_web_relay_claim(supervisor._plane,lease,cold)
                    and all(frontend._web_relay_port_unoccupied(p)
                            for p in frontend._web_relay_lease_ports(lease)))
        released=0
        for lease in retired:
            try:
                if lease["lease_id"] in supervisor._lanes:
                    # Record the completed teardown before the separate port
                    # release transaction, so a crash between them is recoverable.
                    supervisor.persist_local_retirement(lease)
                    supervisor.release(lease["lease_id"],ingress_absence=absence)
                else:
                    # No old PID, path or credentials are replayed. A newly
                    # proved reboot or service end gets the durable retirement
                    # receipt before release; unclaimed material never had
                    # permission to start in the first place.
                    if "retirement_receipt" not in lease and not unclaimed(lease):
                        if not reboot_absent(lease):
                            continue
                        lease=frontend.record_web_relay_runtime_retired(
                            supervisor._plane,supervisor._allocator,lease,local_absence=reboot_absent)
                    frontend.release_retired_web_relay_lease(supervisor._plane,supervisor._allocator,
                        lease,supervisor_absence=absence)
                released+=1
            except ValueError as exc:
                # Exact process/callback/port/route absence still pending.
                # Report each distinct cause once; this pass runs every 5 s.
                from drlink_mcp_tls import relay_failure_reason
                cause=(lease["lease_id"],relay_failure_reason(exc))
                reported=vars(self).setdefault("_reported_deferrals",set())
                if cause not in reported:
                    reported.add(cause)
                    _LOG.warning('retired relay port release deferred (%s)',cause[1])
                continue
        return released

    def reconcile_lifecycle(self):
        """One supervised operational pass; never reissue a lease or replay a stage.

        The existing service owner calls this on expiry, revoke or a scheduled
        reconciliation. Published preparation cancellation uses the exact
        same-serving successor lifecycle. A failed serving generation still
        requires paired quarantine; no uncertain port is reclaimed here.
        """
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            pending=getattr(self,"_pending_web_retirement_verification",None)
            if pending is not None:
                return self._finish_web_retirement_verification(pending)
            # A published candidate cannot be stopped by the ordinary
            # unpublished cleanup loop. Remove its exact SNI first.
            if (self._web_stage is not None and not self.blocked
                    and all(self.supervisor._authority_current(lane)
                            for lane in self.supervisor._lanes.values()
                            if not lane.get("preparation_only",False)
                            and not lane.get("draining_only",False))):
                try:
                    promotion=self._reconcile_promoted_web_predecessor()
                    if promotion is not None:
                        return promotion
                    cancellation=self._reconcile_published_web_cancellation()
                    if cancellation is not None:
                        return cancellation
                except (ValueError,OSError,tls.McpTlsError):
                    # Keep a failed/uncertain candidate quarantined. If the
                    # actual generation has failed, use paired recovery.
                    scheduler=getattr(self.supervisor,"_ingress",None)
                    if not self.blocked and scheduler is not None and scheduler.current():
                        active=self._web_stage or {}
                        state=("PROMOTION_PENDING" if "promotion_lease_id" in active
                               or "retiring_predecessor_id" in active else "CANCELLATION_PENDING")
                        return {"state":state,"activation":"NOT_ACTIVE"}
                    self.blocked=True
            stale=[]
            reverse_retiring=set((self._web_stage or {}).get("rollback_retiring_lanes",[]))
            for lease_id,lane in list(self.supervisor._lanes.items()):
                if lease_id in reverse_retiring:
                    if lane["lease"]["phase"]=="RETIRING":
                        continue
                    stale.append(lease_id)
                    continue
                if lane.get("preparation_only",False):
                    if (lease_id!=self._published_preparation_id()
                            and lease_id!=(self._web_stage or {}).get("cancelled_preparation_id")
                            and not self.supervisor._control_authority_current(lane)):
                        try:
                            self.supervisor.stop(lease_id)
                        except (ValueError,OSError):
                            _LOG.warning("unpublished relay candidate teardown incomplete; ports quarantined")
                    continue
                if not (self.supervisor._control_authority_current(lane)
                        if lane.get("draining_only",False) else self.supervisor._authority_current(lane)):
                    stale.append(lease_id)
            stage=self._web_stage
            scheduler=getattr(self.supervisor,"_ingress",None)
            if stage is not None:
                if (self.blocked or stale or
                        scheduler is not None and not scheduler.current()):
                    self.blocked=True
                    return self.retire_web_generation()
                try:
                    if scheduler is not None:
                        result=self.recheck_web_ingress()
                        cutover=self.reconcile_port_web_cutover()
                        if cutover is not None:
                            result["port_cutover"]=cutover
                        rollback=self.reconcile_port_rollback_readiness()
                        if rollback is not None:
                            result["port_rollback"]=rollback
                        self._release_unpublished_web_replacements()
                        if (getattr(self,"_web_predecessor",None) is not None
                                or getattr(self,"_retained_web_stages",[])):
                            result["predecessor"]="REAPED" if self.reap_web_predecessor() else "DRAINING"
                        if reverse_retiring:
                            result["rollback_retirement"]=self._reap_rollback_empty_lanes()
                        finalization=self.reconcile_live_port_finalization()
                        if finalization is not None:
                            result["port_finalization"]=finalization
                            if finalization=="DRAINING":
                                # Apply has independently confirmed the new
                                # scheduler; do not report the old config hash.
                                result["config_sha256"]=self.sha256
                        # Preserve the journal needed by a numeric hold.
                        # Certificate selection keeps its independent request
                        # and consent; never compete with Port retirement.
                        if finalization is None:
                            certificate=self.reconcile_live_certificate_selection()
                            if certificate is not None:
                                result['certificate_successor']=certificate
                        return result
                    stage["resources"].review(self.supervisor._plane)
                    if self.generation.web_probe is None:
                        raise ValueError("staged Web generation proof unavailable")
                    return {"state":"STAGED","activation":"NOT_ACTIVE"}
                except Exception:
                    self.blocked=True
                    self.retire_ingress()
                    return self.retire_web_generation()
            if self.blocked or tls._read_web_resource_record(self.generation.base) is not None:
                self.blocked=True
                self.retire_ingress()
                self.supervisor.reconcile()
                return {"state":"RECOVERY_REQUIRED","activation":"NOT_ACTIVE"}
            try:
                # Refresh retains the old child only for independent
                # negative SNI proof; it cannot re-authorize a retired lane.
                if stale:
                    self.refresh()
                elif (self.reviews or scheduler is not None) and not self.generation.verify_exact(self._expected()):
                    raise ValueError("control generation proof unavailable")
            except Exception:
                self.blocked=True
                self.retire_ingress()
                raise
            finally:
                if stale:
                    self.supervisor.reconcile()
            released_issued=self._release_retired_lanes()
            released=self._retire_unissued_reservations()
            finalization=self.reconcile_live_port_finalization()
            if finalization is not None:
                return {"state":"RECONCILED","activation":"NOT_ACTIVE","retired":len(stale),
                    "released_unissued":released,"released_issued":released_issued,
                    "port_finalization":finalization}
            rollback=self.reconcile_port_rollback_readiness()
            if self.generation.base==Path('/') and getattr(self.supervisor,'_qualification_http_port',None) is not None:
                result=self._reconcile_installed_qualification_stage()
                if result is not None:
                    if rollback is not None:
                        result["port_rollback"]=rollback
                    return result
            result={"state":"RECONCILED","activation":"NOT_ACTIVE","retired":len(stale),
                    "released_unissued":released,"released_issued":released_issued}
            if rollback is not None:
                result["port_rollback"]=rollback
            return result

    def settling(self):
        return self.blocked or self._web_stage is None and bool(self.supervisor._lanes)

    def published_routes(self):
        scheduler=getattr(self.supervisor,"_ingress",None)
        if self.blocked or self._web_stage is None or scheduler is None or not scheduler.current():
            return []
        return sorted(({"publication_id":sid,"generation":item["route"]["generation"]}
                       for sid,item in scheduler.routes.items()),key=lambda r:r["publication_id"])

    def record_published_routes(self):
        import frp_frontend as frontend
        routes=self.published_routes()
        if routes!=getattr(self,"_recorded_routes",None):
            frontend.record_published_web_routes(self.supervisor._plane,routes,
                                                 invocation=os.environ.get("INVOCATION_ID",""))
            self._recorded_routes=routes

    # How long the relays that are ready wait for those of other Agents.
    COHORT_SECONDS=10

    def _await_web_owners(self,plan_digest,missing,some_ready):
        import frp_frontend as frontend
        wait=getattr(self,"_cohort_wait",None)
        if not some_ready:
            self._cohort_wait=None
            return None
        if wait is None or wait[0]!=plan_digest:
            self._cohort_wait=(plan_digest,time.monotonic())
            return None
        if time.monotonic()-wait[1]<self.COHORT_SECONDS:
            return None
        self._cohort_wait=None
        frontend.withhold_web_owners(self.supervisor._plane,missing)
        _LOG.warning("web publishing continues without %d Agent(s) that provide no relay",len(missing))
        return {"state":"OWNERS_WITHHELD","activation":"NOT_ACTIVE"}

    def _reconcile_installed_qualification_stage(self):
        # Called only under the existing owner lock, after control reconcile.
        # A partial set waits for the other reviewed Agents; a complete set
        # is staged/applied once using the already reviewed lifecycle.
        import frp_frontend as frontend
        from frp_infrastructure_ports import web_relay_port_pool
        supervisor=self.supervisor
        supervisor._installed_qualification_owner(self)
        plan=frontend.plan_pending_web_ingress(supervisor._plane)
        selected=[r for r in plan['routes'] if frontend.web_route_publishable(r)]
        if not selected:
            return None
        expected={r['id'] for r in selected}
        found=[]
        for lane in supervisor._lanes.values():
            lease=lane['lease']
            if not supervisor._authority_current(lane) or not self.contains(lease):
                continue
            if frontend.web_relay_effective_plan_digest(lease)!=plan['digest']:
                return None
            found.extend(r['publication_id'] for r in lease['scope']['routes'].values())
        if len(found)!=len(expected) or set(found)!=expected:
            return self._await_web_owners(plan['digest'],
                {r['owner_id'] for r in selected if r['id'] not in found},bool(found))
        self._cohort_wait=None
        port=supervisor._qualification_http_port
        with supervisor._allocator.registry_lock():
            state=supervisor._allocator.load_registry()
            if port==80:
                frontend.assert_public_web_ports_available(supervisor._plane,state)
            elif port in (frontend._web_relay_forbidden_ports(supervisor._plane,registry=state)
                          |web_relay_port_pool(supervisor._allocator.cfg)):
                raise ValueError('qualification HTTP port now conflicts with Server authority')
        if port==80:
            import drlink_mcp_tls as tls
            if not tls._installed_http_listener_owned(self.generation):
                raise ValueError('public HTTP listener is not owned by current frontend')
        elif not frontend._web_relay_port_unoccupied(port):
            raise ValueError('qualification HTTP port is occupied')
        self.stage_web_ingress(http_port=port)
        return self.apply_staged_web_ingress()

    def _published_preparation_id(self):
        stage=getattr(self,"_web_stage",None) or {}
        anchored={a["material_receipt"]["control_review"]["lease_id"]
                  for a in stage.get("serving_anchors") or []}
        linked=[r["lease_id"] for r in self.reviews if "replacement" in r
                and r["lease_id"] not in anchored]
        if len(linked)>1:
            raise ValueError("shared Web preparation review collision")
        return linked[0] if linked else None

    def _current_web_control_reviews(self):
        candidate=self._published_preparation_id()
        stage=getattr(self,"_web_stage",None) or {}
        retiring=stage.get("retiring_predecessor_id")
        options={}
        if candidate is not None:
            options["preparation_lease_id"]=candidate
        if retiring is not None:
            options["retiring_predecessor_id"]=retiring
        reviews=self.supervisor.shared_control_reviews(**options)
        if retiring is not None:
            selection=stage["committed_removal"]
            if self._committed_web_selection(selection["material_receipt"]["control_review"]["lease_id"])!=selection:
                raise ValueError("promoted Web removal ownership changed")
            reviews=[r for r in reviews if r["lease_id"]!=retiring]
        return reviews

    def stage_web_control_successor(self,lease_id):
        """Add exactly one prepared control SNI, retaining all serving bindings.

        No Agent credentials are delivered here. The existing paired Web
        generation writer provides durable rollback/quarantine and worker
        drain; the new scheduler still selects only the predecessor lease.
        """
        import frp_frontend as frontend
        with self.supervisor._lock:
            active=self._web_stage
            lane=self.supervisor._lanes.get(lease_id)
            if (active is None or lane is None or not lane.get("preparation_only",False)
                    or self._published_preparation_id() is not None
                    or not self.supervisor._control_authority_current(lane)):
                raise ValueError("shared Web control successor unavailable")
            lease=lane["lease"]
            link=lease.get("replacement")
            if link is None:
                raise ValueError("shared Web control successor link unavailable")
            self._owned_web_replacement_predecessor(lease["scope"]["owner_id"],link)
            resources=active["resources"]
            if resources.ipv6:
                # Installed managed public Web is IPv4 only. A fixture
                # requiring IPv6 must explicitly supply its source proof.
                raise ValueError("managed Web control successor requires IPv4 owner")
            current=self.supervisor.shared_control_reviews(preparation_lease_id=lease_id)
            if (not frontend.web_relay_control_successor_reviews(self.reviews,current,
                        serving_anchors=active.get("serving_anchors"))
                    or len(current)!=len(self.reviews)+1
                    or lease["material_receipt"]["control_review"] not in current):
                raise ValueError("shared Web control successor review changed")
            return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
                destinations=resources.destinations,successor=True,preparation_lease_id=lease_id)

    def stage_web_serving_promotion(self,lease_id):
        """Prepare exact candidate resources and intent, without a live switch."""
        supervisor=self.supervisor
        with supervisor._lock:
            active=self._web_stage
            lane=supervisor._lanes.get(lease_id)
            if active is None or lane is None or self._published_preparation_id()!=lease_id:
                raise ValueError("shared Web serving promotion unavailable")
            candidate=self._verified_web_replacement_control(lane["lease"])
            prior=supervisor._lanes[candidate["replacement"]["predecessor_lease_id"]]["lease"]
            resources=active["resources"]
            if resources.ipv6 or "promotion_intent" in candidate:
                raise ValueError("shared Web serving promotion requires fresh IPv4 candidate")
            return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
                destinations=resources.destinations,successor=True,promotion_pair=(prior,candidate))

    def stage_web_ingress(self,*,http_port,ipv6_source=None,destinations=None):
        """Derive all resources from current supervised leases, not request data.

        Staging alone never writes frontend.conf, reloads nginx, or delivers
        an activation receipt. Explicit ownership remains even on failure.
        """
        return self._stage_web_ingress(http_port=http_port,ipv6_source=ipv6_source,
                                       destinations=destinations,successor=False)

    def stage_web_successor(self,*,http_port,ipv6_source=None,destinations=None):
        """Prepare one replacement while the current scheduler keeps ownership.

        This is internal staging only; no frontend write, reload, admission
        or automatic cutover. Both stages remain bound to the same leases.
        """
        return self._stage_web_ingress(http_port=http_port,ipv6_source=ipv6_source,
                                       destinations=destinations,successor=True)

    def stage_web_certificate_successor(self,*,scope,revision,candidate_revision):
        """Internal detached resource stage; signed serving authority stays intact."""
        with self.supervisor._lock:
            active=self._web_stage
            if active is None or active['resources'].ipv6:
                raise ValueError('certificate successor requires active IPv4 generation')
            resources=active['resources']
            return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
                destinations=resources.destinations,successor=True,
                certificate_identity=(scope,revision,candidate_revision))

    def stage_port_finalization_successor(self):
        """Internal detached stage; never reload, transfer or release a port."""
        from copy import deepcopy
        import frp_frontend as frontend
        with self.supervisor._lock:
            if self.generation.base!=Path("/"):
                raise ValueError("Port finalization requires installed native owner")
            review=self._current_port_finalization_review()
            retained=getattr(self,"_port_finalization_consents",None)
            if review is None or retained is None or retained["review_digest"]!=review["digest"]:
                raise ValueError("Port finalization consent cohort unavailable")
            consents=deepcopy(retained["consents"])
            frontend.assert_port_finalization_consents(review,consents)
            resources=self._web_stage["resources"]
            if resources.ipv6:
                raise ValueError("Port finalization requires active IPv4 generation")
            return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
                destinations=resources.destinations,successor=True,port_finalization=(review,consents))

    def stage_rollback_publication_successor(self):
        """Explicit detached reverse candidate; not automatic installed dispatch."""
        from copy import deepcopy
        import frp_frontend as frontend
        with self.supervisor._lock:
            review=self._current_rollback_publication_consent_review()
            retained=getattr(self,"_rollback_publication_consents",None)
            if (review is None or retained is None or review["mode"]!="LIVE"):
                raise ValueError("rollback publication requires exact retained-lane consent")
            consents=deepcopy(retained["consents"])
            frontend.assert_rollback_publication_consents(review,consents)
            resources=self._web_stage["resources"]
            if resources.ipv6:
                raise ValueError("rollback publication requires active IPv4 generation")
            return self._stage_web_ingress(http_port=resources.http_port,ipv6_source=None,
                destinations=resources.destinations,successor=True,
                rollback_publication=(review,consents))

    def _stage_web_ingress(self,*,http_port,ipv6_source,destinations,successor,preparation_lease_id=None,
                           promotion_pair=None,cancelled_preparation=None,committed_removal=None,
                           certificate_identity=None,port_finalization=None,rollback_publication=None):
        import hashlib
        import pwd
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        from frp_server_config import load_config
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock, acquire_lifecycle_lock(self.generation.base,timeout=30):
            active=self._web_stage
            scheduler=getattr(self.supervisor,"_ingress",None)
            if self.generation.base==Path("/"):
                if (frontend._port_finalization_holds(self.supervisor._plane)
                        or port_finalization is None and rollback_publication is None and self._port_finalization_blocks_successor()):
                    raise ValueError("Port finalization quarantine must resolve before another Web stage")
            if (self.blocked or active is not None and (
                        active.get("cancelled_preparation_id") is not None
                        or active.get("retiring_predecessor_id") is not None
                        or "promotion_lease_id" in active and committed_removal is None)
                    or getattr(self,"_web_successor",None) is not None
                    or getattr(self,"_web_predecessor",None) is not None
                    or getattr(self.supervisor,"_draining_ingress",None) is not None
                    or self.generation.web_probe is not None):
                raise ValueError("shared web staging unavailable")
            raw=self.generation.path.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=self.sha256:
                raise ValueError("shared web prior generation unavailable")
            prior_anchors=(active or {}).get("serving_anchors")
            anchors=prior_anchors
            if committed_removal is not None:
                prior,candidate=frontend._validate_web_relay_committed_selection(committed_removal)
                if (not successor or active is None or promotion_pair is not None
                        or cancelled_preparation is not None or preparation_lease_id is not None
                        or active.get("promotion_lease_id")!=candidate["lease_id"]
                        or self._committed_web_selection(candidate["lease_id"])!=committed_removal):
                    raise ValueError("promoted Web removal scope changed")
                anchors=[a for a in prior_anchors or []
                    if a["material_receipt"]["control_review"]["owner_id"]!=candidate["owner_id"]]+[committed_removal]
                anchors.sort(key=lambda a:a["material_receipt"]["control_review"]["lease_id"])
            elif prior_anchors is not None:
                self._review_serving_anchors(prior_anchors)
            predecessor=None
            if successor:
                if (active is None or scheduler is None or scheduler.peer is not active["peer"]
                        or scheduler.direct or not scheduler.current()
                        or not active["resources"].transferred):
                    raise ValueError("shared web successor requires stable active generation")
                predecessor=active["resources"]
                journal=tls._read_private_relay_frontend_journal(self.generation.base)
                inventory=tls._read_web_resource_inventory(self.generation.base)
                if (journal is None or journal["schema_version"]!=3
                        or journal["resource_phase"]!="ACTIVE" or journal["candidate"]!=raw
                        or journal["candidate_sha256"]!=self.sha256
                        or journal["current_reviews"]!=self.reviews
                        or journal.get("current_serving_anchors")!=prior_anchors
                        or journal["resource_record"]["digest"]!=predecessor.record_digest
                        or inventory!=tls._web_active_resource_inventory(journal)
                        or len(inventory)>=tls._WEB_GENERATION_LIMIT
                        or self.generation.verified_web_peer is not active["peer"]):
                    raise ValueError("shared web successor predecessor proof unavailable")
                expected=tls._expected_relay_generation(raw,self.reviews,journal["current_web_review"])
                if committed_removal is not None:
                    retiring=committed_removal["predecessor_material"]["control_review"]
                    prior_confirmed=self.generation.verify_control_removal_prior(expected,retiring,
                        [r for r in self.reviews if r!=retiring],committed_selection=committed_removal,
                        current_anchors=anchors)
                elif cancelled_preparation is not None:
                    retiring=cancelled_preparation["material_receipt"]["control_review"]
                    prior_confirmed=self.generation.verify_control_removal_prior(expected,retiring,
                        [r for r in self.reviews if r!=retiring])
                else:
                    prior_confirmed=self.generation.verify_exact(expected)
                if not prior_confirmed:
                    raise ValueError("shared web successor predecessor proof unavailable")
                # Refuse a stage before resource creation when the retained
                # chain cannot safely admit one more verified cohort.
                tls._web_next_retained_chain(journal,self.generation)
                committed_inventory=inventory
            elif (active is not None or scheduler is not None
                    or self.generation.verified_web_review is not None
                    or tls._web_frontend_marker(raw) is not None
                    or tls._read_private_relay_frontend_journal(self.generation.base) is not None
                    or not self.generation.verify_exact(self._expected())):
                raise ValueError("shared web prior generation unavailable")
            if committed_removal is not None:
                lid=committed_removal["replacement"]["predecessor_lease_id"]
                current=[r for r in self.supervisor.shared_control_reviews(retiring_predecessor_id=lid)
                         if r["lease_id"]!=lid]
                if not frontend.web_relay_committed_removal_reviews(self.reviews,current,
                        previous_anchors=prior_anchors,current_anchors=anchors,selection=committed_removal):
                    raise ValueError("promoted Web removal review changed")
            else:
                current=self._current_web_control_reviews()
            if cancelled_preparation is not None:
                lid=cancelled_preparation["lease_id"]
                if (not successor or promotion_pair is not None or preparation_lease_id is not None
                        or self._cancelled_web_preparation(lid)!=cancelled_preparation
                        or self._published_preparation_id()!=lid
                        or current!=[r for r in self.reviews if r["lease_id"]!=lid]
                        or len(current)!=len(self.reviews)-1
                        or not frontend.web_relay_control_successor_reviews(self.reviews,current,serving_anchors=anchors)):
                    raise ValueError("published preparation cancellation review changed")
            elif committed_removal is None and tls._relay_frontend_review_digest(current)!=tls._relay_frontend_review_digest(self.reviews):
                raise ValueError("shared control reviews changed")
            reviews=current
            if preparation_lease_id is not None:
                if not successor or self._published_preparation_id() is not None:
                    raise ValueError("shared control successor unavailable")
                reviews=self.supervisor.shared_control_reviews(preparation_lease_id=preparation_lease_id)
                if (len(reviews)!=len(current)+1
                        or not frontend.web_relay_control_successor_reviews(current,reviews,serving_anchors=anchors)
                        or not any(r["lease_id"]==preparation_lease_id and "replacement" in r for r in reviews)):
                    raise ValueError("shared control successor review changed")
            if promotion_pair is not None:
                prior,candidate_lease=promotion_pair
                lane=self.supervisor._lanes.get(candidate_lease["lease_id"])
                if (not successor or preparation_lease_id is not None
                        or self._published_preparation_id()!=candidate_lease["lease_id"]
                        or lane is None or lane["lease"]!=candidate_lease
                        or not lane.get("preparation_only",False)
                        or not self.supervisor._control_authority_current(lane)
                        or not isinstance(lane.get("source_bindings"),frontend.NativeWebIngressSourceBindings)):
                    raise ValueError("shared Web serving promotion ownership changed")
            plane=self.supervisor._plane
            plan=frontend.plan_pending_web_ingress(plane)
            bindings={}
            reserved=frontend.web_relay_leased_ports(plane)
            for lane in self.supervisor._lanes.values():
                lease=lane["lease"]
                reserved.update(frontend._web_relay_scope_ports(lease["scope"]))
                if not self.supervisor._authority_current(lane) or not self.contains(lease):
                    continue
                if (frontend.web_relay_effective_plan_digest(lease)!=plan["digest"]
                        or not isinstance(lane.get("source_bindings"),frontend.NativeWebIngressSourceBindings)):
                    raise ValueError("shared web lease source authority changed")
                for r in frontend._web_relay_effective_scope(lease)["routes"].values():
                    rid=r["publication_id"]
                    if rid in bindings:
                        raise ValueError("duplicate shared web binding")
                    bindings[rid]={"owner_id":r["owner_id"],"generation":r["generation"],
                        "proxy_name":r["proxy_name"],"selector_digest":r["selector_digest"],
                        "address":"127.0.0.1","port":r["relay_port"]}
            reserved.update(owner.endpoint[1] for owner in
                            getattr(self.supervisor,"_direct_ingress",{}).values())
            if http_port in reserved:
                raise ValueError("shared web HTTP port conflicts with a leased or direct fixture port")
            if ipv6_source is not None:
                ipv6_source=tls.NativeWebRouteProof.validate_ipv6_source(ipv6_source)
            if destinations is not None:
                destinations=frontend.validate_isolated_web_destinations(destinations,ipv6_source is not None)
            cfg=load_config(self.generation.base/"etc/drlink/config.json")
            installed=self.generation.base==Path("/")
            if installed:
                tls._installed_control_transaction_owner(self.generation.base,
                    self.generation.reload_exact,self.generation.verify_exact)
                directory,uid,_=self.generation._source_topology()
                tls._assert_local_web_destinations(destinations or {})
                resource_options={"installed_generation":self.generation}
            else:
                directory=cfg["isolated_source_socket_dir"]
                uid=pwd.getpwnam(cfg["isolated_source_worker"]).pw_uid
                resource_options={}
            if predecessor is not None:
                if (not frontend.same_web_plan(plan,predecessor.plan) or bindings!=predecessor.bindings
                        or http_port!=predecessor.http_port
                        or (ipv6_source is not None)!=predecessor.ipv6
                        or destinations!=predecessor.destinations):
                    raise ValueError("shared web successor changes active lease or listener scope")
                resource_options["predecessor"]=predecessor
            certificate_review=None
            certificate_leases=None
            def review_certificate_leases():
                from copy import deepcopy
                return frontend.review_web_certificate_lease_set(plane,self.supervisor._allocator,
                    certificate_review,leases=[deepcopy(lane['lease']) for lane in self.supervisor._lanes.values()],
                    relay_bindings=bindings,control_reviews=reviews)
            if certificate_identity is not None:
                if (predecessor is None or any(v is not None for v in (promotion_pair,preparation_lease_id,
                        cancelled_preparation,committed_removal)) or self._published_preparation_id() is not None
                        or reviews!=self.reviews or plane.conn.in_transaction):
                    raise ValueError('certificate successor requires settled serving authority')
                scope,revision,candidate_revision=certificate_identity
                plane.conn.execute('BEGIN')
                try:
                    certificate_review=tls.review_retained_web_certificate_successor(plane,scope=scope,
                        revision=revision,candidate_revision=candidate_revision)
                finally:
                    plane._rollback_open_transaction()
                if certificate_review['prior']!=plan:
                    raise ValueError('certificate successor prior plan changed')
                certificate_leases=review_certificate_leases()
                plan=certificate_review['successor']
                resource_options['certificate_successor']=certificate_review
                resource_options['certificate_lease_set_digest']=certificate_leases['digest']
            if port_finalization is not None:
                review,consents=port_finalization
                retained=getattr(self,"_port_finalization_consents",None)
                if (not installed or predecessor is None or not successor
                        or any(v is not None for v in (promotion_pair,preparation_lease_id,
                            cancelled_preparation,committed_removal,certificate_identity))
                        or self._published_preparation_id() is not None or reviews!=self.reviews
                        or retained!={"review_digest":review["digest"],"consents":consents}
                        or self._current_port_finalization_review()!=review
                        or plan!=review["prior_plan"] or bindings!=review["prior_bindings"]):
                    raise ValueError("Port finalization stage authority changed")
                frontend.assert_port_finalization_data_current(plane,review,consents)
                plan=review["successor_plan"]
                bindings=review["successor_bindings"]
                resource_options.update(port_finalization_review=review,port_finalization_consents=consents)
            if rollback_publication is not None:
                review,consents=rollback_publication
                retained=getattr(self,"_rollback_publication_consents",None)
                if (not installed or predecessor is None or not successor
                        or any(v is not None for v in (promotion_pair,preparation_lease_id,
                            cancelled_preparation,committed_removal,certificate_identity,port_finalization))
                        or self._published_preparation_id() is not None or reviews!=self.reviews
                        or retained is None or retained["selection"]["review_digest"]!=review["digest"]
                        or retained["consents"]!=consents
                        or review["mode"]!="LIVE"
                        or plan!=review["prior_plan"] or bindings!=review["prior_bindings"]):
                    raise ValueError("rollback publication stage authority changed")
                frontend.assert_rollback_publication_data_current(plane,review,consents)
                plan=review["successor_plan"]
                bindings=review["successor_bindings"]
                resource_options.update(rollback_publication_review=review,rollback_publication_consents=consents)
                reviews,anchors=frontend.rollback_publication_control_projection(review,current,prior_anchors)
            if promotion_pair is not None:
                bindings=frontend.project_web_relay_promotion_bindings(bindings,*promotion_pair)
            stage=None
            intent_attempted=False
            try:
                resources=frontend.NativeWebIngressResources(plane,plan,
                    workspace=self.supervisor._workspace,relay_bindings=bindings,
                    directory=directory,worker_uid=uid,http_port=http_port,
                    prior_sha256=self.sha256,ipv6=ipv6_source is not None,destinations=destinations,
                    **resource_options)
                stage={"resources":resources,"prior_sha256":self.sha256,
                       "candidate_sha256":None,"peer":None}
                if port_finalization is not None:
                    stage.update(port_finalization_review=review,port_finalization_consents=consents)
                if rollback_publication is not None:
                    stage.update(rollback_publication_review=review,rollback_publication_consents=consents,
                        control_reviews=reviews,rollback_prior_anchors=prior_anchors,
                        rollback_retiring_lanes=sorted(lid for lid,lane in review["lanes"].items() if lane["action"]=="RETIRE"))
                if certificate_review is not None:
                    stage["certificate_successor"]=certificate_review
                    stage["certificate_lease_set"]=certificate_leases
                if anchors is not None:
                    stage["serving_anchors"]=anchors
                if committed_removal is not None:
                    stage.update(committed_removal=committed_removal,prior_serving_anchors=prior_anchors,
                        retiring_predecessor_id=committed_removal["replacement"]["predecessor_lease_id"],
                        control_reviews=reviews)
                if preparation_lease_id is not None:
                    stage.update(control_reviews=reviews,preparation_lease_id=preparation_lease_id)
                if promotion_pair is not None:
                    stage.update(promotion_lease_id=candidate_lease["lease_id"],control_reviews=reviews)
                if cancelled_preparation is not None:
                    stage.update(cancelled_preparation_id=cancelled_preparation["lease_id"],control_reviews=reviews)
                if successor:
                    # Keep promotion detached while the existing readiness
                    # observer rechecks the still-serving generation.
                    if promotion_pair is None:
                        self._web_successor=stage
                else:
                    self._web_stage=stage
                    self.supervisor._web_resources=resources
                resources.provision(plane)
                web=resources.review(plane)
                render_options=({"promotion_pair":promotion_pair} if promotion_pair is not None else {})
                if anchors is not None:
                    render_options["serving_anchors"]=anchors
                if installed:
                    candidate,port=self.generation.render_candidate(reviews,web,web_resources=resources,
                        **render_options)
                else:
                    candidate,port=tls.render_reviewed_relay_generation(self.generation.base,reviews,web,
                        **render_options)
                digest=hashlib.sha256(candidate).hexdigest()
                peer=resources.prepare_peer(self.generation,digest)
                stage.update(candidate_sha256=digest,peer=peer)
                probe_options={"source_address":self.generation.verify_routes.management_contract.source_address,
                    "port":port,"ipv6_source":ipv6_source,"destinations":destinations}
                if successor:
                    # Keep the candidate probe detached. The installed
                    # verifier continues to select the active peer.
                    stage["probe"]=tls.NativeWebRouteProof(self.generation,peer,**probe_options)
                    resources.assert_record_current()
                    if certificate_leases is not None and review_certificate_leases()!=certificate_leases:
                        raise ValueError('certificate successor serving lease cohort changed during staging')
                    if (self.generation.path.read_bytes()!=raw or not scheduler.current()
                            or tls._read_private_relay_frontend_journal(self.generation.base)!=journal
                            or self.supervisor._ingress is not scheduler
                            or tls._read_web_resource_inventory(self.generation.base)!={
                                **committed_inventory,resources.transaction_id:tls._read_web_resource_record(
                                    self.generation.base,resources.transaction_id)}):
                        raise ValueError("shared web successor staging authority changed")
                else:
                    self.generation.prepare_web_probe(peer,**probe_options)
                reviewed=tls._web_frontend_review(web,reviews,**render_options)
                review_digest=tls._web_frontend_review_digest(reviewed)
                if port_finalization is not None:
                    frontend.assert_port_finalization_data_current(plane,review,consents)
                    sid=review["publication_id"]
                    stage["port_finalization_native_intent"]=frontend.build_port_finalization_native_intent(
                        review,consents,before=journal["current_web_review"],after=reviewed,
                        predecessor=journal["resource_record"],
                        snapshot=tls._read_web_resource_record(self.generation.base,resources.transaction_id),
                        historical_absence=frontend._read_port_web_operation(
                            plane,frontend._PORT_WEB_SERVER_ABSENCE_PREFIX,sid),
                        fresh_absence=frontend.observe_main_frps_legacy_absence(plane,sid),
                        control_reviews=reviews,serving_anchors=anchors)
                if rollback_publication is not None:
                    frontend.assert_rollback_publication_data_current(plane,review,consents)
                    stage["rollback_publication_native_intent"]=frontend.build_rollback_publication_native_intent(
                        review,consents,before=journal["current_web_review"],after=reviewed,
                        predecessor=journal["resource_record"],
                        snapshot=tls._read_web_resource_record(self.generation.base,resources.transaction_id),
                        native_proof=frontend.observe_rollback_publication_child(plane,review),
                        control_reviews=current,serving_anchors=prior_anchors,
                        remove_empty_control=reviews!=current)
                if promotion_pair is not None:
                    # Record the exact staged resource generation and hashes
                    # only after the predecessor and candidate are reobserved.
                    intent_attempted=True
                    updated=frontend.record_web_relay_promotion_intent(plane,self.supervisor._allocator,
                        prior,candidate_lease,previous_web_review=journal["current_web_review"],
                        current_web_review=reviewed,prior_sha256=self.sha256,candidate_sha256=digest,
                        transaction_id=resources.transaction_id,
                        observe_ready=lambda:self.verified_web_replacement_ready(candidate_lease))
                    lane["lease"]=updated
                    stage.update(promotion_intent=updated["promotion_intent"],promotion_lease_id=updated["lease_id"],
                                 control_reviews=reviews)
                    self._web_successor=stage
                return {"state":"STAGED","activation":"NOT_ACTIVE","config_sha256":digest,
                        "review_digest":review_digest,"routes":len(bindings),"port":port}
            except BaseException:
                # An unpublished replacement must not take a healthy active
                # scheduler down if its exact resources can be discarded.
                # Already holding the lifecycle lock: use the locked recovery
                # primitive, not the public discard which would reacquire it.
                if successor:
                    try:
                        if intent_attempted:
                            # Do not discard a resource referenced by an
                            # uncertain SQLite commit. Only an exact old
                            # ledger snapshot permits local compensation.
                            self._web_successor=stage
                            with self.supervisor._allocator.registry_lock():
                                records,_=frontend._web_relay_leases_locked(plane)
                            if records.get(candidate_lease["lease_id"])!=candidate_lease:
                                raise ValueError("promotion intent commit uncertain")
                        if stage is not None:
                            stage["resources"].close_untransferred()
                        inventory=tls._read_web_resource_inventory(self.generation.base)
                        if (self.generation.path.read_bytes()!=raw
                                or tls._read_private_relay_frontend_journal(self.generation.base)!=journal
                                or self.supervisor._ingress is not scheduler
                                or not scheduler.current()):
                            raise ValueError("active generation changed during successor failure")
                        remaining=tls._recover_unpublished_web_successor_locked(
                            self.generation.base,journal,inventory,raw,
                            installed_generation=resource_options.get("installed_generation"))
                        if remaining!=committed_inventory:
                            raise ValueError("successor failure cleanup unconfirmed")
                        self._web_successor=None
                    except BaseException:
                        self.blocked=True
                else:
                    # Preserve explicit ownership on incomplete creation.
                    self.blocked=True
                raise

    def discard_staged_web_successor(self):
        """Discard unpublished replacement only; never retire active ingress."""
        return self._discard_staged_web_successor(cancelled=None)

    def _discard_staged_web_successor(self,*,cancelled):
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            stage=getattr(self,"_web_successor",None)
            if stage is None:
                return False
            if "promotion_lease_id" in stage:
                if (cancelled is None or self._cancelled_web_preparation(cancelled["lease_id"])!=cancelled
                        or stage["promotion_lease_id"]!=cancelled["lease_id"]
                        or stage.get("promotion_intent")!=cancelled.get("promotion_intent")):
                    raise ValueError("durable promotion intent requires paired cancellation")
            elif cancelled is not None:
                raise ValueError("cancelled promotion stage unavailable")
            active=self._web_stage
            scheduler=getattr(self.supervisor,"_ingress",None)
            if (active is None or scheduler is None or scheduler.peer is not active["peer"]
                    or self.generation.web_probe is not None
                    or stage["resources"].transferred):
                raise ValueError("shared web successor cannot be discarded independently")
            before=tls._read_private_relay_frontend_journal(self.generation.base)
            if (before is None or before["schema_version"]!=3 or before["resource_phase"]!="ACTIVE"
                    or before["candidate"]!=self.generation.path.read_bytes()
                    or before["candidate_sha256"]!=stage["prior_sha256"]
                    or before["resource_record"]["digest"]!=active["resources"].record_digest):
                raise ValueError("shared web successor predecessor changed")
            try:
                # The existing resource operation takes the lifecycle lock.
                stage["resources"].discard_unpublished_successor()
                if (tls._read_private_relay_frontend_journal(self.generation.base)!=before
                        or self.generation.path.read_bytes()!=before["candidate"]
                        or self.supervisor._ingress is not scheduler
                        or tls._read_web_resource_inventory(self.generation.base)!=
                            tls._web_active_resource_inventory(before)):
                    raise ValueError("shared web successor discard unconfirmed")
                self._web_successor=None
                return True
            except BaseException:
                self.blocked=True
                raise

    def apply_staged_web_ingress(self,*,capacity=128):
        """Apply one isolated staged candidate, then exclusively hand off.

        Pending publication policy remains authoritative. No installed
        endpoint or public API calls this lifecycle.
        """
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            stage=self._web_stage
            if (self.blocked or stage is None or stage["peer"] is None
                    or getattr(self.supervisor,"_ingress",None) is not None
                    or type(capacity) is not int or not 1<=capacity<=256):
                raise ValueError("shared web stage unavailable")
            resources=stage["resources"]
            plane=self.supervisor._plane
            def current_review():
                current=self.supervisor.shared_control_reviews()
                if tls._relay_frontend_review_digest(current)!=tls._relay_frontend_review_digest(self.reviews):
                    raise ValueError("shared web control review changed")
                return resources.review(plane)
            try:
                web=current_review()
                result=tls.transition_private_relay_frontend(self.generation.base,
                    expected_sha256=self.sha256,previous_reviews=self.reviews,
                    current_reviews=self.reviews,review_current=self.supervisor.shared_control_reviews,
                    reload_exact=self.generation.reload_exact,verify_exact=self.generation.verify_exact,
                    reviewed_web_ingress=web,web_review_current=current_review,web_resources=resources)
                if result["config_sha256"]!=stage["candidate_sha256"]:
                    raise ValueError("shared web generation receipt mismatch")
                self.sha256=result["config_sha256"]
                scheduled=self.start_ingress(stage["peer"],capacity=capacity)
                return {**scheduled,"config_sha256":self.sha256,"web_review_digest":result["web_review_digest"]}
            except BaseException:
                self.blocked=True
                self.retire_ingress()
                # A fully compensated transaction may have removed all
                # resources. Otherwise keep the owner for explicit recovery.
                if (tls._read_web_resource_record(self.generation.base) is None
                        and tls._read_private_relay_frontend_journal(self.generation.base) is None):
                    self._web_stage=None
                    self.supervisor._web_resources=None
                raise

    def _current_certificate_successor_authority(self):
        """Observe the exact detached native stage without selecting it."""
        import frp_frontend as frontend
        stage=getattr(self,"_web_successor",None)
        prior=getattr(self.supervisor,"_ingress",None)
        if (self.blocked or stage is None or stage.get("certificate_successor") is None
                or prior is None or not prior.current() or stage.get("probe") is None):
            raise ValueError("certificate successor native stage unavailable")
        resources=stage["resources"]
        resources.assert_record_current()
        current=frontend.review_web_certificate_lease_set(self.supervisor._plane,self.supervisor._allocator,
            stage["certificate_successor"],leases=[lane["lease"] for lane in self.supervisor._lanes.values()],
            relay_bindings=resources.bindings,control_reviews=self._current_web_control_reviews())
        if (current!=stage["certificate_lease_set"]
                or resources.certificate_lease_set_digest!=current['digest']
                or resources.candidate_sha256!=stage["candidate_sha256"]
                or stage["peer"] is not resources.peer
                or stage["probe"].peer is not resources.peer or stage["probe"].used):
            raise ValueError("certificate successor staged authority changed")
        return {"lease_set":current,"candidate_sha256":stage["candidate_sha256"]}

    def reconcile_staged_web_certificate_successor(self):
        """Retire stale *unpublished* certificate resources, never select material.

        An operational renewal changes the complete consent cohort. A
        replaced/discarded candidate changes its detached review. Neither
        permits replaying consent or discarding the serving generation.
        The caller still has to explicitly authorize and apply a fresh stage.
        """
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock:
            stage=getattr(self,'_web_successor',None)
            if stage is None or stage.get('certificate_successor') is None:
                return None
            with acquire_lifecycle_lock(self.generation.base,timeout=30):
                try:
                    authority=self._current_certificate_successor_authority()
                except (ValueError,tls.McpTlsError):
                    authority=None
                if authority is not None:
                    consents=stage.get('certificate_consents',{})
                    if set(consents)!=set(authority['lease_set']['lease_digests']):
                        return 'CONSENT_PENDING'
                    frontend.assert_web_certificate_successor_consents(authority,consents)
                    return 'AUTHORIZED_NOT_ACTIVE'
            # The exact discard owns its own lifecycle lock and verifies
            # unchanged active journal/config/scheduler before removing only
            # detached resources. It raises on ambiguity and never replays.
            if not self.discard_staged_web_successor():
                raise ValueError('stale certificate successor discard unconfirmed')
            return 'STALE_DISCARDED'

    def reconcile_live_certificate_selection(self):
        """Execute one exact operator-approved selection through existing owner.

        Imports alone confer no selection authority. The persisted request
        is short-lived and bound to the existing native generation; neither
        a stale stage nor a recovered generation can replay its consent.
        """
        import drlink_mcp_tls as tls
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock:
            if self.generation.base==Path("/") and self._port_finalization_blocks_successor():
                return None
            stage=getattr(self,'_web_successor',None)
            if stage is not None:
                state=self.reconcile_staged_web_certificate_successor()
                if (state=='AUTHORIZED_NOT_ACTIVE'
                        and stage['certificate_successor'].get('live_selection') is not None):
                    # The transaction independently rechecks the exact
                    # approved request and all consents under lifecycle lock.
                    try:
                        result=self.apply_staged_web_certificate_successor()
                    except (ValueError,tls.McpTlsError):
                        if self.blocked:
                            raise
                        return 'SELECTION_DEFERRED'
                    return result['state']
                return state
            if (self.blocked or self._web_stage is None
                    or getattr(self,'_web_predecessor',None) is not None
                    or getattr(self.supervisor,'_draining_ingress',None) is not None
                    or self._published_preparation_id() is not None):
                return None
            candidates=[]
            with acquire_lifecycle_lock(self.generation.base,timeout=30):
                for item in tls.remote_service_certificate_status(self.generation.base):
                    pending=item.get('pending_replacement',{})
                    if 'live_selection' not in pending:
                        continue
                    if not tls._live_certificate_selection_is_current(self.generation.base,item['scope_id'],pending):
                        continue
                    candidates.append((item['scope_id'],item['revision'],pending['revision']))
            if not candidates:
                return None
            if len(candidates)!=1:
                raise ValueError('ambiguous live certificate selection requests')
            scope,revision,candidate_revision=candidates[0]
            try:
                self.stage_web_certificate_successor(scope=scope,revision=revision,candidate_revision=candidate_revision)
            except (ValueError,tls.McpTlsError):
                if self.blocked:
                    raise
                return 'SELECTION_DEFERRED'
            return 'CONSENT_PENDING'

    def observe_certificate_successor(self,owner_id,request):
        """Return only the authenticated owner's live proof and opaque candidate."""
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock, acquire_lifecycle_lock(self.generation.base,timeout=30):
            if self.blocked:
                raise ValueError('certificate observation unavailable')
            lease=self.supervisor._observe_public_ingress(owner_id,request)
            if lease is None:
                raise ValueError('certificate observation requires verified public ingress')
            stage=getattr(self,'_web_successor',None)
            if stage is None or stage.get('certificate_successor') is None:
                return lease,None
            try:
                return lease,self._current_certificate_successor_authority()
            except ValueError:
                # Stale candidate is not offered. Status never discards or
                # restages resources, nor interrupts an otherwise live lease.
                return lease,None

    def authorize_staged_web_certificate_successor(self,verifier,headers,raw):
        """Signed consent collection for an explicitly staged candidate; no implicit selection."""
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        from frp_control_locks import acquire_lifecycle_lock
        if not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or verifier.allocator is not self.supervisor._allocator:
            raise ValueError('certificate successor requires exact native verifier')
        with self.supervisor._lock, acquire_lifecycle_lock(self.generation.base,timeout=30):
            def owned(lease_id):
                lane=self.supervisor._lanes.get(lease_id)
                if lane is None or not self.contains(lane['lease']):
                    raise ValueError('certificate successor serving lease unavailable')
                route=next(iter(lane['lease']['scope']['routes'].values()))
                return self.supervisor._verified_public_web_lease(lane,route)
            receipt,reply=frontend.authorize_web_certificate_successor(self.supervisor._plane,
                verifier,headers,raw,review_current=self._current_certificate_successor_authority,
                owned_lease=owned)
            stage=self._web_successor
            consents=stage.setdefault('certificate_consents',{})
            prior=consents.get(receipt['lease_id'])
            if prior is not None and prior!=receipt:
                raise ValueError('certificate successor consent changed')
            consents[receipt['lease_id']]=receipt
            return reply

    def review_staged_web_certificate_consents(self):
        """All-owner consent prerequisite, never activation or new admission."""
        import frp_frontend as frontend
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock, acquire_lifecycle_lock(self.generation.base,timeout=30):
            authority=self._current_certificate_successor_authority()
            return frontend.assert_web_certificate_successor_consents(authority,
                self._web_successor.get('certificate_consents',{}))

    def apply_staged_web_successor(self):
        """Internal same-scope rollover, no new public management operation."""
        return self._apply_staged_web_successor(promotion=False)

    def apply_staged_web_serving_promotion(self):
        """Internal paired promotion; not an installed dispatch operation."""
        return self._apply_staged_web_successor(promotion=True)

    def apply_staged_web_certificate_successor(self):
        """Internal all-owner certificate transaction; not installed dispatch."""
        return self._apply_staged_web_successor(promotion=False,certificate=True)

    def apply_staged_port_finalization_successor(self):
        """Internal native conversion, not an automatic installed dispatch or Port release."""
        return self._apply_staged_web_successor(promotion=False,port_finalization=True)

    def apply_staged_rollback_publication_successor(self):
        """Internal retained-lane native transaction, no permanent Port admission."""
        return self._apply_staged_web_successor(promotion=False,rollback_publication=True)

    def apply_selected_last_route_rollback(self,review_digest):
        """Explicit selected LIVE_LAST_ROUTE owner; never enable the Port.

        Persist exact consent/worker scope before fencing. Reuse the ordinary
        native retirement path, then perform a distinct disabled-row commit.
        A lost reply can resume only the same durable selection; no new grant.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        from frp_control_locks import acquire_lifecycle_lock
        from frp_server_config import load_config
        from drlink_frpc_supervisor import process_start
        from copy import deepcopy
        supervisor=self.supervisor;plane=supervisor._plane;allocator=supervisor._allocator
        with supervisor._lock:
            supervisor._installed_qualification_owner(self)
            if supervisor._qualification_http_port!=80 or plane.conn.in_transaction:
                raise ValueError("last-route rollback requires installed public owner")
            selected=frontend.pending_last_route_publication(plane)
            if selected is None:
                # An exact committed readback is historical, not a second write.
                for sid,hold in frontend._port_rollback_holds(plane).items():
                    old=frontend._rollback_publication_preparation(plane,sid,hold)
                    if old is not None and old["state"]=="SQL_COMMITTED_LAST_ROUTE":
                        if old["review"]["digest"]!=review_digest:
                            raise ValueError("last-route rollback committed selection changed")
                        return {"state":old["state"],"activation":"NOT_ACTIVE","preparation_digest":old["digest"]}
                review=self._current_rollback_publication_consent_review()
                retained=getattr(self,"_rollback_publication_consents",None)
                if (review is None or review["mode"]!="LIVE_LAST_ROUTE" or review["digest"]!=review_digest
                        or retained is None or retained["selection"]["review_digest"]!=review_digest):
                    raise ValueError("last-route rollback exact selection unavailable")
                consents=deepcopy(retained["consents"])
                frontend.assert_rollback_publication_consents(review,consents)
                stage=self._web_stage;scheduler=supervisor._ingress
                if (self.blocked or stage is None or scheduler is None or scheduler.direct
                        or scheduler.peer is not stage["peer"] or not scheduler.current()
                        or self._web_successor is not None or self._web_predecessor is not None
                        or getattr(self,"_retained_web_stages",[]) or supervisor._draining_ingress is not None):
                    raise ValueError("last-route rollback settled serving owner unavailable")
                self.recheck_web_ingress()
                with acquire_lifecycle_lock(self.generation.base,timeout=30),allocator.remote_service_transaction():
                    cfg_path=self.generation.base/"etc/drlink/config.json";cfg=load_config(cfg_path)
                    state=allocator.load_registry()
                    journal=tls._read_private_relay_frontend_journal(self.generation.base)
                    receipt=self.generation.verified_generation
                    hold=frontend._port_rollback_holds(plane).get(review["publication_id"])
                    if hold is None or journal is None or receipt is None:
                        raise ValueError("last-route rollback native selection unavailable")
                    expected=tls._expected_relay_generation(journal["candidate"],self.reviews,journal["current_web_review"])
                    workers=frozenset(self.generation._admission_workers())
                    def current():
                        return (frontend._managed_relay_selected(plane,cfg)
                            and not self.blocked and self._web_stage is stage and supervisor._ingress is scheduler
                            and scheduler.current() and self.generation.verified_generation==receipt
                            and receipt==(journal["candidate_sha256"],workers)
                            and frozenset(self.generation._admission_workers())==workers
                            and self.generation._source_boundary_current(workers,expected)
                            and self.generation.path.read_bytes()==journal["candidate"]
                            and tls._read_private_relay_frontend_journal(self.generation.base)==journal
                            and tls._read_web_resource_inventory(self.generation.base)==tls._web_active_resource_inventory(journal)
                            and journal["resource_record"]["digest"]==stage["resources"].record_digest
                            and load_config(cfg_path)==cfg and allocator.load_registry()==state)
                    if not current():
                        raise ValueError("last-route rollback native selection changed")
                    proof=frontend.observe_rollback_publication_child(plane,review)
                    def writer():
                        if not current():
                            raise ValueError("last-route rollback native selection changed before fence")
                        records,_=frontend._web_relay_leases_locked(plane)
                        if records!={lid:l["lease"] for lid,l in supervisor._lanes.items()}:
                            raise ValueError("last-route rollback local cohort changed")
                        result=frontend._write_last_route_selection(plane,hold,cfg,state,review,consents,proof,journal,workers)
                        # The SQLite fence may invalidate scheduler authority;
                        # independently compare the native identity, not a
                        # now-retired serving check, before commit.
                        if (self.generation.verified_generation!=receipt
                                or frozenset(self.generation._admission_workers())!=workers
                                or self.generation.path.read_bytes()!=journal["candidate"]
                                or tls._read_private_relay_frontend_journal(self.generation.base)!=journal
                                or load_config(cfg_path)!=cfg or allocator.load_registry()!=state):
                            raise ValueError("last-route rollback native identity changed during fence")
                        return result
                    value=plane.operate("select last Web route rollback","Fence selected exact cohort before native retirement",writer)
                    records,_=frontend._web_relay_leases_locked(plane)
                    for lid,lease in records.items():
                        supervisor._lanes[lid]["lease"]=lease
                selected=(hold,value)
            hold,value=selected
            if value["review"]["digest"]!=review_digest:
                raise ValueError("last-route rollback retained selection changed")
            if self._web_stage is not None:
                result=self.retire_web_generation()
                if self._web_stage is not None:
                    return {"state":"LAST_ROUTE_DRAINING","activation":"NOT_ACTIVE",
                            "preparation_digest":value["digest"]}
            # Cold restart may already have independently retired the frontend.
            # Never infer private child teardown from that proof alone.
            with acquire_lifecycle_lock(self.generation.base,timeout=30),allocator.remote_service_transaction():
                selected=frontend.pending_last_route_publication(plane)
                if selected is None or selected[1]["review"]["digest"]!=review_digest:
                    raise ValueError("last-route rollback retained retirement changed")
                hold,value=selected
                if value["state"]!="LAST_ROUTE_COLD_RETIRED":
                    return {"state":value["state"],"activation":"NOT_ACTIVE","preparation_digest":value["digest"]}
                cfg_path=self.generation.base/"etc/drlink/config.json";cfg=load_config(cfg_path)
                state=allocator.load_registry()
                registry=frontend._port_web_migration_registry(plane,cfg)
                mirror=registry.resolve().parent.parent/"registry.json"
                effect=frontend._rollback_effect(plane,value["publication_id"],hold)
                raw=self.generation.render_candidate([])[0]
                identity=frontend._port_cold_frontend_identity(self.generation,raw)
                def current_cold():
                    return (frontend._managed_relay_selected(plane,cfg)
                        and not self.blocked and self._web_stage is None and supervisor._ingress is None
                        and supervisor._draining_ingress is None and not self.reviews
                        and tls._read_private_relay_frontend_journal(self.generation.base) is None
                        and not tls._read_web_resource_inventory(self.generation.base)
                        and self.generation.render_candidate([])[0]==raw
                        and frontend._port_cold_frontend_identity(self.generation,raw)==identity
                        and not any(tls.frontend_worker_live((pid,start)) for pid,start in value["frontend"]["workers"].get(identity["boot_id"],[]))
                        and load_config(cfg_path)==cfg and allocator.load_registry()==state
                        and Path(allocator.registry_file).resolve()==registry.resolve()
                        and not registry.is_symlink() and frontend._read_port_web_migration_registry(registry)==state
                        and (mirror==registry.resolve() or not os.path.lexists(mirror)
                            or not mirror.is_symlink() and mirror.is_file() and frontend._rollback_effect_registry_views(
                                hold,effect,frontend._read_port_web_migration_registry(mirror))[2]=="CANDIDATE"))
                if not current_cold():
                    raise ValueError("last-route rollback current cold proof changed")
                records,_=frontend._web_relay_leases_locked(plane)
                if any("retirement_receipt" not in l or not all(frontend._web_relay_port_unoccupied(p)
                        for p in frontend._web_relay_lease_ports(l)) for l in records.values()):
                    return {"state":"LAST_ROUTE_PRIVATE_RETIREMENT_PENDING","activation":"NOT_ACTIVE",
                            "preparation_digest":value["digest"]}
                def commit():
                    if not current_cold():
                        raise ValueError("last-route rollback cold proof changed before commit")
                    result=frontend._write_last_route_publication(plane,hold,value,cfg,state)
                    if not current_cold():
                        raise ValueError("last-route rollback cold proof changed during commit")
                    return result
                result=plane._mutate("commit last-route rollback","Preserve disabled Port successor and retirement history",commit)
                prepared=result["preparation"]
                if (frontend._rollback_publication_preparation(plane,value["publication_id"],hold)!=prepared
                        or frontend.plan_pending_web_ingress(plane)!=prepared["review"]["successor_plan"]
                        or not current_cold()):
                    raise ValueError("last-route rollback commit readback changed")
                return {"state":prepared["state"],"activation":"NOT_ACTIVE","preparation_digest":prepared["digest"]}

    def _apply_staged_web_successor(self,*,promotion,certificate=False,port_finalization=False,rollback_publication=False):
        import drlink_mcp_tls as tls
        from drlink_control_db import ControlPlaneError
        supervisor=self.supervisor
        with supervisor._lock:
            old=self._web_stage
            stage=getattr(self,"_web_successor",None)
            prior=getattr(supervisor,"_ingress",None)
            reverse_detached=stage is not None and stage.get("rollback_publication_review") is not None
            if reverse_detached!=rollback_publication or rollback_publication and (promotion or certificate or port_finalization):
                raise ValueError("rollback publication requires separate native transaction owner")
            port_detached=stage is not None and stage.get("port_finalization_review") is not None
            if port_detached!=port_finalization or port_finalization and (promotion or certificate):
                raise ValueError("Port finalization requires separate native transaction owner")
            detached=stage is not None and stage.get("certificate_successor") is not None
            if detached!=certificate or certificate and promotion:
                raise ValueError("certificate successor requires separate authority commit")
            if (self.blocked or old is None or stage is None or prior is None
                    or getattr(self,"_web_predecessor",None) is not None
                    or getattr(supervisor,"_draining_ingress",None) is not None
                    or prior.peer is not old["peer"] or prior.direct or not prior.current()
                    or stage.get("probe") is None):
                raise ValueError("shared Web successor unavailable")
            if ("promotion_lease_id" in stage)!=promotion:
                raise ValueError("serving promotion requires paired journal and ledger commit")
            resources=stage["resources"]
            from copy import deepcopy
            previous=deepcopy(self.reviews)
            candidate=deepcopy(stage.get("control_reviews",previous))
            preparation=stage.get("preparation_lease_id",self._published_preparation_id())
            import frp_frontend as frontend
            anchors=stage.get("serving_anchors")
            removing=stage.get("committed_removal")
            if rollback_publication:
                valid=(candidate,anchors)==frontend.rollback_publication_control_projection(
                    stage["rollback_publication_review"],previous,stage["rollback_prior_anchors"])
            elif removing is not None:
                valid=frontend.web_relay_committed_removal_reviews(previous,candidate,
                    previous_anchors=stage.get("prior_serving_anchors"),current_anchors=anchors,
                    selection=removing)
            else:
                valid=frontend.web_relay_control_successor_reviews(previous,candidate,serving_anchors=anchors)
            if not valid:
                raise ValueError("shared Web successor control review changed")
            promotion_options={"serving_anchors":anchors} if anchors is not None else {}
            certificate_owner=None
            port_owner=None
            reverse_owner=None
            if rollback_publication:
                from frp_control_locks import acquire_lifecycle_lock
                with acquire_lifecycle_lock(self.generation.base,timeout=30):
                    retained=getattr(self,"_rollback_publication_consents",None)
                    if (retained is None or retained["selection"]["review_digest"]!=stage["rollback_publication_review"]["digest"]
                            or retained["consents"]!=stage["rollback_publication_consents"]):
                        raise ValueError("rollback publication selected consent changed")
                    reverse_owner=frontend.NativeRollbackPublicationTransition(supervisor._plane,supervisor._allocator,
                        generation=self.generation,resources=resources,predecessor=old["resources"],
                        review=stage["rollback_publication_review"],consents=stage["rollback_publication_consents"],
                        staged_intent=stage["rollback_publication_native_intent"],
                        leases=[lane["lease"] for lane in supervisor._lanes.values()],
                        control_reviews=previous,serving_anchors=stage["rollback_prior_anchors"])
                promotion_options["rollback_publication_owner"]=reverse_owner
            if port_finalization:
                from frp_control_locks import acquire_lifecycle_lock
                with acquire_lifecycle_lock(self.generation.base,timeout=30):
                    port_owner=frontend.NativePortFinalizationTransition(supervisor._plane,supervisor._allocator,
                        generation=self.generation,resources=resources,predecessor=old["resources"],
                        review=stage["port_finalization_review"],consents=stage["port_finalization_consents"],
                        staged_intent=stage["port_finalization_native_intent"],
                        leases=[lane["lease"] for lane in supervisor._lanes.values()],
                        control_reviews=candidate,serving_anchors=anchors)
                promotion_options["port_finalization_owner"]=port_owner
            if certificate:
                from frp_control_locks import acquire_lifecycle_lock
                with acquire_lifecycle_lock(self.generation.base,timeout=30):
                    authority=self._current_certificate_successor_authority()
                    consents=stage.get('certificate_consents',{})
                    frontend.assert_web_certificate_successor_consents(authority,consents)
                    certificate_owner=frontend.NativeWebCertificateTransition(supervisor._plane,supervisor._allocator,
                        generation=self.generation,resources=resources,predecessor=old['resources'],
                        review=stage['certificate_successor'],cohort=authority['lease_set'],consents=consents,
                        leases=[lane['lease'] for lane in supervisor._lanes.values()],
                        control_reviews=candidate,serving_anchors=anchors)
                promotion_options['certificate_owner']=certificate_owner
            if removing is not None:
                promotion_options.update(committed_removal=removing,
                    previous_serving_anchors=stage.get("prior_serving_anchors"),
                    observe_committed_selection=lambda:self._committed_web_selection(
                        removing["material_receipt"]["control_review"]["lease_id"]))
            if promotion:
                new_lane=supervisor._lanes.get(stage["promotion_lease_id"])
                if new_lane is None:
                    raise ValueError("serving promotion candidate unavailable")
                new_lease=new_lane["lease"]
                old_lane=supervisor._lanes.get(new_lease.get("replacement",{}).get("predecessor_lease_id"))
                if (old_lane is None or not new_lane.get("preparation_only",False)
                        or "promotion_commit" in new_lease
                        or stage.get("promotion_intent") is None
                        or new_lease.get("promotion_intent")!=stage["promotion_intent"]
                        or not prior.lease_admission_current(old_lane["lease"]["lease_id"])
                        or prior.owns_lease(new_lease["lease_id"])
                        or not supervisor._authority_current(old_lane)
                        or not self._replacement_native_child_ready(new_lease)):
                    raise ValueError("serving promotion pair changed")
                old_lease=old_lane["lease"]
                def commit():
                    if (supervisor._draining_ingress is not prior or not prior.draining()
                            or not supervisor._authority_current(old_lane)
                            or not self._replacement_native_child_ready(new_lease)):
                        return False
                    # Mark the old lane before SQLite commit so a concurrent
                    # already-pinned socket can switch to drain-only checks.
                    old_lane["draining_only"]=True
                    updated=frontend.commit_web_relay_promotion(supervisor._plane,supervisor._allocator,
                        old_lease,new_lease,generation=self.generation,peer=stage["peer"])
                    new_lane["lease"]=updated
                    new_lane["preparation_only"]=False
                    return True
                promotion_options.update(promotion_pair=(old_lease,new_lease),commit_promotion=commit)
            retiring_options={}
            if "cancelled_preparation_id" in stage:
                retired=self._cancelled_web_preparation(stage["cancelled_preparation_id"])
                retiring_options["retiring_control_review"]=retired["material_receipt"]["control_review"]
            def control_review():
                if rollback_publication:
                    observed=supervisor.shared_control_reviews()
                    if observed!=previous:
                        raise ValueError("rollback publication prior controls changed")
                    self._review_serving_anchors(stage["rollback_prior_anchors"])
                    projected,projected_anchors=frontend.rollback_publication_control_projection(
                        stage["rollback_publication_review"],observed,stage["rollback_prior_anchors"])
                    if projected_anchors!=anchors:
                        raise ValueError("rollback publication control anchors changed")
                    return projected
                if removing is not None:
                    if self._committed_web_selection(removing["material_receipt"]["control_review"]["lease_id"])!=removing:
                        raise ValueError("promoted Web selection changed")
                    return [r for r in supervisor.shared_control_reviews(
                                retiring_predecessor_id=stage["retiring_predecessor_id"])
                            if r["lease_id"]!=stage["retiring_predecessor_id"]]
                if anchors is not None:
                    self._review_serving_anchors(anchors)
                if "cancelled_preparation_id" in stage:
                    self._cancelled_web_preparation(stage["cancelled_preparation_id"])
                    return supervisor.shared_control_reviews()
                if preparation is None:
                    return supervisor.shared_control_reviews()
                return supervisor.shared_control_reviews(preparation_lease_id=preparation)
            def review():
                if control_review()!=candidate:
                    raise ValueError("shared Web successor lease review changed")
                return resources.review(supervisor._plane)
            def fence(receipt):
                # Retain exact predecessor before freezing old accepts.
                self._web_predecessor=old
                supervisor._draining_ingress=prior
                return prior.begin_drain(receipt,old["resources"])
            preflight=review() if port_finalization or rollback_publication else None
            if port_finalization or rollback_publication:
                before=tls._read_private_relay_frontend_journal(self.generation.base)
                before_inventory=tls._read_web_resource_inventory(self.generation.base)
                before_workers=self.generation.verified_generation
                before_lanes={lid:lane["lease"] for lid,lane in supervisor._lanes.items()}
            try:
                result=tls.transition_private_relay_frontend(self.generation.base,
                    expected_sha256=self.sha256,previous_reviews=previous,
                    current_reviews=candidate,review_current=control_review,
                    reload_exact=self.generation.reload_exact,verify_exact=self.generation.verify_exact,
                    reviewed_web_ingress=preflight if port_finalization or rollback_publication else review(),web_review_current=review,web_resources=resources,
                    predecessor_resources=old["resources"],successor_probe=stage["probe"],
                    fence_predecessor=fence,**promotion_options,**retiring_options)
                if (result["config_sha256"]!=stage["candidate_sha256"]
                        or supervisor._draining_ingress is not prior or not prior.draining()):
                    raise ValueError("shared Web successor receipt mismatch")
                if certificate_owner is not None:
                    committed=certificate_owner.committed_leases
                    if (committed is None or set(committed)!=set(supervisor._lanes)
                            or resources.certificate_commit!=certificate_owner.commit_receipt):
                        raise ValueError('certificate generation serving cohort commit unavailable')
                    for lid,value in committed.items():
                        supervisor._lanes[lid]['lease']=value
                if port_owner is not None:
                    committed=port_owner.committed_leases
                    if (committed is None or set(committed)!=set(supervisor._lanes)
                            or resources.port_finalization_commit!=port_owner.commit_receipt
                            or port_owner.hold["state"]!="JOURNAL_CONFIRMED"):
                        raise ValueError("Port finalization serving cohort commit unavailable")
                    for lid,value in committed.items():
                        supervisor._lanes[lid]["lease"]=value
                if reverse_owner is not None:
                    committed=reverse_owner.committed_leases
                    if (committed is None or set(committed)!=set(supervisor._lanes)
                            or resources.rollback_publication_commit!=reverse_owner.commit_receipt
                            or reverse_owner.preparation["state"]!="JOURNAL_CONFIRMED_LIVE"):
                        raise ValueError("rollback publication serving cohort commit unavailable")
                    for lid,value in committed.items():
                        supervisor._lanes[lid]["lease"]=value
                # The old scheduler owns its accepted connections and FDs.
                # Only the new scheduler can admit after the committed ACTIVE.
                self._web_stage=stage
                self._web_successor=None
                self.sha256=result["config_sha256"]
                self.reviews=candidate
                supervisor._web_resources=resources
                supervisor._ingress=None
                scheduled=self.start_ingress(stage["peer"],capacity=prior._capacity)
                return {**scheduled,"config_sha256":self.sha256,
                        "web_review_digest":result["web_review_digest"],"predecessor":"DRAINING"}
            except BaseException as exc:
                if (port_finalization or rollback_publication) and isinstance(exc,(ValueError,OSError,ControlPlaneError,tls.McpTlsError)):
                    # A stale detached review or temporarily unavailable
                    # FRPS observation can fail before any journal write.
                    # Prove that exact boundary; never reset a blocked owner,
                    # discard a durable transition, or infer from error text.
                    try:
                        unchanged=(not self.blocked
                            and self._web_stage is old and self._web_successor is stage
                            and supervisor._ingress is prior
                            and getattr(supervisor,"_draining_ingress",None) is None
                            and getattr(self,"_web_predecessor",None) is None
                            and (port_owner if port_finalization else reverse_owner).commit_receipt is None
                            and not frontend._port_finalization_holds(supervisor._plane)
                            and (not rollback_publication or frontend._rollback_publication_preparation(
                                supervisor._plane,stage["rollback_publication_review"]["publication_id"],
                                frontend._port_rollback_holds(supervisor._plane).get(
                                    stage["rollback_publication_review"]["publication_id"])) is None)
                            and frontend._web_relay_leases_locked(supervisor._plane)[0]==before_lanes
                            and before is not None and before["resource_phase"]=="ACTIVE"
                            and tls._read_private_relay_frontend_journal(self.generation.base)==before
                            and tls._read_web_resource_inventory(self.generation.base)==before_inventory
                            and self.generation.path.read_bytes()==before["candidate"]
                            and self.generation.verified_generation==before_workers
                            and not self.generation.reload_pending
                            and self.generation.web_probe is None
                            and self.generation.verified_web_peer is old["peer"]
                            and prior.current() and not resources.transferred)
                        if unchanged:
                            self.recheck_web_ingress()
                            unchanged=(not self.blocked and prior.current()
                                and tls._read_private_relay_frontend_journal(self.generation.base)==before
                                and self.generation.verified_generation==before_workers)
                    except Exception:
                        unchanged=False
                    if unchanged:
                        raise
                self.blocked=True
                self.retire_ingress()
                raise

    def _detach_drained_web_predecessor(self):
        """Join only the old scheduler; keep its native worker resources."""
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            stage=getattr(self,"_web_predecessor",None)
            scheduler=getattr(self.supervisor,"_draining_ingress",None)
            current=getattr(self.supervisor,"_ingress",None)
            retained=getattr(self,"_retained_web_stages",[])
            if self.blocked or current is None or not current.current():
                raise ValueError("shared Web predecessor ownership unavailable")
            if stage is not None or scheduler is not None:
                if (stage is None or scheduler is None or scheduler.peer is not stage["peer"]
                        or current is scheduler or current._predecessor is not scheduler):
                    raise ValueError("shared Web predecessor ownership unavailable")
                if not scheduler.reaped():
                    return False
                # Durable scheduler drain is not worker absence. Keep the
                # exact resource owner and scheduler proof for later reaping.
                tls.mark_web_predecessor_scheduler_drained(self.generation,stage["resources"])
                retained.append((stage,scheduler))
                self._retained_web_stages=retained
                with current._lock:
                    current._predecessor=None
                self.supervisor._draining_ingress=None
                self._web_predecessor=None
            return True

    def reap_web_predecessor(self):
        """Release retained Web resources only after strict worker absence."""
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            if not self._detach_drained_web_predecessor():
                return False
            retained=getattr(self,"_retained_web_stages",[])
            if not retained:
                return False
            if not all(old.reaped() for _,old in retained):
                raise ValueError("retained Web scheduler teardown changed")
            if not tls.reap_web_generation_predecessor(self.generation,retained[-1][0]["resources"],
                    retained=[item["resources"] for item,_ in retained[:-1]]):
                return False
            if not all(old.paths_absent() for _,old in retained):
                raise ValueError("shared Web predecessor paths remain")
            self._retained_web_stages=[]
            return True

    def _reap_rollback_empty_lanes(self):
        """Retire only the selected empty lane, never the surviving scheduler."""
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        stage=self._web_stage
        lids=stage.get("rollback_retiring_lanes",[])
        if not lids:
            return "RETIRED"
        record=tls._read_private_relay_frontend_journal(self.generation.base)
        scheduler=supervisor._ingress
        if (self.blocked or record is None or record["resource_phase"]!="ACTIVE"
                or record.get("rollback_publication_transition",{}).get("version")!=2
                or record["rollback_publication_commit"]!=stage["resources"].rollback_publication_commit
                or record["candidate"]!=self.generation.path.read_bytes()
                or record["current_reviews"]!=self.reviews or scheduler is None
                or scheduler.peer is not stage["peer"] or not scheduler.current()
                or any(scheduler.owns_lease(lid) for lid in lids)
                or any(r["lease_id"] in lids for r in self.reviews+record["current_web_review"]["routes"])):
            raise ValueError("rollback empty lane successor proof unavailable")
        from drlink_frpc_supervisor import process_start
        predecessors=tls._retained_web_snapshots(record)
        receipts=tls._web_worker_receipts(record)
        boot=tls._native_boot_id()
        def predecessor_absent():
            return (all(p["reaped"] and tls._web_resource_paths_absent(p["resource_record"]) for p in predecessors)
                    and all(r["boot_id"]==boot and not any(tls.frontend_worker_live((pid,start)) for pid,start in r["workers"])
                            for r in receipts)
                    and tls._read_web_resource_inventory(self.generation.base)=={
                        stage["resources"].transaction_id:record["resource_record"]})
        if (getattr(supervisor,"_draining_ingress",None) is not None
                or getattr(self,"_retained_web_stages",[]) or not predecessor_absent()):
            return "DRAINING"
        expected=tls._expected_relay_generation(record["candidate"],self.reviews,record["current_web_review"])
        if not self.generation.verify_exact(expected):
            raise ValueError("rollback empty lane negative SNI proof unavailable")
        for lid in list(lids):
            lane=supervisor._lanes.get(lid)
            if lane is None or lane["lease"]["phase"]!="RETIRING" or lane["lease"]["rollback_publication_authority"]["lane"]["action"]!="RETIRE":
                raise ValueError("rollback empty lane exact local owner missing")
            if "retirement_receipt" not in lane["lease"]:
                if supervisor.stop(lid)["state"]=="DRAINING":
                    return "DRAINING"
                if not supervisor._local_retirement_complete(lane["lease"]):
                    return "DRAINING"
                supervisor.persist_local_retirement(lane["lease"])
            retired=lane["lease"]
            if not self.generation.verify_exact(expected):
                raise ValueError("rollback empty lane final SNI proof unavailable")
            receipt=self.generation.verified_generation
            def absent(value):
                return (value==retired and supervisor._local_retirement_complete(value)
                        and self._web_stage is stage and supervisor._ingress is scheduler
                        and scheduler.current() and not scheduler.owns_lease(lid)
                        and receipt is not None and self.generation.verified_generation==receipt
                        and not self.generation.reload_pending
                        and self.generation.path.read_bytes()==record["candidate"]
                        and tls._read_private_relay_frontend_journal(self.generation.base)==record
                        and predecessor_absent()
                        and frozenset(self.generation._admission_workers())==receipt[1]
                        and self.generation._source_boundary_current(receipt[1],expected))
            if not absent(retired) or not all(frontend._web_relay_port_unoccupied(p)
                                            for p in frontend._web_relay_lease_ports(retired)):
                return "DRAINING"
            try:
                frontend.release_retired_web_relay_lease(supervisor._plane,supervisor._allocator,
                    retired,supervisor_absence=absent)
            except ValueError:
                with supervisor._allocator.registry_lock():
                    records,_=frontend._web_relay_leases_locked(supervisor._plane)
                    unchanged=records.get(lid)==retired
                if unchanged and absent(retired):
                    return "DRAINING"
                raise
            del supervisor._lanes[lid]
            lids.remove(lid)
        return "RETIRED"

    def _port_finalization_blocks_successor(self):
        """Preserve a fenced live predecessor or any unreleased numeric hold.

        Cold recovery before conversion may still build the ordinary reviewed
        FQDN serving generation. That does not replay the old cutover receipt.
        """
        import frp_frontend as frontend
        plane=self.supervisor._plane
        if frontend._port_finalization_holds(plane) or frontend._port_rollback_holds(plane):
            return True
        if getattr(self,"_web_stage",None) is None:
            return False
        return any((frontend._port_web_cutover(plane,sid) or {}).get("state")=="LEGACY_FENCED"
                   for sid in frontend._port_web_migrations(plane))

    def reconcile_live_port_finalization(self):
        """Dispatch only the selected installed owner and exact reviewed consent.

        An incomplete cohort, stale detached candidate or unavailable absence
        is not a reason to revoke a healthy serving generation. Once a native
        transition has become uncertain, however, paired retirement is mandatory.
        A durable numeric hold has priority over all new frontend replacements.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        from frp_server_config import load_config
        from drlink_control_db import ControlPlaneError
        supervisor=self.supervisor
        with supervisor._lock:
            if self.generation.base!=Path("/") or getattr(supervisor,"_qualification_http_port",None)!=80:
                return None
            plane=supervisor._plane
            if frontend._port_rollback_holds(plane):
                return "ROLLBACK_QUARANTINE_PENDING"
            holds=frontend._port_finalization_holds(plane)
            if not holds and not frontend._port_web_migrations(plane):
                return None
            try:
                supervisor._installed_qualification_owner(self)
                if not frontend._managed_relay_selected(plane,load_config(
                        self.generation.base/"etc/drlink/config.json")):
                    return "SELECTION_UNAVAILABLE" if holds else None
            except (ValueError,OSError,ControlPlaneError,tls.McpTlsError):
                return "SELECTION_UNAVAILABLE" if holds else None
            if holds:
                if len(holds)!=1:
                    # Multiple uncertain histories cannot be guessed.
                    return "QUARANTINE_PENDING"
                sid,hold=next(iter(holds.items()))
                if (self.blocked or hold["state"]=="PREPARED"
                        or getattr(self,"_web_successor",None) is not None
                        or getattr(self,"_web_predecessor",None) is not None
                        or getattr(self,"_retained_web_stages",[])
                        or getattr(supervisor,"_draining_ingress",None) is not None):
                    return "QUARANTINE_PENDING"
                cold="cold_retirement" in hold
                if cold:
                    if self._web_stage is not None or supervisor._ingress is not None or supervisor._lanes or self.reviews:
                        return "QUARANTINE_PENDING"
                elif self._web_stage is None or supervisor._ingress is None:
                    return "QUARANTINE_PENDING"
                try:
                    released=self.retire_finalized_port_registry(sid)
                    if (released["state"]!="RELEASED" or released["publication_id"]!=sid
                            or frontend._port_finalization_holds(plane)):
                        raise ValueError("Port retirement release readback unconfirmed")
                except (ValueError,OSError,ControlPlaneError,tls.McpTlsError):
                    if self.blocked:
                        raise
                    return "QUARANTINE_PENDING"
                self._port_finalization_consents=None
                return "RELEASED"
            if (self.blocked or self._web_stage is None or supervisor._ingress is None
                    or getattr(self,"_web_predecessor",None) is not None
                    or getattr(self,"_retained_web_stages",[])
                    or getattr(supervisor,"_draining_ingress",None) is not None):
                return None
            if not self._port_finalization_blocks_successor():
                return None
            stage=getattr(self,"_web_successor",None)
            if stage is not None and stage.get("port_finalization_review") is None:
                # An independent detached candidate must not be applied after
                # a legacy fence; retain it for exact retirement.
                return "FINALIZATION_DEFERRED"
            if stage is None:
                retained=getattr(self,"_port_finalization_consents",None)
                if retained is None:
                    return "CONSENT_PENDING"
                try:
                    review=self._current_port_finalization_review()
                    if review is None or retained["review_digest"]!=review["digest"]:
                        self._port_finalization_consents=None
                        return "FINALIZATION_DEFERRED"
                    if set(retained["consents"])!=set(review["cohort"]):
                        return "CONSENT_PENDING"
                    frontend.assert_port_finalization_consents(review,retained["consents"])
                    self.stage_port_finalization_successor()
                except (ValueError,OSError,ControlPlaneError,tls.McpTlsError):
                    if self.blocked:
                        raise
                    return "FINALIZATION_DEFERRED"
            # Detached data may change (renewal, revoke, config revision).
            # Apply owns the exact native transaction and re-observes FRPS
            # absence. Pre-effect failure may discard only the detached stage.
            try:
                result=self.apply_staged_port_finalization_successor()
                if result["state"]!="SCHEDULED" or result["activation"]!="NOT_ACTIVE":
                    self.blocked=True
                    raise ValueError("Port finalization scheduler handoff unconfirmed")
            except (ValueError,OSError,ControlPlaneError,tls.McpTlsError):
                if self.blocked:
                    raise
                if not self.discard_staged_web_successor():
                    self.blocked=True
                    raise ValueError("Port finalization detached discard unconfirmed")
                return "FINALIZATION_DEFERRED"
            self._port_finalization_consents=None
            return "DRAINING"

    def retire_finalized_port_registry(self,publication_id):
        """Exact installed native owner; independent release proof remains mandatory."""
        import frp_frontend as frontend
        supervisor=self.supervisor
        with supervisor._lock:
            def current(hold):
                stage=self._web_stage
                scheduler=supervisor._ingress
                if "cold_retirement" in hold:
                    records,_=frontend._web_relay_leases_locked(supervisor._plane)
                    return (not self.blocked and stage is None and scheduler is None
                        and not self.reviews and not supervisor._lanes
                        and getattr(self,"_web_successor",None) is None
                        and getattr(self,"_web_predecessor",None) is None
                        and not getattr(self,"_retained_web_stages",[])
                        and getattr(supervisor,"_draining_ingress",None) is None
                        and all(l["phase"]=="RETIRING" for l in records.values()))
                if (self.blocked or stage is None or scheduler is None or scheduler.direct
                        or scheduler.peer is not stage["peer"] or not scheduler.current()
                        or getattr(self,"_web_successor",None) is not None
                        or getattr(self,"_web_predecessor",None) is not None
                        or getattr(self,"_retained_web_stages",[])
                        or getattr(supervisor,"_draining_ingress",None) is not None
                        or stage["resources"].plan["digest"]!=hold["plan_digest"]):
                    return False
                records,_=frontend._web_relay_leases_locked(supervisor._plane)
                return (bool(records) and set(records)==set(supervisor._lanes)
                    and all(records[lid]==lane["lease"] and supervisor._authority_current(lane)
                        and scheduler.lease_admission_current(lid)
                        and lane["lease"].get("port_finalization_authority",{}).get("state")=="COMMITTED"
                        for lid,lane in supervisor._lanes.items()))
            owner=frontend.NativePortRegistryRetirement(supervisor._plane,supervisor._allocator,
                self.generation,current=current)
            return owner.run(publication_id)

    def _current_port_finalization_review(self):
        """Live owner review, with no staged native or durable effect."""
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        stage=self._web_stage
        scheduler=supervisor._ingress
        if (self.blocked or stage is None or scheduler is None or scheduler.direct
                or scheduler.peer is not stage["peer"] or not scheduler.current()
                or getattr(self,"_web_successor",None) is not None
                or getattr(self,"_web_predecessor",None) is not None
                or getattr(self,"_retained_web_stages",[])
                or getattr(supervisor,"_draining_ingress",None) is not None):
            return None
        plane=supervisor._plane
        migrations=frontend._port_web_migrations(plane)
        if len(migrations)!=1:
            return None
        sid=next(iter(migrations))
        if frontend._read_port_web_operation(plane,frontend._PORT_WEB_SERVER_ABSENCE_PREFIX,sid) is None:
            return None
        self.recheck_web_ingress()
        if self.blocked or self._web_stage is not stage or supervisor._ingress is not scheduler:
            return None
        review=frontend.review_port_web_finalization(plane,sid)
        if set(review["cohort"])!=set(supervisor._lanes):
            return None
        for lid,lane in supervisor._lanes.items():
            if (not supervisor._authority_current(lane)
                    or not scheduler.lease_admission_current(lid)
                    or frontend._port_finalization_lease_identity(lane["lease"])!=review["cohort"][lid]):
                return None
        journal=tls._read_private_relay_frontend_journal(self.generation.base)
        receipt=self.generation.verified_generation
        if (journal is None or receipt is None or self.generation.reload_pending
                or journal.get("resource_phase")!="ACTIVE"
                or journal["resource_record"]["digest"]!=stage["resources"].record_digest
                or journal["candidate_sha256"]!=receipt[0]
                or self.generation.path.read_bytes()!=journal["candidate"]
                or frozenset(self.generation._admission_workers())!=receipt[1]
                or self.generation.verified_web_review!=journal["current_web_review"]
                or journal["current_web_review"]["plan_digest"]!=review["prior_plan"]["digest"]
                or not scheduler.current() or not self.generation._source_boundary_current(
                    receipt[1],tls._expected_relay_generation(journal["candidate"],self.reviews,journal["current_web_review"]))):
            return None
        return review

    def port_finalization_request(self,verifier,headers,raw,*,authorize):
        """Collect exact all-owner consent; never promote or release here."""
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        from frp_control_locks import acquire_lifecycle_lock
        if not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or verifier.allocator is not self.supervisor._allocator:
            raise ValueError("Port finalization requires exact native verifier")
        with self.supervisor._lock,acquire_lifecycle_lock(self.generation.base,timeout=30):
            def observe(owner,request):
                lease=self.supervisor._observe_public_ingress(owner,request)
                if lease is None:
                    raise ValueError("Port finalization requires verified public ingress")
                try:
                    review=self._current_port_finalization_review()
                except (ValueError,OSError,KeyError,TypeError):
                    review=None
                return lease,review
            receipt,reply=frontend.authenticated_port_finalization(self.supervisor._plane,verifier,headers,raw,
                authorize=authorize,observe=observe)
            if receipt is not None:
                review=self._current_port_finalization_review()
                candidate=frontend.port_finalization_candidate(review)
                if any(receipt[k]!=v for k,v in candidate.items()):
                    raise ValueError("Port finalization candidate changed before retention")
                key=candidate["finalization_review_digest"]
                prior=getattr(self,"_port_finalization_consents",None)
                if prior is None or prior["review_digest"]!=key:
                    prior={"review_digest":key,"consents":{}}
                    self._port_finalization_consents=prior
                old=prior["consents"].get(receipt["lease_id"])
                if old is not None and old!=receipt:
                    raise ValueError("Port finalization consent changed")
                prior["consents"][receipt["lease_id"]]=receipt
            return reply

    def review_port_finalization_consents(self):
        """Exact live complete authorization for a later native transaction."""
        import frp_frontend as frontend
        from frp_control_locks import acquire_lifecycle_lock
        with self.supervisor._lock,acquire_lifecycle_lock(self.generation.base,timeout=30):
            review=self._current_port_finalization_review()
            if review is None:
                raise ValueError("Port finalization review unavailable")
            retained=getattr(self,"_port_finalization_consents",None)
            if retained is None or retained["review_digest"]!=review["digest"]:
                raise ValueError("Port finalization consent cohort unavailable")
            return frontend.assert_port_finalization_consents(review,retained["consents"])

    def select_rollback_publication_consents(self,*,stage_digest,grant_digest):
        """Explicit internal selection. A plain publication review never arms consent."""
        import frp_frontend as frontend
        with self.supervisor._lock:
            review=self.reconcile_port_rollback_readiness(stage_digest=stage_digest,publication_grant=grant_digest)
            candidate=frontend.rollback_publication_candidate(review)
            selection={"stage_digest":stage_digest,"grant_digest":grant_digest,
                "review_digest":candidate["rollback_review_digest"]}
            prior=getattr(self,"_rollback_publication_consents",None)
            if prior is None or prior["selection"]!=selection:
                self._rollback_publication_consents={"selection":selection,"consents":{}}
            return candidate

    def _current_rollback_publication_consent_review(self):
        import frp_frontend as frontend
        retained=getattr(self,"_rollback_publication_consents",None)
        if retained is None:
            return None
        selection=retained["selection"]
        review=self.reconcile_port_rollback_readiness(stage_digest=selection["stage_digest"],
            publication_grant=selection["grant_digest"])
        try:
            candidate=frontend.rollback_publication_candidate(review)
        except (ValueError,KeyError,TypeError):
            return None
        # Never silently refresh an explicitly selected generation. Fresh
        # adoption, a changed lease, or changed plan requires reselection.
        if candidate["rollback_review_digest"]!=selection["review_digest"]:
            return None
        return review

    def rollback_publication_request(self,verifier,headers,raw,*,authorize):
        """Collect only live, exactly selected all-owner receipts; no cutover."""
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        supervisor=self.supervisor
        if not isinstance(verifier,mgmt.AllocatorMgmtVerifier) or verifier.allocator is not supervisor._allocator:
            raise ValueError("Port rollback requires exact native verifier")
        # The review acquires its own lifecycle/allocator transaction.
        # Do not acquire the lifecycle lock a second time around it.
        with supervisor._lock:
            def observe(owner,request):
                lease=supervisor._observe_public_ingress(owner,request)
                if lease is None:
                    raise ValueError("Port rollback requires verified public ingress")
                return lease,self._current_rollback_publication_consent_review()
            receipt,reply=frontend.authenticated_rollback_publication(supervisor._plane,
                verifier,headers,raw,authorize=authorize,observe=observe)
            if receipt is not None:
                review=self._current_rollback_publication_consent_review()
                candidate=frontend.rollback_publication_candidate(review)
                if any(receipt[k]!=v for k,v in candidate.items()):
                    raise ValueError("Port rollback candidate changed before retention")
                retained=self._rollback_publication_consents["consents"]
                lid=receipt["lease_id"]
                if lid in retained and retained[lid]!=receipt:
                    raise ValueError("Port rollback consent changed")
                retained[lid]=receipt
            return reply

    def review_rollback_publication_consents(self):
        """Re-observe the exact complete cohort for a later native transaction."""
        import frp_frontend as frontend
        with self.supervisor._lock:
            review=self._current_rollback_publication_consent_review()
            if review is None:
                raise ValueError("Port rollback consent review unavailable")
            return frontend.assert_rollback_publication_consents(review,
                self._rollback_publication_consents["consents"])

    def reconcile_port_rollback_readiness(self,*,reserve_digest=None,abort_digest=None,stage_digest=None,
            registration_stage=None,observe_grant=None,apply_grant=None,reverse_grant=None,adopt_grant=None,
            recover_digest=None,recover_epoch=None,publication_grant=None,publication_commit=None,
            publication_recover=None,publication_epoch=None,select_restart=False,restart_registration=None,
            observe_restart=None,retire_restart=None,continue_restart=None,previous_restart_lease=None,
            revoke_restart=None,serve_restart=None,withdraw_restart_serving=None,automatic_withdrawal=False,recovery_withdrawal=None,
            observe_restart_serving=None):
        """Selected native owner; reserve/abort only on exact internal dispatch.

        Ordinary reconciliation never reserves from a review or observation.
        The compensating transaction coordinator supplies the exact digest.
        """
        choices=[d for d in (reserve_digest,abort_digest,stage_digest,recover_digest) if d is not None]
        operations=[d for d in (registration_stage,observe_grant,apply_grant,reverse_grant,adopt_grant,
            publication_grant,publication_recover) if d is not None]
        if (len(choices)>1 or len(operations)>1 or (operations and stage_digest is None)
                or (recover_digest is None)!=(recover_epoch is None)
                or publication_commit is not None and publication_grant is None
                or (publication_recover is None)!=(publication_epoch is None)
                or type(select_restart) is not bool or select_restart and publication_recover is None
                or restart_registration is not None and (not select_restart or not isinstance(restart_registration,str)
                    or not re.fullmatch(r"[0-9a-f]{64}",restart_registration))
                or retire_restart is not None and (not select_restart or restart_registration is not None
                    or not isinstance(retire_restart,str) or not re.fullmatch(r"[0-9a-f]{64}",retire_restart))
                or len([x for x in (revoke_restart,continue_restart,observe_restart,
                    serve_restart,withdraw_restart_serving,observe_restart_serving) if x is not None])>1
                or any(x is not None and (select_restart or publication_recover is None
                    or not isinstance(x,str) or not re.fullmatch(r"[0-9a-f]{64}",x))
                    for x in (serve_restart,withdraw_restart_serving,observe_restart_serving))
                or revoke_restart is not None and (select_restart or observe_restart is not None
                    or continue_restart is not None or publication_recover is None
                    or not isinstance(revoke_restart,str) or not re.fullmatch(r"[0-9a-f]{64}",revoke_restart))
                or continue_restart is not None and (select_restart or observe_restart is not None or publication_recover is None
                    or not isinstance(continue_restart,str) or not re.fullmatch(r"[0-9a-f]{64}",continue_restart))
                or previous_restart_lease is not None and (continue_restart is None
                    or not isinstance(previous_restart_lease,str) or not re.fullmatch(r"[0-9a-f]{64}",previous_restart_lease))
                or observe_restart is not None and (select_restart or publication_recover is None
                    or not isinstance(observe_restart,str) or not re.fullmatch(r"[0-9a-f]{64}",observe_restart))):
            raise ValueError("Port rollback reservation, abort and staging are exclusive")
        dispatch_digest=choices[0] if choices else None
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        from drlink_control_db import ControlPlaneError
        from frp_server_config import load_config
        supervisor=self.supervisor
        with supervisor._lock:
            if self.generation.base!=Path("/") or getattr(supervisor,"_qualification_http_port",None)!=80:
                return None
            plane=supervisor._plane
            try:
                holds=frontend._port_rollback_holds(plane)
                if recover_digest is not None or abort_digest is not None:
                    history=frontend.interrupted_rollback_withdrawal_history(plane,recover_digest or abort_digest)
                    if history is not None:
                        supervisor._installed_qualification_owner(self)
                        intent=history["hold"]["request"]["intent"]
                        if recover_digest is not None and history["final_epoch"]!=recover_epoch:
                            raise ValueError("interrupted rollback historical recovery selection changed")
                        return {"state":"INTERRUPTED_WITHDRAWN","activation":"NOT_ACTIVE",
                            "publication_id":intent["publication_id"],"intent_digest":intent["digest"],
                            "history_digest":history["digest"]}
                if publication_commit is not None:
                    supervisor._installed_qualification_owner(self)
                    # Existing explicit selection path: the stage/registration
                    # and review digests are correlation, not new credentials.
                    selected=[(sid,h) for sid,h in holds.items()
                        if h["request"]["intent"]["digest"]==stage_digest]
                    if len(selected)!=1:
                        raise ValueError("rollback publication exact retained hold unavailable")
                    sid,hold=selected[0]
                    record=frontend._port_rollback_generation(plane,sid,hold)
                    if record is None or record.get("grant",{}).get("digest")!=publication_grant:
                        raise ValueError("rollback publication selected grant changed")
                    prepared=frontend._rollback_publication_preparation(plane,sid,hold)
                    if prepared is not None:
                        if prepared["review"]["digest"]!=publication_commit:
                            raise ValueError("rollback publication retained selection changed")
                        if prepared["state"] in frontend._LAST_ROUTE_STATES:
                            return self.apply_selected_last_route_rollback(publication_commit)
                        if prepared["state"] in ("SQL_PREPARED_LIVE","JOURNAL_CONFIRMED_LIVE"):
                            # No repeat of a native or SQL effect on lost reply.
                            return {"state":prepared["state"],"activation":"NOT_ACTIVE",
                                "preparation_digest":prepared["digest"]}
                    elif self._web_stage is not None:
                        retained=getattr(self,"_rollback_publication_consents",None)
                        if (retained is None or retained["selection"]!={"stage_digest":stage_digest,
                                "grant_digest":publication_grant,"review_digest":publication_commit}):
                            raise ValueError("rollback publication exact native selection unavailable")
                        staged=getattr(self,"_web_successor",None)
                        if staged is not None:
                            review=staged.get("rollback_publication_review")
                            if (review is None or review["digest"]!=publication_commit
                                    or staged["rollback_publication_consents"]!=retained["consents"]):
                                raise ValueError("rollback publication detached owner changed")
                        else:
                            review=self._current_rollback_publication_consent_review()
                        if review is None or review["digest"]!=publication_commit:
                            raise ValueError("rollback publication exact review changed")
                        frontend.assert_rollback_publication_consents(review,retained["consents"])
                        if review["mode"]=="LIVE_LAST_ROUTE":
                            if staged is not None:
                                raise ValueError("last-route rollback cannot reuse detached successor")
                            return self.apply_selected_last_route_rollback(publication_commit)
                        if review["mode"]!="LIVE":
                            raise ValueError("rollback publication selected mode changed")
                        if staged is None:
                            self.stage_rollback_publication_successor()
                        result=self.apply_staged_rollback_publication_successor()
                        return {**result,"state":"JOURNAL_CONFIRMED_LIVE","activation":"NOT_ACTIVE"}
                if holds and dispatch_digest is None:
                    # Ordinary reconcile may renew only a previously selected
                    # and acknowledged continuation. Re-enter the exact
                    # native-owner dispatch, never select a new registration.
                    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()
                    renewals=[];withdrawals=[];recoveries=[];reselections=[];exhausted=[]
                    if epoch is not None and self._web_stage is None:
                        for sid,hold in holds.items():
                            prepared=frontend._rollback_publication_preparation(plane,sid,hold)
                            if prepared is None:
                                continue
                            value=frontend._rollback_restart_record(plane,sid,hold,prepared)
                            withdrawal=frontend.restart_serving_withdrawal_selection(value,epoch[0])
                            if withdrawal is not None:
                                withdrawals.append((hold,prepared,withdrawal))
                                continue
                            selection=frontend.restart_continuation_reconcile_selection(value,epoch[0])
                            if selection is not None:
                                renewals.append((hold,prepared,selection))
                            try:
                                attempts=frontend._restart_history_for_publication(plane,sid,hold,prepared)
                            except Exception:
                                # Unreadable history never blocks withdrawals or renewals; it only
                                # disables the unattended recovery and reselection below.
                                attempts=None
                            recovery_selection=frontend.restart_suspended_recovery_selection(value,epoch[0])
                            if recovery_selection is not None and attempts is not None:
                                if frontend.restart_auto_recovery_allowed(value,attempts):
                                    recoveries.append((sid,prepared["digest"],recovery_selection))
                                else:
                                    exhausted.append(sid)
                            reselection=(frontend.restart_serving_reselection_selection(value,attempts,epoch[0])
                                if attempts is not None else None)
                            if reselection is not None:
                                reselections.append((sid,prepared["digest"],reselection))
                    if len(withdrawals)==1:
                        selected,prepared,withdrawal=withdrawals[0]
                        result=self.reconcile_port_rollback_readiness(
                            stage_digest=selected["request"]["intent"]["digest"],
                            publication_recover=prepared["digest"],publication_epoch=epoch[0],
                            withdraw_restart_serving=withdrawal,automatic_withdrawal=True)
                        if isinstance(result,dict) and result.get("state")=="RESTART_SERVING_WITHDRAWN":
                            return result
                        return {"state":"ROLLBACK_RESTART_SERVING_WITHDRAWAL_DEFERRED","activation":"NOT_ACTIVE"}
                    if len(renewals)==1 and not withdrawals:
                        selected,prepared,selection=renewals[0]
                        result=self.reconcile_port_rollback_readiness(
                            stage_digest=selected["request"]["intent"]["digest"],
                            publication_recover=prepared["digest"],publication_epoch=epoch[0],
                            continue_restart=selection["grant_digest"],
                            previous_restart_lease=selection["previous_lease"])
                        if isinstance(result,dict) and "lease" in result:
                            return {"state":"ROLLBACK_RESTART_CONTINUATION_RENEWED","activation":"NOT_ACTIVE",
                                "lease_digest":result["lease"]["digest"]}
                        return {"state":"ROLLBACK_RESTART_CONTINUATION_DEFERRED","activation":"NOT_ACTIVE"}
                    if len(recoveries)==1 and not withdrawals and not renewals:
                        sid,preparation,selection=recoveries[0]
                        # A safety-suspended selected service may receive one
                        # fresh challenge only after the previous request and
                        # continuation have expired and the cold native owner
                        # has just proved the old child/listener absent. The
                        # successor carries no old Grant or proof; the Agent
                        # must acknowledge this new request before a distinct
                        # bounded registration Grant can be issued. Operator
                        # stops are excluded by restart_suspended_recovery_selection.
                        result=self.reconcile_port_rollback_readiness(
                            stage_digest=holds[sid]["request"]["intent"]["digest"],
                            publication_recover=preparation,publication_epoch=epoch[0],
                            select_restart=True,retire_restart=selection["request_digest"],
                            recovery_withdrawal=selection["withdrawal_digest"])
                        if isinstance(result,dict) and result.get("state")=="RESTART_REVIEW_SELECTED":
                            return {"state":"ROLLBACK_RESTART_FRESH_REVIEW_SELECTED",
                                "activation":"NOT_ACTIVE","publication_id":sid,
                                "preparation_digest":preparation,
                                "request_digest":result.get("request",{}).get("digest")}
                        return {"state":"ROLLBACK_RESTART_FRESH_REVIEW_DEFERRED",
                            "activation":"NOT_ACTIVE","publication_id":sid,
                            "preparation_digest":preparation}
                    if len(reselections)==1 and not withdrawals and not renewals and not recoveries:
                        # Desired serving survived a safety suspension. Once the fresh
                        # child is acknowledged, restore it through the same exact
                        # native-owner selection an operator would use.
                        sid,preparation,reselection=reselections[0]
                        result=self.reconcile_port_rollback_readiness(
                            stage_digest=holds[sid]["request"]["intent"]["digest"],
                            publication_recover=preparation,publication_epoch=epoch[0],
                            serve_restart=reselection["lease_digest"])
                        if isinstance(result,dict) and result.get("state")=="RESTART_SERVING_SELECTED":
                            return {"state":"ROLLBACK_RESTART_SERVING_RESELECTED","activation":"NOT_ACTIVE",
                                "publication_id":sid,"selection_digest":result["selection"]["digest"]}
                        return {"state":"ROLLBACK_RESTART_SERVING_RESELECTION_DEFERRED",
                            "activation":"NOT_ACTIVE","publication_id":sid}
                    if len(exhausted)==1 and not withdrawals and not renewals and not recoveries:
                        return {"state":"ROLLBACK_RESTART_AUTO_RECOVERY_EXHAUSTED","activation":"NOT_ACTIVE",
                            "publication_id":exhausted[0]}
                    sid,hold=next(iter(holds.items()))
                    prepared=frontend._rollback_publication_preparation(plane,sid,hold)
                    recovery=frontend._rollback_publication_recovery(plane,sid,hold)
                    pending=frontend._interrupted_rollback_withdrawal(plane,sid,hold)
                    if pending is not None:
                        return {"state":"ROLLBACK_INTERRUPTED_WITHDRAWING","activation":"NOT_ACTIVE",
                            "history_digest":pending["digest"]}
                    if recovery is not None:
                        return {"state":"ROLLBACK_FRONTEND_"+recovery["state"],"activation":"NOT_ACTIVE",
                            "retirement_digest":recovery["digest"],
                            "preparation_digest":prepared["digest"] if prepared else None}
                    if prepared is not None:
                        return {"state":"ROLLBACK_PUBLICATION_"+prepared["state"],"activation":"NOT_ACTIVE",
                            "preparation_digest":prepared["digest"]}
                    generation=frontend._port_rollback_generation(plane,sid,hold)
                    effect=frontend._rollback_effect(plane,sid,hold)
                    if effect is not None:
                        adoption=frontend._rollback_adoption(plane,sid,hold,effect)
                        if adoption is not None:
                            lease=adoption["lease"]
                            status=("EXPIRED" if int(time.time())>=lease["expires_at"] else
                                "OBSERVED" if adoption["receipt"] is not None else "PENDING")
                            return {"state":"ROLLBACK_ADOPTION_"+status,"activation":"NOT_ACTIVE"}
                        return {"state":"ROLLBACK_EFFECT_"+effect["state"],"activation":"NOT_ACTIVE"}
                    if generation is not None and hold["state"]=="RESERVED":
                        stage_record=generation["stage"]
                        status=("REGISTRATION_ARMED" if "grant" in generation
                            and generation["grant"]["issued_at"]<=int(time.time())<generation["grant"]["expires_at"]
                            else "REGISTRATION_EXPIRED" if "grant" in generation
                            else "EXPIRED" if not stage_record["issued_at"]<=int(time.time())<stage_record["expires_at"]
                            else "STAGED" if generation["ack"] is not None else "PENDING")
                        return {"state":"ROLLBACK_GENERATION_"+status,"activation":"NOT_ACTIVE"}
                    return {"state":"ROLLBACK_RESERVATION_"+hold["state"],"activation":"NOT_ACTIVE"}
                active=[]
                for key,value in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?",
                        (frontend._PORT_WEB_ROLLBACK_PREFIX+"*",)):
                    sid=key[len(frontend._PORT_WEB_ROLLBACK_PREFIX):]
                    record=frontend._validate_port_rollback_record(json.loads(value,
                        object_pairs_hook=frontend._unique_json),sid)
                    if (record["intent"]["issued_at"]<=int(time.time())<record["intent"]["expires_at"]
                            or (sid in holds and record["intent"]["digest"]==dispatch_digest)):
                        if dispatch_digest is None or record["intent"]["digest"]==dispatch_digest:
                            active.append(record)
                if not active:
                    return None
                if len(active)!=1:
                    return {"state":"ROLLBACK_DEFERRED","activation":"NOT_ACTIVE"}
                record=active[0]
                if abort_digest is not None and record["intent"]["publication_id"] not in holds:
                    raise ValueError("Port rollback abort requires retained reservation")
                supervisor._installed_qualification_owner(self)
                if (self.blocked or not frontend._managed_relay_selected(plane,load_config(
                        self.generation.base/"etc/drlink/config.json"))
                        or getattr(self,"_web_successor",None) is not None
                        or getattr(self,"_web_predecessor",None) is not None
                        or getattr(self,"_retained_web_stages",[])
                        or getattr(supervisor,"_draining_ingress",None) is not None):
                    raise ValueError("Port rollback native owner unsettled")
                stage=self._web_stage
                scheduler=supervisor._ingress
                if recover_digest is not None and stage is not None:
                    raise ValueError("Port rollback epoch recovery requires cold native authority")
                if stage is None:
                    if ((record["intent"]["phase"]!="RELEASED" and abort_digest is None and recover_digest is None
                            and publication_recover is None)
                            or scheduler is not None or supervisor._lanes or self.reviews
                            or tls._read_private_relay_frontend_journal(self.generation.base) is not None
                            or tls._read_web_resource_inventory(self.generation.base)
                            or frontend._web_relay_leases_locked(plane)[0]):
                        raise ValueError("Port rollback cold authority unavailable")
                    raw=self.generation.render_candidate([])[0]
                    identity=frontend._port_cold_frontend_identity(self.generation,raw)
                    def current(item):
                        return (item==record and not self.blocked and self._web_stage is None
                            and supervisor._ingress is None and not supervisor._lanes and not self.reviews
                            and tls._read_private_relay_frontend_journal(self.generation.base) is None
                            and not tls._read_web_resource_inventory(self.generation.base)
                            and not frontend._web_relay_leases_locked(plane)[0]
                            and frontend._port_cold_frontend_identity(self.generation,raw)==identity)
                else:
                    if scheduler is None or scheduler.direct or stage["peer"] is not scheduler.peer:
                        raise ValueError("Port rollback serving owner unavailable")
                    journal=tls._read_private_relay_frontend_journal(self.generation.base)
                    receipt=self.generation.verified_generation
                    plan_digest=(frontend.plan_pending_web_ingress(plane)["digest"] if abort_digest is not None or reverse_grant is not None
                                 else record["review"]["plan_digest"])
                    if (journal is None or receipt is None or journal.get("resource_phase")!="ACTIVE"
                            or journal["current_web_review"]["plan_digest"]!=plan_digest
                            or journal["resource_record"]["digest"]!=stage["resources"].record_digest
                            or journal["candidate_sha256"]!=receipt[0]
                            or set(supervisor._lanes)!={r["lease_id"] for r in journal["current_web_review"]["routes"]}):
                        raise ValueError("Port rollback serving plan changed")
                    expected=tls._expected_relay_generation(journal["candidate"],self.reviews,
                        journal["current_web_review"])
                    lanes=dict(supervisor._lanes)
                    def current(item):
                        records,_=frontend._web_relay_leases_locked(plane)
                        return (item==record and not self.blocked and self._web_stage is stage
                            and supervisor._ingress is scheduler and scheduler.current()
                            and scheduler._thread.is_alive() and supervisor._lanes==lanes
                            and set(records)==set(lanes)
                            and all(records[lid]==lane["lease"]
                                and frontend.web_relay_effective_plan_digest(records[lid])==plan_digest
                                and scheduler.lease_admission_current(lid)
                                and not lane["stopping"].is_set() and not lane["fence"].retired
                                and lane["process"].poll() is None for lid,lane in lanes.items())
                            and self.generation.verified_generation==receipt
                            and self.generation.verified_web_review==journal["current_web_review"]
                            and self.reviews==journal["current_reviews"]
                            and journal["resource_record"]["boot_id"]==tls._native_boot_id()
                            and tls._read_web_resource_inventory(self.generation.base)==tls._web_active_resource_inventory(journal)
                            and not self.generation.reload_pending
                            and frozenset(self.generation._admission_workers())==receipt[1]
                            and self.generation._source_boundary_current(receipt[1],expected)
                            and self.generation.path.read_bytes()==journal["candidate"]
                            and tls._read_private_relay_frontend_journal(self.generation.base)==journal)
                if dispatch_digest is not None:
                    owner=frontend.NativePortRollbackReservation(plane,supervisor._allocator,
                        self.generation,current=current)
                    if recover_digest is not None or abort_digest is not None:
                        sid=record["intent"]["publication_id"]
                        hold=holds.get(sid)
                        recovery=frontend._rollback_publication_recovery(plane,sid,hold)
                        pending=frontend._interrupted_rollback_withdrawal(plane,sid,hold)
                        if recovery is not None or pending is not None:
                            if stage is not None:
                                raise ValueError("interrupted rollback withdrawal requires cold owner")
                            epoch=recover_epoch if recover_digest is not None else record["intent"]["server_epoch"]
                            return owner.withdraw_interrupted_frontend(sid,recover_digest or abort_digest,epoch)
                        if recover_digest is not None:
                            return owner.recover_stale_epoch(sid,recover_digest,recover_epoch)
                        return owner.abort(sid,abort_digest)
                    if publication_recover is not None:
                        if stage is not None:
                            raise ValueError("rollback committed recovery requires cold native owner")
                        if serve_restart is not None:
                            return owner.select_committed_restart_serving(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,serve_restart)
                        if withdraw_restart_serving is not None:
                            return owner.withdraw_committed_restart_serving(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,withdraw_restart_serving,automatic=automatic_withdrawal)
                        if revoke_restart is not None:
                            return owner.revoke_committed_restart_continuation(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,revoke_restart)
                        if continue_restart is not None:
                            return owner.observe_committed_restart(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,continue_restart,retain_child=True,
                                previous_lease=previous_restart_lease)
                        if observe_restart_serving is not None:
                            return owner.observe_committed_restart(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,observe_restart_serving,serving_status=True)
                        if observe_restart is not None:
                            return owner.observe_committed_restart(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,observe_restart)
                        if select_restart:
                            return owner.select_committed_cold_restart(record["intent"]["publication_id"],
                                publication_recover,publication_epoch,registration_request=restart_registration,
                                retire_request=retire_restart,**({"recovery_withdrawal":recovery_withdrawal}
                                    if recovery_withdrawal is not None else {}))
                        return owner.review_committed_cold_recovery(record["intent"]["publication_id"],
                            publication_recover,publication_epoch)
                    if publication_grant is not None:
                        if publication_commit is not None:
                            if stage is not None:
                                raise ValueError("rollback cold commit cannot replace live Web cohort")
                            return owner.commit_cold_publication(record["intent"]["publication_id"],stage_digest,
                                publication_grant,publication_commit)
                        return owner.review_publication_successor(record["intent"]["publication_id"],stage_digest,publication_grant)
                    if adopt_grant is not None:
                        return owner.adopt_existing_child(record["intent"]["publication_id"],stage_digest,adopt_grant)
                    if apply_grant is not None or reverse_grant is not None:
                        return owner.reconcile_generation_registry(record["intent"]["publication_id"],stage_digest,
                            reverse_grant if reverse_grant is not None else apply_grant,reverse=reverse_grant is not None)
                    if observe_grant is not None:
                        return owner.observe_registration(record["intent"]["publication_id"],stage_digest,observe_grant)
                    if stage_digest is not None:
                        staged=owner.stage_generation(record["intent"]["publication_id"],stage_digest,
                            registration_stage=registration_stage)
                        result={"state":"ROLLBACK_GENERATION_"+("REGISTRATION_ARMED" if "grant" in staged
                            else "STAGED" if staged["ack"] is not None else "PENDING"),
                            "activation":"NOT_ACTIVE","stage_digest":staged["stage"]["digest"]}
                        if "grant" in staged:
                            result["grant_digest"]=staged["grant"]["digest"]
                        return result
                    hold=owner.run(record["intent"]["publication_id"],reserve_digest)
                    return {"state":"ROLLBACK_RESERVATION_"+hold["state"],"activation":"NOT_ACTIVE",
                        "reservation_digest":hold["digest"]}
                return frontend.review_port_rollback_readiness(plane,record["intent"]["publication_id"],
                    native_current=current)
            except (ValueError,OSError,ControlPlaneError,KeyError,TypeError,tls.McpTlsError):
                # This observation is never a reason to retire healthy Web or
                # resume legacy admission; normal lifecycle remains authoritative.
                return {"state":"ROLLBACK_DEFERRED","activation":"NOT_ACTIVE"}

    def reconcile_port_web_cutover(self):
        """Consume only an exact confirmed operator request on the live owner.

        Failure to qualify a request does not retire an otherwise healthy
        serving generation. Once committed, the legacy admission fence is
        sticky; the old Agent proxy and reservation are still owned.
        """
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=self.supervisor
        with supervisor._lock:
            plane=supervisor._plane
            try:
                migrations=frontend._port_web_migrations(plane)
                if not migrations:
                    return None
                sid=next(iter(migrations))
                request=frontend._port_web_cutover(plane,sid)
                if request is None:
                    return None
                retiring=request["state"]=="LEGACY_FENCED"
                if retiring:
                    if frontend._read_port_web_operation(plane,frontend._PORT_WEB_RETIRE_PREFIX,sid) is None:
                        return None
                    execution=frontend._port_web_execution(plane,sid)
                    if execution is not None:
                        if execution["result"] is not None:
                            try:
                                frontend.record_main_frps_legacy_absence(plane,sid)
                                return "SERVER_ABSENCE_RECORDED"
                            except (ValueError,OSError,KeyError,TypeError):
                                return "AGENT_ABSENCE_REPORTED"
                        if execution["grant"]["expires_at"]>int(time.time())+45:
                            return "EXECUTION_AUTHORIZED"
                stage=self._web_stage
                scheduler=supervisor._ingress
                if (self.blocked or stage is None or scheduler is None
                        or stage["peer"] is not scheduler.peer or scheduler.direct
                        or getattr(self,"_web_successor",None) is not None
                        or getattr(self,"_web_predecessor",None) is not None
                        or getattr(self,"_retained_web_stages",[])
                        or getattr(supervisor,"_draining_ingress",None) is not None):
                    return "NOT_QUALIFIED"
                review=frontend.review_port_web_cutover(plane,sid)
                if review!=request["review"]:
                    return "STALE_REQUEST"
                lid=review["lease_id"]
                lane=supervisor._lanes.get(lid)
                if (lane is None or not supervisor._authority_current(lane)
                        or not scheduler.current() or not scheduler.lease_admission_current(lid)):
                    return "NOT_QUALIFIED"
                # Recheck actual installed routes, workers and scheduler before
                # entering the registry/SQLite transaction.
                self.recheck_web_ingress()
                record=tls._read_private_relay_frontend_journal(self.generation.base)
                receipt=self.generation.verified_generation
                if (record is None or receipt is None
                        or record["candidate_sha256"]!=review["frontend_sha256"]
                        or record["resource_record"]["digest"]!=review["resource_digest"]
                        or stage["resources"].record_digest!=review["resource_digest"]
                        or record["current_reviews"]!=self.reviews
                        or self.generation.verified_web_review!=record["current_web_review"]):
                    return "NOT_QUALIFIED"
                expected=tls._expected_relay_generation(record["candidate"],self.reviews,record["current_web_review"])
                def current():
                    return (not self.blocked and self._web_stage is stage
                            and supervisor._ingress is scheduler
                            and scheduler.lease_admission_current(lid) and scheduler._thread.is_alive()
                            and supervisor._lanes.get(lid) is lane
                            and not lane["stopping"].is_set() and not lane["fence"].retired
                            and lane["process"].poll() is None
                            and lane["lease"]["scope"]["digest"]==review["scope_digest"]
                            and lane["lease"]["runtime_claim"]["claim_id"]==review["claim_id"]
                            and self.generation.verified_generation==receipt
                            and not self.generation.reload_pending
                            and frozenset(self.generation._admission_workers())==receipt[1]
                            and self.generation._source_boundary_current(receipt[1],expected)
                            and self.generation.path.read_bytes()==record["candidate"]
                            and tls._read_private_relay_frontend_journal(self.generation.base)==record)
                if retiring:
                    execution=frontend.authorize_port_web_execution(plane,supervisor._allocator,
                        request,native_current=current)
                    return "AGENT_ABSENCE_REPORTED" if execution["result"] else "EXECUTION_AUTHORIZED"
                fenced=frontend.fence_reviewed_port_web_cutover(plane,supervisor._allocator,request,
                    native_current=current)
                return fenced["state"]
            except (ValueError,OSError,KeyError,TypeError,tls.McpTlsError):
                return "NOT_QUALIFIED"

    def recheck_web_ingress(self):
        """Recheck authority without accepting on scheduler-owned listeners."""
        import drlink_mcp_tls as tls
        with self.supervisor._lock:
            stage=self._web_stage
            scheduler=getattr(self.supervisor,"_ingress",None)
            try:
                if (self.blocked or stage is None or scheduler is None
                        or stage["peer"] is not scheduler.peer or not scheduler.current()):
                    raise ValueError("shared web scheduler unavailable")
                resources=stage["resources"]
                web=resources.review(self.supervisor._plane)
                current=self._current_web_control_reviews()
                if tls._relay_frontend_review_digest(current)!=tls._relay_frontend_review_digest(self.reviews):
                    raise ValueError("shared web lease review changed")
                options={}
                anchors=stage.get("serving_anchors")
                if anchors is not None:
                    options["serving_anchors"]=anchors
                    if "promotion_lease_id" not in stage:
                        self._review_serving_anchors(anchors)
                if "promotion_lease_id" in stage:
                    new=self.supervisor._lanes[stage["promotion_lease_id"]]["lease"]
                    old=self.supervisor._lanes[new["replacement"]["predecessor_lease_id"]]["lease"]
                    if ("promotion_commit" not in new or new.get("promotion_intent")!=stage.get("promotion_intent")
                            or not self.supervisor._authority_current(self.supervisor._lanes[new["lease_id"]])):
                        raise ValueError("shared Web serving promotion authority changed")
                    options["promotion_pair"]=(old,new)
                review=tls._web_frontend_review(web,current,**options)
                record=tls._read_private_relay_frontend_journal(self.generation.base)
                raw=self.generation.path.read_bytes()
                if (record is None or record["schema_version"]!=3
                        or record["resource_phase"]!="ACTIVE"
                        or record["current_web_review"]!=review
                        or record.get("current_serving_anchors")!=anchors
                        or record.get("promotion_intent")!=stage.get("promotion_intent")
                        or record["candidate_sha256"]!=self.sha256
                        or record["candidate"]!=raw
                        or not self.generation.verify_exact(tls._expected_relay_generation(raw,current,review))):
                    raise ValueError("shared web generation recheck failed")
                return {"state":"VERIFIED","activation":"NOT_ACTIVE","config_sha256":self.sha256}
            except BaseException:
                self.blocked=True
                self.retire_ingress()
                raise

    def _finish_web_retirement_verification(self,pending):
        """Read back an already completed native retirement before forgetting it."""
        import hashlib
        import drlink_mcp_tls as tls
        from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
        supervisor=self.supervisor
        stage,scheduler,predecessor,result,digest=pending

        def read_clean():
            raw=self.generation.path.read_bytes()
            if (getattr(self,"_pending_web_retirement_verification",None) is not pending
                    or self._web_stage is not stage or supervisor._ingress is not scheduler
                    or getattr(supervisor,"_draining_ingress",None) is not predecessor
                    or hashlib.sha256(raw).hexdigest()!=digest
                    or tls._relay_frontend_marker(raw) is not None
                    or tls._web_frontend_marker(raw) is not None
                    or tls._read_web_resource_inventory(self.generation.base)
                    or tls._read_private_relay_frontend_journal(self.generation.base) is not None
                    or any(item is not None and (not item.reaped() or not item.paths_absent())
                           for item in (scheduler,predecessor))):
                raise ValueError("shared web retirement remains unconfirmed")
            return raw

        with ExclusiveFileLock(lifecycle_lock_path(self.generation.base),timeout=30):
            target=read_clean()
            if self.generation.verify_exact(tls._expected_relay_generation(target,[])) is not True:
                raise ValueError("clean relay generation verification failed")
            if read_clean()!=target:
                raise ValueError("clean relay generation changed during retirement verification")
            supervisor._ingress=None
            supervisor._draining_ingress=None
            supervisor._web_resources=None
            self._web_stage=None
            self._web_successor=None
            self._web_predecessor=None
            self._retained_web_stages=[]
            self.sha256=digest
            self.reviews=[]
            self._pending_web_retirement_verification=None
            self.blocked=False
        return result

    def retire_web_generation(self):
        """Fence entire Web generation, retire leases, then recover clean.

        Never join ingress workers while holding the supervisor lock. A
        caller retries only after actual scheduler drain, not on a timer.
        """
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        with self.supervisor._lock:
            self.blocked=True
            pending=getattr(self,"_pending_web_retirement_verification",None)
            if pending is not None:
                return self._finish_web_retirement_verification(pending)
            stage=self._web_stage
            if stage is None:
                raise ValueError("shared web generation owner missing")
            scheduler=self.retire_ingress()
            predecessor=getattr(self.supervisor,"_draining_ingress",None)
            if any(item is not None and not item.reaped() for item in (scheduler,predecessor)):
                return {"state":"DRAINING","activation":"NOT_ACTIVE"}
            if not stage["resources"].transferred:
                stage["resources"].close_untransferred()
            successor=getattr(self,"_web_successor",None)
            if successor is not None and not successor["resources"].transferred:
                successor["resources"].close_untransferred()
            for lease_id in list(self.supervisor._lanes):
                if self.supervisor.stop(lease_id)["state"]=="DRAINING":
                    return {"state":"DRAINING","activation":"NOT_ACTIVE"}
            self.generation.web_probe=None
            retained=[]
            def quarantine():
                retained.extend(frontend.recover_web_relay_leases(
                    self.supervisor._plane,self.supervisor._allocator))
                return True
            def reviews():
                return [lease["material_receipt"]["control_review"] for lease in retained
                        if "control_review" in lease.get("material_receipt",{})]
            def local_retirement():
                # The native frontend retirement has already removed its
                # exact paths. Preserve only receipts for lanes we actually
                # stopped and reaped; never infer an unowned child's absence.
                for lane in self.supervisor._lanes.values():
                    lease=lane["lease"]
                    if ("runtime_claim" in lease and
                            not self.supervisor._local_retirement_complete(lease)):
                        return False
                    if "runtime_claim" in lease:
                        self.supervisor.persist_local_retirement(lease)
                return True
            result=tls.recover_private_relay_frontend(self.generation.base,
                quarantine=quarantine,reload_exact=self.generation.reload_exact,
                verify_exact=self.generation.verify_exact,retained_reviews=reviews,
                port_recovery=(self.supervisor._plane,self.supervisor._allocator)
                    if self.generation.base==Path("/") else None,
                local_retirement=local_retirement)
            # NO_JOURNAL can only finish against the exact already owned
            # baseline, not whatever bytes happen to be present on retry.
            digest=result.get("config_sha256",self.sha256)
            pending=(stage,scheduler,predecessor,result,digest)
            self._pending_web_retirement_verification=pending
            return self._finish_web_retirement_verification(pending)

    def retire_web_resources(self):
        """Close unpublished listeners or remove reaped scheduler paths.

        Material survives until the journal and running generation are clean.
        """
        with self.supervisor._lock:
            stage=self._web_stage
            if stage is None:
                return False
            import drlink_mcp_tls as tls
            if (tls._read_private_relay_frontend_journal(self.generation.base) is not None
                    or tls._web_frontend_marker(self.generation.path.read_bytes()) is not None):
                raise ValueError("applied web resources require generation retirement")
            resources=stage["resources"]
            scheduler=getattr(self.supervisor,"_ingress",None)
            if resources.transferred:
                if scheduler is None or scheduler.peer is not resources.peer:
                    raise ValueError("shared web scheduler ownership missing")
                scheduler.retire()
                if not scheduler.reaped():
                    return False
            else:
                resources.close_untransferred()
            resources.remove_closed_listeners()
            return True

    def discard_staged_web_ingress(self):
        """Discard only a candidate whose original generation still owns config."""
        import hashlib
        import drlink_mcp_tls as tls
        from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
        with self.supervisor._lock, ExclusiveFileLock(lifecycle_lock_path(self.generation.base),timeout=30):
            stage=self._web_stage
            if stage is None:
                return False
            raw=self.generation.path.read_bytes()
            if (stage["resources"].transferred
                    or hashlib.sha256(raw).hexdigest()!=stage["prior_sha256"]
                    or tls._web_frontend_marker(raw) is not None
                    or tls._read_private_relay_frontend_journal(self.generation.base) is not None
                    or self.generation.reload_pending):
                raise ValueError("staged web material requires generation recovery")
            if self.generation.web_probe is not None:
                if self.generation.web_probe.peer is not stage["peer"]:
                    raise ValueError("staged web probe ownership mismatch")
                self.generation.web_probe=None
            self.retire_web_resources()
            stage["resources"].remove_material()
            self._web_stage=None
            self.supervisor._web_resources=None
            return True

    def start_ingress(self,peer,*,capacity=128):
        """Adopt exact reviewed listeners for the already verified generation.

        This isolated seam does not render or publish a route. Public route
        behavior qualification must precede production activation.
        """
        import frp_frontend as frontend
        with self.supervisor._lock:
            prior=getattr(self.supervisor,"_ingress",None)
            if (self.blocked or prior is not None
                    or not isinstance(peer,frontend.NativeWebIngressFrontendPeer)
                    or peer.generation is not self.generation
                    or peer.digest!=self.sha256 or not peer.current()):
                raise ValueError("shared ingress generation unavailable")
            plan=frontend.plan_pending_web_ingress(self.supervisor._plane)
            if peer.plan_digest!=plan["digest"]:
                raise ValueError("shared ingress plan changed")
            reviewed={r["id"]:r for r in plan["routes"] if r["state"]=="REVIEWED_INTENT"}
            if set(peer.listeners)!=set(reviewed):
                raise ValueError("shared ingress publication set changed")
            routes={}
            for lease_id,lane in self.supervisor._lanes.items():
                if not self.supervisor._authority_current(lane) or not self.contains(lane["lease"]):
                    continue
                if not isinstance(lane.get("source_bindings"),frontend.NativeWebIngressSourceBindings):
                    raise ValueError("shared ingress source binding unavailable")
                for route in frontend._web_relay_effective_scope(lane["lease"])["routes"].values():
                    publication_id=route["publication_id"]
                    item=reviewed.get(publication_id)
                    if item is None or publication_id in routes or not peer._route_listener_current(route):
                        raise ValueError("shared ingress lease route mismatch")
                    routes[publication_id]={"lease_id":lease_id,"route":route,
                        "mode":"TLS_PASSTHROUGH" if item["tls_mode"]=="passthrough" else "HTTP"}
            if set(routes)!=set(reviewed):
                raise ValueError("shared ingress lease set incomplete")
            stage=getattr(self,"_web_stage",None)
            if stage is not None and stage["peer"] is not peer:
                raise ValueError("staged web ingress peer ownership mismatch")
            scheduler=SharedRelayIngressScheduler(self.supervisor,peer,routes,capacity=capacity,
                direct=self.supervisor._current_direct_ingress())
            self.supervisor._ingress=scheduler
            try:
                if stage is not None:
                    stage["resources"].transfer(peer)
                scheduler.start()
            except BaseException:
                if scheduler._thread.ident is None and not scheduler._closed:
                    scheduler.abort_unstarted()
                else:
                    scheduler.retire()
                self.blocked=True
                raise
            return {"state":"SCHEDULED","activation":"NOT_ACTIVE","routes":len(routes)+len(scheduler.direct)}

    def retire_ingress(self):
        """Nonblocking fence; port release still requires independent absence."""
        with self.supervisor._lock:
            scheduler=getattr(self.supervisor,"_ingress",None)
            for item in (scheduler,getattr(self.supervisor,"_draining_ingress",None)):
                if item is not None:
                    item.retire()
            return scheduler

    def reap_ingress(self,*,absence):
        """Forget the retired scheduler only after independent route absence.

        Never unlink a path by name or infer absence from a closed FD.
        The isolated lifecycle owner must remove/verify the old generation
        and exact socket paths before installing a replacement scheduler.
        """
        if not callable(absence):
            raise ValueError("shared ingress absence proof required")
        with self.supervisor._lock:
            scheduler=getattr(self.supervisor,"_ingress",None)
            if getattr(self.supervisor,"_draining_ingress",None) is not None:
                raise ValueError("paired Web ingress requires generation retirement")
            if scheduler is None:
                return False
            if scheduler.peer is None:
                raise ValueError("direct-only scheduler requires direct retirement")
            if not scheduler.reaped() or absence(scheduler) is not True:
                raise ValueError("shared ingress teardown unconfirmed")
            if not scheduler.paths_absent():
                raise ValueError("shared ingress socket path remains")
            stage=getattr(self,"_web_stage",None)
            if stage is not None:
                import hashlib
                import drlink_mcp_tls as tls
                raw=self.generation.path.read_bytes()
                receipt=self.generation.verified_generation
                if (stage["resources"].peer is not scheduler.peer
                        or self.generation.reload_pending
                        or receipt is None or receipt[0]!=hashlib.sha256(raw).hexdigest()
                        or tls._web_frontend_marker(raw) is not None
                        or tls._read_private_relay_frontend_journal(self.generation.base) is not None):
                    raise ValueError("shared web material retirement unconfirmed")
                stage["resources"].remove_material()
                self._web_stage=None
                self.supervisor._web_resources=None
            self.supervisor._ingress=None
            return True

    def contains(self,lease):
        review=lease.get("material_receipt",{}).get("control_review")
        return (not self.blocked and review is not None and review in self.reviews)


def _start_expiry_relay(cfg: dict) -> None:
    """Serve the egress account's lapsed-Rule observations (drlink-egress cannot write the Control DB)."""
    try:
        import pwd

        import drlink_expiry_relay as relay

        egress_uid = pwd.getpwnam(relay.EGRESS_ACCOUNT).pw_uid
        root = RP.root_from_cfg(cfg)
        if not os.path.isdir(os.path.dirname(relay.socket_path(root))):
            return
        relay.serve(root, allowed_uids={0, egress_uid}, group=relay.EGRESS_ACCOUNT)
    except KeyError:
        return  # no egress account on this host: nothing needs the relay
    except Exception as exc:  # never keep the access plugin from serving
        print("WARNING: rule-expiry relay not started: %s" % exc, file=sys.stderr)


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
    _start_expiry_relay(cfg)
    print("drlink-access listening on http://%s:%s%s" % (host, port, plugin_path), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
