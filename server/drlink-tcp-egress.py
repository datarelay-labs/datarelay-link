#!/usr/bin/env python3
"""Data Relay Fixed TCP Egress runtime.

Destination-pinned TCP relay listeners. Policy is evaluated from the
canonical SQLite Internet Access rulebase (Fixed TCP cannot bypass it).

Security model:
- Server-side DNS only
- resolve ALL → validate ALL → if ANY unsafe DENY ALL
- connect only to validated exact IPs (no DNS re-resolve on connect)
- No TLS interception, CONNECT, SOCKS, or client-chosen destination
- Fail closed; Option B session revalidation
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import signal
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

ROOT = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")
_LOG = logging.getLogger(__name__)

DEFAULT_MAX_CONCURRENT = 256
DEFAULT_PER_SOURCE_LIMIT = 32
DEFAULT_DNS_PENDING_LIMIT = 64
DEFAULT_DNS_WORKERS = 8


def _load_module(name: str, rel: str):
    import importlib.util

    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None):
        return existing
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
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit("ERROR: missing %s" % rel)


EG = _load_module("frp_egress_control", "frp_egress_control.py")
RT = _load_module("frp_egress_runtime", "frp_egress_runtime.py")

def _open_native_worker(executable, max_sessions):
    # Explicit native selection; legacy startup remains independent.
    _load_module("drlink_egress_handoff", "drlink_egress_handoff.py")
    _load_module("drlink_egress_broker", "drlink_egress_broker.py")
    module = _load_module("drlink_egress_worker", "drlink_egress_worker.py")
    return module.NativeWorker(executable, max_sessions=max_sessions,
        setup_workers=min(32, max_sessions),
        revalidate_ms=int(RT.SESSION_REVALIDATE_INTERVAL * 1000),
        idle_ms=int(RT.IDLE_TIMEOUT * 1000))

try:
    RP = _load_module("drlink_runtime_policy", "drlink_runtime_policy.py")
except SystemExit:
    RP = None


class TcpEgressState:
    def __init__(
        self,
        cache: RT.PolicyCache,
        *,
        resolve_fn: Callable[[str], list[str]] = RT.default_resolve,
        connect_fn: Callable[..., socket.socket] = RT.default_connect,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        per_source_limit: int = DEFAULT_PER_SOURCE_LIMIT,
        dns_pending_limit: int = DEFAULT_DNS_PENDING_LIMIT,
        dns_worker_limit: int = DEFAULT_DNS_WORKERS,
        native_broker=None,
        native_worker=None,
        native_connect_io=None,
    ):
        self.cache = cache
        self.native_broker = native_broker
        self.native_worker = native_worker
        self.native_connect_io = native_connect_io
        self.native_ingress_failed = threading.Event()
        self.resolve_fn = resolve_fn
        self.connect_fn = connect_fn
        self.max_concurrent = max_concurrent
        self.per_source_limit = per_source_limit
        self.dns_pending_limit = dns_pending_limit
        self.dns_worker_limit = dns_worker_limit
        self._per_relay: dict[str, int] = {}
        self._failed: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._per_source: dict[str, int] = {}
        self._sessions: dict[str, dict] = {}
        self.shutting_down = False
        self.dns = RT.DnsResolver(
            resolve_fn=resolve_fn,
            pending_limit=dns_pending_limit,
            worker_limit=dns_worker_limit,
            timeout=RT.DNS_TIMEOUT,
        )
        self._servers: dict[str, "RelayServer"] = {}
        self._desired: dict[str, tuple[str, int]] = {}

    def try_acquire(self, relay_id: str) -> bool:
        """A place for one connection. What others need for half of an equal share stays free for them."""
        with self._lock:
            if self.shutting_down:
                return False
            relays = set(self._servers) | set(self._per_relay) | {relay_id}
            share = max(1, self.max_concurrent // (2 * len(relays)))
            kept = sum(max(0, share - self._per_relay.get(other, 0)) for other in relays if other != relay_id)
            used = sum(self._per_relay.values())
            if used >= self.max_concurrent or (self._per_relay.get(relay_id, 0) >= share and used + kept >= self.max_concurrent):
                return False
            self._per_relay[relay_id] = self._per_relay.get(relay_id, 0) + 1
            return True

    def release(self, relay_id: str) -> None:
        with self._lock:
            left = self._per_relay[relay_id] - 1
            if left:
                self._per_relay[relay_id] = left
            else:
                del self._per_relay[relay_id]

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


class RelayServer(RT.NativeAcceptServerMixin, socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    # TCPServer.__init__ calls server_activate()/listen() before returning.
    request_queue_size = 64

    def __init__(self, server_address, state: TcpEgressState, relay_id: str):
        self.state = state
        self.relay_id = relay_id
        super().__init__(server_address, _RelayHandler)
        if state.native_worker is not None:
            try:
                self.enable_native_accept(state.native_worker)
            except BaseException:
                self.server_close()
                raise

    def process_request(self, request, client_address):
        """Reserve concurrency slots in the accept loop, before any worker.

        ThreadingMixIn starts a thread here and only then runs the handler, so
        an acquire inside the handler bounds concurrent *sessions* while thread
        creation stays unbounded. Admission must precede Thread.start.
        """
        state = self.state
        source_ip = str(client_address[0])
        if not state.try_acquire(self.relay_id):
            self._reject(request, source_ip)
            return
        if not state.try_acquire_source(source_ip):
            state.release(self.relay_id)
            self._reject(request, source_ip)
            return
        if state.native_broker is not None:
            if state.native_broker.setup.submit(self._serve_admitted, request, client_address):
                return
            state.release_source(source_ip)
            state.release(self.relay_id)
            self._reject(request, source_ip)
            return
        try:
            thread = threading.Thread(
                target=self._serve_admitted, args=(request, client_address)
            )
            thread.daemon = self.daemon_threads
            thread.start()
        except Exception:
            # The worker never runs, so release the reservations it would have
            # freed; otherwise capacity leaks on every failed thread creation.
            state.release_source(source_ip)
            state.release(self.relay_id)
            self.shutdown_request(request)

    def _serve_admitted(self, request, client_address):
        deferred = False
        try:
            if self.state.native_broker is not None:
                deferred = handle_tcp_client(
                    self.state, request, client_address, self.relay_id, admitted=True)
            else:
                self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            if not deferred:
                self.shutdown_request(request)

    def _reject(self, request, source_ip: str) -> None:
        # Last-loaded cfg only: a rejection must not trigger a policy reload in
        # the accept loop, which is exactly where an overload flood lands.
        try:
            cfg = dict(getattr(self.state.cache, "cfg", None) or {})
        except Exception:
            cfg = {}
        EG.emit_conn_log(
            {
                "timestamp": EG.utc_now_iso(),
                "connection_id": _new_ids()[0],
                "source_ip": source_ip,
                "protocol": EG.PROTOCOL_TCP,
                "relay_id": self.relay_id,
                "decision": EG.DECISION_DENY,
                "reason": EG.REASON_RESOURCE_LIMIT,
                "outcome": EG.AUDIT_RESOURCE_LIMIT,
            },
            cfg=cfg,
        )
        self.shutdown_request(request)


class _RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        state: TcpEgressState = self.server.state  # type: ignore[attr-defined]
        relay_id = self.server.relay_id  # type: ignore[attr-defined]
        # RelayServer.process_request already holds both slots for this socket.
        handle_tcp_client(
            state, self.request, self.client_address, relay_id, admitted=True
        )


def _new_ids() -> tuple[str, str]:
    return secrets.token_hex(8), secrets.token_hex(8)



def _authorize_fixed_tcp_isolated(
    state: TcpEgressState, relay_id: str, source_ip: str, *, admitted: bool = False,
    candidate_ips=None,
) -> tuple[dict, dict]:
    """Return the decision and audit config from one isolated authorization.

    Never expose the shared SQLite connection to TCP workers. Do not overwrite
    the pinned decision generation with an earlier cache snapshot.
    """
    deny = {"decision": EG.DECISION_DENY, "reason": "CONTROL_PLANE_UNAVAILABLE"}
    cfg = {}
    plane = None
    try:
        with state.cache.lock:
            state.cache.reload(force=False)
            cfg = dict(state.cache.cfg)
            snapshot = state.cache.engine.snapshot()
            control_cache = state.cache._cp
            unhealthy = (
                RP is None
                or bool(state.cache.load_error)
                or control_cache is None
                or snapshot is None
                or not snapshot.healthy
            )
            if snapshot is not None:
                deny["policy_generation"] = snapshot.generation
        if unhealthy:
            return deny, cfg
        plane, error, isolated_cfg = control_cache.open_isolated(reloaded=True)
        if isolated_cfg:
            cfg = isolated_cfg
        if plane is None or error is not None:
            return deny, cfg
        result = RP.authorize_fixed_tcp(
            plane, relay_id=relay_id, source_ip=source_ip,
            validated_revision=plane._validated_revision,
            admitted=admitted, candidate_ips=candidate_ips,
        )
        return result, cfg
    except Exception:
        # DB unavailable/corrupt/racing invalidation must deny without fallback.
        return deny, cfg
    finally:
        if plane is not None:
            plane.close()


def handle_tcp_client(
    state: TcpEgressState,
    request: socket.socket,
    client_address,
    relay_id: str,
    admitted: bool = False,
) -> None:
    """Relay one accepted TCP connection.

    ``admitted`` means the caller already reserved the global and per-source
    slots (RelayServer does this before starting the worker); this function
    still owns releasing them.
    """
    source_ip = str(client_address[0])
    connection_id, session_id = _new_ids()
    cfg = {}
    upstream = None
    acquired = bool(admitted)
    source_acquired = bool(admitted)
    deferred = False
    try:
        if not admitted:
            if not state.try_acquire(relay_id):
                EG.emit_conn_log(
                    {
                        "timestamp": EG.utc_now_iso(),
                        "connection_id": connection_id,
                        "source_ip": source_ip,
                        "protocol": EG.PROTOCOL_TCP,
                        "relay_id": relay_id,
                        "decision": EG.DECISION_DENY,
                        "reason": EG.REASON_RESOURCE_LIMIT,
                        "outcome": EG.AUDIT_RESOURCE_LIMIT,
                    },
                    cfg=cfg,
                )
                return
            acquired = True
            if not state.try_acquire_source(source_ip):
                EG.emit_conn_log(
                    {
                        "timestamp": EG.utc_now_iso(),
                        "connection_id": connection_id,
                        "source_ip": source_ip,
                        "protocol": EG.PROTOCOL_TCP,
                        "relay_id": relay_id,
                        "decision": EG.DECISION_DENY,
                        "reason": EG.REASON_RESOURCE_LIMIT,
                        "outcome": EG.AUDIT_RESOURCE_LIMIT,
                    },
                    cfg=cfg,
                )
                return
            source_acquired = True

        decision, cfg = _authorize_fixed_tcp_isolated(state, relay_id, source_ip)
        if decision.get("decision") != EG.DECISION_ALLOW:
            EG.emit_conn_log(
                {
                    "timestamp": EG.utc_now_iso(),
                    "connection_id": connection_id,
                    "source_ip": source_ip,
                    "hostname": decision.get("hostname"),
                    "port": decision.get("port"),
                    "protocol": EG.PROTOCOL_TCP,
                    "profile_id": decision.get("profile_id"),
                    "profile_name": decision.get("profile_name"),
                    "relay_id": relay_id,
                    "relay_name": decision.get("relay_name"),
                    "decision": EG.DECISION_DENY,
                    "reason": decision.get("reason"),
                    "outcome": EG.AUDIT_POLICY_DENY,
                    "policy_generation": decision.get("policy_generation"),
                },
                cfg=cfg,
            )
            return

        hostname = decision.get("hostname")
        port = int(decision.get("port"))
        try:
            validated = state.dns.resolve_validated(hostname, source_ip)
            if state.native_broker is not None:
                current, cfg = _authorize_fixed_tcp_isolated(
                    state, relay_id, source_ip, candidate_ips=validated)
                approved = list(current.get("authorized_candidates") or [])
                if (current.get("decision") != EG.DECISION_ALLOW
                        or current.get("hostname") != hostname
                        or current.get("port") != port or not approved):
                    EG.emit_conn_log({
                        "timestamp": EG.utc_now_iso(),
                        "connection_id": connection_id, "source_ip": source_ip,
                        "hostname": hostname, "port": port, "protocol": EG.PROTOCOL_TCP,
                        "relay_id": relay_id, "decision": EG.DECISION_DENY,
                        "reason": EG.REASON_DESTINATION_NOT_ALLOWED,
                        "outcome": EG.AUDIT_POLICY_DENY,
                        "policy_generation": current.get("policy_generation"),
                    }, cfg=cfg)
                    return
                validated = approved
                decision = current
            upstream = RT.happy_eyeballs_connect(
                state.connect_fn,
                validated,
                port,
                hostname,
                total_timeout=RT.CONNECT_TIMEOUT,
                native_io=state.native_connect_io, cancelled=lambda: state.shutting_down,
            )
            # Exact IP only — never pass hostname to connect for re-resolve.
            peer = upstream.getpeername()
            connected_ip = peer[0]
            if connected_ip not in validated and connected_ip not in {
                ipaddress_compress(ip) for ip in validated
            }:
                raise EG.EgressError("connect target not in validated set")
        except EG.EgressError as exc:
            msg = str(exc).lower()
            if "unsafe" in msg:
                reason, outcome = EG.REASON_DNS_UNSAFE, EG.AUDIT_DNS_UNSAFE
            elif "dns" in msg or "resolution" in msg or "address" in msg:
                reason, outcome = EG.REASON_DNS_FAILURE, EG.AUDIT_DNS_FAILURE
            else:
                reason, outcome = EG.REASON_CONNECT_FAILURE, EG.AUDIT_CONNECT_FAILURE
            EG.emit_conn_log(
                {
                    "timestamp": EG.utc_now_iso(),
                    "connection_id": connection_id,
                    "source_ip": source_ip,
                    "hostname": hostname,
                    "port": port,
                    "protocol": EG.PROTOCOL_TCP,
                    "profile_id": decision.get("profile_id"),
                    "relay_id": relay_id,
                    "decision": EG.DECISION_DENY,
                    "reason": reason,
                    "outcome": outcome,
                    "policy_generation": decision.get("policy_generation"),
                },
                cfg=cfg,
            )
            return
        except OSError as exc:
            busy = isinstance(exc, RT.ConnectBudgetError)
            EG.emit_conn_log(
                {
                    "timestamp": EG.utc_now_iso(),
                    "connection_id": connection_id,
                    "source_ip": source_ip,
                    "hostname": hostname,
                    "port": port,
                    "protocol": EG.PROTOCOL_TCP,
                    "profile_id": decision.get("profile_id"),
                    "relay_id": relay_id,
                    "decision": EG.DECISION_DENY,
                    "reason": EG.REASON_RESOURCE_LIMIT if busy else EG.REASON_CONNECT_FAILURE,
                    "outcome": EG.AUDIT_RESOURCE_LIMIT if busy else EG.AUDIT_CONNECT_FAILURE,
                    "policy_generation": decision.get("policy_generation"),
                },
                cfg=cfg,
            )
            return

        session = {
            "session_id": session_id,
            "connection_id": connection_id,
            "source_ip": source_ip,
            "hostname": hostname,
            "port": port,
            "protocol": EG.PROTOCOL_TCP,
            "method": None,
            "profile_id": decision.get("profile_id"),
            "relay_id": relay_id,
            "policy_generation": decision.get("policy_generation"),
            "connected_ip": RT.normalize_ip(connected_ip),
        }
        state.register_session(session)
        EG.emit_conn_log(
            {
                "timestamp": EG.utc_now_iso(),
                "connection_id": connection_id,
                "session_id": session_id,
                "source_ip": source_ip,
                "hostname": hostname,
                "port": port,
                "protocol": EG.PROTOCOL_TCP,
                "profile_id": decision.get("profile_id"),
                "profile_name": decision.get("profile_name"),
                "relay_id": relay_id,
                "relay_name": decision.get("relay_name"),
                "decision": EG.DECISION_ALLOW,
                "reason": decision.get("reason"),
                "outcome": EG.AUDIT_CONNECTED,
                "policy_generation": decision.get("policy_generation"),
            },
            cfg=cfg,
        )
        def emit_terminal(outcome):
            if outcome not in (EG.AUDIT_POLICY_REVOKED, EG.AUDIT_RELAY_FAILURE):
                EG.emit_conn_log(
                    {
                        "timestamp": EG.utc_now_iso(),
                        "connection_id": connection_id,
                        "session_id": session_id,
                        "source_ip": source_ip,
                        "hostname": hostname,
                        "port": port,
                        "protocol": EG.PROTOCOL_TCP,
                        "profile_id": decision.get("profile_id"),
                        "relay_id": relay_id,
                        "decision": EG.DECISION_ALLOW,
                        "reason": decision.get("reason"),
                        "outcome": outcome,
                        "policy_generation": session.get("policy_generation"),
                    },
                    cfg=cfg,
                )

        try:
            if state.native_broker is not None:
                # The peer must be the exact validated TCP target, including port.
                # Never derive a new destination or re-resolve during handoff.
                client_peer = request.getpeername()
                upstream_peer = upstream.getpeername()
                if (RT.normalize_ip(client_peer[0]) != RT.normalize_ip(source_ip)
                    or RT.normalize_ip(upstream_peer[0]) != session["connected_ip"]
                    or upstream_peer[1] != port):
                    RT._emit_native_relay_failure(session, cfg)
                    return False

                def authorize(cp, up, revision):
                    return _native_fixed_tcp_revision(state, session, cp, up, revision)

                def complete(receipt):
                    try:
                        emit_terminal(RT.native_relay_outcome(
                            receipt, cache=state.cache, session=session, cfg=cfg))
                    finally:
                        state.unregister_session(session_id)
                        state.release_source(source_ip)
                        state.release(relay_id)

                deferred = state.native_broker.handoff(
                    request, upstream, client_peer=client_peer, upstream_peer=upstream_peer,
                    revision=session["policy_generation"], authorize=authorize, complete=complete)
                if not deferred:
                    RT._emit_native_relay_failure(session, cfg)
                return deferred

            outcome = RT.relay_bidirectional(
                request,
                upstream,
                cache=state.cache,
                session=session,
                cfg=cfg,
                update_generation=state.update_session_generation,
                revalidate_interval=RT.SESSION_REVALIDATE_INTERVAL,
                idle_timeout=RT.IDLE_TIMEOUT,
                authorize_fn=lambda: _session_still_authorized(state, session),
            )
            emit_terminal(outcome)
        finally:
            if not deferred:
                state.unregister_session(session_id)
    finally:
        if not deferred:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                request.close()
            except OSError:
                pass
            if source_acquired:
                state.release_source(source_ip)
            if acquired:
                state.release(relay_id)


def ipaddress_compress(ip: str) -> str:
    import ipaddress

    try:
        return ipaddress.ip_address(ip).compressed
    except ValueError:
        return ip


def _session_still_authorized(state: TcpEgressState, session: dict) -> bool:
    # Revalidation shares the same isolated authorization path as initial
    # admission; concurrent session checks must never reuse one SQLite cursor.
    decision = _connected_target_decision(state, session)
    if decision is None:
        return False
    gen = decision.get("policy_generation")
    if gen is not None:
        state.update_session_generation(session["session_id"], int(gen))
        session["policy_generation"] = int(gen)
    return True


def _connected_target_decision(state: TcpEgressState, session: dict):
    """The current decision for the address this session is connected to; None when it is no longer the relay's."""
    peer = session.get("connected_ip")
    decision, _cfg = _authorize_fixed_tcp_isolated(
        state, session.get("relay_id") or "", session["source_ip"], admitted=True, candidate_ips=[peer] if peer else [])
    if (not peer or decision.get("decision") != EG.DECISION_ALLOW
            or decision.get("hostname") != session["hostname"]
            or decision.get("port") != session["port"]
            or peer not in {RT.normalize_ip(ip) for ip in decision.get("authorized_candidates") or []}):
        return None
    return decision


def _native_fixed_tcp_revision(state, session, client_peer, upstream_peer, revision):
    """Revalidate the immutable connected target; never allow a changed relay
    destination to keep an old socket alive. Preserve admission-only expiry.
    """
    if (RT.normalize_ip(client_peer[0]) != RT.normalize_ip(session["source_ip"])
        or RT.normalize_ip(upstream_peer[0]) != session.get("connected_ip")
        or upstream_peer[1] != session["port"]):
        return None
    decision = _connected_target_decision(state, session)
    if decision is None:
        return None
    generation = decision.get("policy_generation")
    return generation if type(generation) is int and generation >= revision else None


def _desired_enabled_relays(plane) -> dict[str, tuple[str, int]]:
    desired = {}
    if plane is None or RP is None:
        return desired
    for rid, relay in RP.list_enabled_fixed_tcp(plane).items():
        try:
            addr = str(relay.get("listen_addr") or "0.0.0.0")
            port = int(relay.get("listen_port"))
        except (TypeError, ValueError):
            continue
        desired[str(rid)] = (addr, port)
    return desired


def sync_listeners(state: TcpEgressState) -> None:
    if state.native_ingress_failed.is_set():
        raise RuntimeError("native Egress ingress failed; refusing fallback")
    # Reload can invalidate the shared plane concurrently with an active
    # admission. Keep listener inventory on a private, pinned SQLite snapshot.
    plane = None
    desired = {}
    try:
        with state.cache.lock:
            state.cache.reload(force=False)
            control_cache = state.cache._cp if not state.cache.load_error else None
        if control_cache is not None:
            plane, error, _cfg = control_cache.open_isolated(reloaded=True)
            if plane is not None and error is None:
                desired = _desired_enabled_relays(plane)
    finally:
        if plane is not None:
            plane.close()
    # Stop removed / re-bound relays.
    for rid, server in list(state._servers.items()):
        want = desired.get(rid)
        have = (server.server_address[0], int(server.server_address[1]))
        if want is None or want != have:
            try:
                server.shutdown()
            except Exception as exc:
                _LOG.warning("TCP relay %s shutdown failed (%s)", rid, type(exc).__name__)
            try:
                server.server_close()
            except OSError as exc:
                _LOG.warning("TCP relay %s socket close failed (%s)", rid, type(exc).__name__)
            state._servers.pop(rid, None)
    # Start newly enabled relays.
    for rid, (addr, port) in desired.items():
        if rid in state._servers:
            continue
        try:
            server = RelayServer((addr, port), state, rid)
            def run_listener(server=server):
                try:
                    server.serve_forever()
                except Exception:
                    if state.native_worker is not None:
                        state.native_ingress_failed.set()
                    raise
            thread = threading.Thread(
                target=run_listener,
                name="drlink-tcp-egress-%s" % rid[:16],
                daemon=True,
            )
            try:
                thread.start()
            except BaseException:
                # No dispatcher owns the listener if Thread.start fails.
                server.server_close()
                raise
            state._servers[rid] = server
            state._failed.pop(rid, None)
        except OSError as exc:
            failed = {"relay_id": rid, "listen": "%s:%s" % (addr, port), "error": exc.strerror or str(exc)}
            if state._failed.get(rid) != failed:
                state._failed[rid] = failed
                sys.stderr.write("ERROR: failed to bind tcp relay %s on %s:%s: %s\n" % (rid, addr, port, exc))
    for rid in set(state._failed) - set(desired):
        del state._failed[rid]


def _write_effective(state: TcpEgressState) -> None:
    run_dir = Path(ROOT + "/run/drlink/tcp-egress") if ROOT else Path("/run/drlink/tcp-egress")
    try:
        run_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    listeners = []
    for rid, server in state._servers.items():
        listeners.append(
            {
                "relay_id": rid,
                "listen": "%s:%s" % (server.server_address[0], server.server_address[1]),
            }
        )
    snap = state.cache.engine.snapshot()
    doc = {
        "healthy": bool(snap and snap.healthy),
        "load_error": None if (snap and snap.healthy) else (state.cache.load_error or "unhealthy"),
        "policy_generation": int(snap.generation) if snap else None,
        "schema_version": int(snap.schema_version) if snap else None,
        "listeners": listeners,
        "failed": sorted(state._failed.values(), key=lambda f: f["relay_id"]),
        "active_sessions": len(state._sessions),
        "relay_mode": ("worker" if state.native_broker is not None else "legacy"),
        "relay_runtime": RT.relay_runtime_snapshot(),
        "native_worker_runtime": (state.native_broker.runtime_snapshot()
            if state.native_broker is not None else None),
    }
    path = run_dir / "effective.json"
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def serve(config_path: Path, *, native_worker_executable=None, stop_event=None) -> None:
    cache = RT.PolicyCache(config_path)
    worker = (_open_native_worker(native_worker_executable, DEFAULT_MAX_CONCURRENT)
              if native_worker_executable is not None else None)
    state = thread = None
    stop = stop_event if stop_event is not None else threading.Event()
    try:
        state = TcpEgressState(cache, native_broker=worker.broker if worker is not None else None,
                               native_worker=worker,
                               native_connect_io=worker.connect_io() if worker is not None else None)

        def health_loop():
            while not stop.wait(1.0):
                try:
                    cache.reload(force=False)
                    sync_listeners(state)
                    _write_effective(state)
                except Exception as exc:
                    sys.stderr.write("tcp-egress sync error: %s\n" % exc)

        sync_listeners(state)
        _write_effective(state)
        thread = threading.Thread(target=health_loop, name="drlink-tcp-egress-sync", daemon=True)
        thread.start()
        while not stop.wait(0.5 if worker is not None else 1.0):
            if worker is not None and (not worker.healthy() or state.native_ingress_failed.is_set()):
                raise RuntimeError("native Egress worker stopped; refusing fallback")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if state is not None:
            state.shutting_down = True
        try:
            if thread is not None:
                thread.join()
            if state is not None:
                for server in list(state._servers.values()):
                    try:
                        server.shutdown()
                    except Exception as exc:
                        _LOG.warning("TCP relay shutdown failed (%s)", type(exc).__name__)
                    try:
                        server.server_close()
                    except OSError as exc:
                        _LOG.warning("TCP relay socket close failed (%s)", type(exc).__name__)
        finally:
            if worker is not None:
                worker.close()


def _select_packaged_worker(mode):
    if mode == "legacy":
        return None
    if mode != "worker":
        raise ValueError("invalid Egress relay mode")
    _load_module("drlink_egress_handoff", "drlink_egress_handoff.py")
    _load_module("drlink_egress_broker", "drlink_egress_broker.py")
    module = _load_module("drlink_egress_worker", "drlink_egress_worker.py")
    return module.packaged_worker(require_http_io=True)



def main(argv=None):
    parser = argparse.ArgumentParser(prog="drlink-tcp-egress")
    parser.add_argument(
        "--config",
        default="/etc/drlink/config.json",
        help="Path to /etc/drlink/config.json",
    )
    parser.add_argument("--relay-mode", choices=("legacy", "worker"), default="legacy",
                        help="Explicit native worker selection; legacy is rollback/default until qualification")
    args = parser.parse_args(argv)
    config_path = Path(ROOT + args.config) if ROOT and args.config.startswith("/") else Path(args.config)
    if not config_path.is_file():
        raise SystemExit("ERROR: missing config %s" % config_path)
    executable = _select_packaged_worker(args.relay_mode)
    stop = threading.Event() if executable is not None else None
    if stop is not None:
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
    serve(config_path, native_worker_executable=executable, stop_event=stop)


if __name__ == "__main__":
    main()
