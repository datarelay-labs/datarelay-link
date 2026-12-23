"""Root-side relay for the first observation of a lapsed Rule.

The enforcement services (``drlink-access``, ``drlink-egress``, ``drlink-tcp-egress``) run as unprivileged accounts
on a read-only Control DB, so they cannot write the ``rule-expiry-observed`` audit event themselves. They ask the
management service over a private Unix socket (same JSON-line and SO_PEERCRED pattern as the MCP full-control
socket). It never trusts the request: it re-reads the Rule from the Control DB and records the event only if that
exact Rule is enabled and its stored expiry has passed. The audit write itself is the existing
``ControlPlane.record_rule_expiry_observed``. While management is stopped only the audit event is missing; the
decision was made without it.
"""
from __future__ import annotations

import grp
import json
import logging
import os
import socket
import socketserver
import struct
import threading
from pathlib import Path
from typing import Iterable, Optional

LOG = logging.getLogger("drlink.expiry_relay")
SOCKET_NAME = "rule-expiry-relay.sock"
ACCOUNTS = ("drlink-access", "drlink-egress")
GROUP = "drlink-state"
_MAX_REQUEST_BYTES = 4096


class RelayUnavailable(OSError):
    """The relay could not be reached or answered with an error."""


def socket_path(root: Optional[str] = None) -> str:
    return str(Path(root or "/") / "run" / "drlink" / SOCKET_NAME)


def _peer_uid(connection: socket.socket) -> Optional[int]:
    try:
        creds = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("3i", creds)[1]
    except (OSError, AttributeError, struct.error):
        return None


class _Handler(socketserver.StreamRequestHandler):
    def _reply(self, message: dict) -> None:
        try:
            self.wfile.write(json.dumps(message).encode("utf-8") + b"\n")
        except OSError:
            pass

    def handle(self) -> None:
        if _peer_uid(self.request) not in self.server.allowed_uids:
            self._reply({"error": "peer not allowed"})
            return
        try:
            line = self.rfile.readline(_MAX_REQUEST_BYTES + 1)
            if not line or len(line) > _MAX_REQUEST_BYTES:
                raise ValueError("invalid request")
            request = json.loads(line.decode("utf-8"))
            plane, rule, expires_at = (str(request[key]) for key in ("plane", "rule", "expires_at"))
            from drlink_control_plane import ControlPlane

            writer = ControlPlane(self.server.root)
            try:
                recorded = writer.record_rule_expiry_observed_if_lapsed(plane, rule, expires_at)
            finally:
                writer.close()
            self._reply({"recorded": bool(recorded)})
        except Exception as exc:  # the relay must never take the management service down
            LOG.warning("rule-expiry relay request failed: %s", exc)
            self._reply({"error": "request failed"})


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


def serve(
    root: Optional[str] = None,
    *,
    allowed_uids: Optional[Iterable[int]] = None,
    group: Optional[str] = None,
) -> _Server:
    """Serve the relay on ``socket_path(root)`` from a background thread (the management service calls this).

    The socket is 0660 owned by root and ``group`` so only root and the enforcement accounts can connect;
    ``allowed_uids`` re-checks the peer with SO_PEERCRED.
    """
    path = socket_path(root)
    if os.path.lexists(path):
        os.unlink(path)
    previous = os.umask(0o117)
    try:
        server = _Server(path, _Handler)
    finally:
        os.umask(previous)
    if group:
        os.chown(path, -1, grp.getgrnam(group).gr_gid)
    os.chmod(path, 0o660)
    server.root = root
    server.allowed_uids = frozenset(allowed_uids) if allowed_uids is not None else frozenset({os.geteuid()})
    threading.Thread(target=server.serve_forever, name="drlink-expiry-relay", daemon=True).start()
    return server


def start(root: Optional[str] = None) -> Optional[_Server]:
    """Serve the enforcement accounts of this host. Never keeps the caller from starting."""
    import pwd

    uids = set()
    for name in ACCOUNTS:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            continue
    if not uids or not os.path.isdir(os.path.dirname(socket_path(root))):
        return None
    try:
        return serve(root, allowed_uids={0, *uids}, group=GROUP)
    except (OSError, KeyError) as exc:
        LOG.warning("rule-expiry relay not started: %s", exc)
        return None


def observe(path: str, plane: str, rule_name: str, expires_at: str, *, timeout: float = 1.0) -> bool:
    """Ask the relay to record a lapsed Rule. True only for the first recorded observation."""
    payload = json.dumps({"plane": plane, "rule": rule_name, "expires_at": expires_at}).encode("utf-8") + b"\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(path)
            connection.sendall(payload)
            reply = json.loads(connection.makefile("rb").readline(_MAX_REQUEST_BYTES + 1).decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise RelayUnavailable("rule-expiry relay unavailable: %s" % exc) from None
    if not isinstance(reply, dict) or "recorded" not in reply:
        raise RelayUnavailable("rule-expiry relay refused: %s" % (reply or {}).get("error", "no answer"))
    return bool(reply["recorded"])
