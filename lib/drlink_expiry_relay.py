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
import time
from datetime import timedelta
from pathlib import Path
from typing import Iterable, Optional
from urllib.parse import quote

LOG = logging.getLogger("drlink.expiry_relay")
SOCKET_NAME = "rule-expiry-relay.sock"
STATUS_NAME = "rule-expiry.json"
ACCOUNTS = ("drlink-access", "drlink-egress")
GROUP = "drlink-state"
_MAX_REQUEST_BYTES = 4096


class ExpiryKeeper:
    """Records each Rule expiry at the moment it passes, so that access never returns with an earlier clock.

    Between two ticks it also follows the monotonic clock. When the wall clock goes back, the Rules it already
    knew are first recorded up to the time that has really passed; only then is the new wall clock accepted.
    A Rule that was changed after that is judged by the new clock alone.
    """

    TICK_SECONDS = 1.0
    TOLERANCE_SECONDS = 2.0

    def __init__(self, root: Optional[str] = None):
        self.root = root
        self.error = ""
        self._anchor = None  # (wall, monotonic) that agree with each other
        self._known = frozenset()
        self._published = None  # (monotonic, error)

    def _pending(self) -> frozenset:
        import sqlite3

        import drlink_rule_expiry as rx
        from drlink_control_db import db_path

        found = set()
        connection = sqlite3.connect("file:%s?mode=ro" % quote(str(db_path(self.root))), uri=True, timeout=5)
        try:
            for table in rx.EXPIRY_TABLES:
                found.update((table, row[0], row[1]) for row in connection.execute(
                    "SELECT id, expires_at FROM %s WHERE expires_at IS NOT NULL "
                    "AND expiry_lapsed_for IS NOT expires_at" % table))
        finally:
            connection.close()
        return frozenset(found)

    def _latch(self, now, only=None) -> None:
        from drlink_control_plane import ControlPlane

        writer = ControlPlane(self.root)
        try:
            for plane, name in writer.latch_lapsed_rules(now=now, only=only):
                LOG.info("Rule expired: %s %s", plane, name)
        finally:
            writer.close()

    def tick(self, *, monotonic: Optional[float] = None) -> None:
        import drlink_rule_expiry as rx

        wall, mono = rx.utcnow(), time.monotonic() if monotonic is None else monotonic
        try:
            if self._anchor is not None:
                passed = self._anchor[0] + timedelta(seconds=mono - self._anchor[1])
                if (passed - wall).total_seconds() > self.TOLERANCE_SECONDS:
                    LOG.warning("the clock went back from %s to %s", passed.isoformat(), wall.isoformat())
                    if any(rx.is_expired(entry[2], now=passed) for entry in self._known):
                        self._latch(passed, self._known)
            self._anchor = (wall, mono)
            self._known = self._pending()
            if any(rx.is_expired(entry[2], now=wall) for entry in self._known):
                self._latch(wall)
                self._known = self._pending()
            self.error = ""
        except Exception as exc:  # the next tick tries again from the same anchor
            if self.error != str(exc):
                LOG.error("Rule expiry could not be recorded: %s", exc)
            self.error = str(exc) or type(exc).__name__

    def publish(self) -> None:
        """What ``system diagnostics`` reads: the time and result of the last tick. Rewritten on a change and twice a
        minute, so that a keeper that stopped does not look like one that works."""
        now = time.monotonic()
        if self._published is not None and self._published[1] == self.error and now - self._published[0] < 30:
            return
        path = Path(self.root or "/") / "run" / "drlink" / STATUS_NAME
        try:
            fresh = path.with_name(path.name + ".new")
            fresh.write_text(json.dumps({"at": time.time(), "error": self.error}), encoding="utf-8")
            os.chmod(fresh, 0o644)
            os.replace(fresh, path)
            self._published = (now, self.error)
        except OSError as exc:
            LOG.debug("Rule expiry status could not be written: %s", exc)

    def run(self) -> None:
        while True:
            self.tick()
            self.publish()
            time.sleep(self.TICK_SECONDS)


def start_keeper(root: Optional[str] = None) -> ExpiryKeeper:
    keeper = ExpiryKeeper(root)
    keeper.tick()
    threading.Thread(target=keeper.run, name="drlink-expiry-keeper", daemon=True).start()
    return keeper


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

    uids = {account.pw_uid for account in pwd.getpwall() if account.pw_name in ACCOUNTS}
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
