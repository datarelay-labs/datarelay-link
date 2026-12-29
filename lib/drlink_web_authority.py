#!/usr/bin/env python3
"""Decides who may use published web services, and nothing else.

This process reads the Control DB and publishes one view per Agent to the web
relay. The relay asks it before every admission whether those views are still
the current authority. It answers yes only after looking at the database again,
so a management process that is stopped, slow or mid-upgrade changes nothing,
and an authority that cannot be read admits nobody.

It has no management function, no network access and no write access to the
database. Management commits a change first and then calls ``apply``, which
returns once connections the change no longer allows have ended.
"""
from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import selectors
import signal
import socket
import struct
import sys
import time
from pathlib import Path

LOG = logging.getLogger("drlink.web.authority")
RELAY_SOCKET = "/run/drlink-relay/control.sock"
APPLY_SOCKET = "/run/drlink-web-authority/apply.sock"
FULL_CHECK_SECONDS = 5.0
REPLY_SECONDS = 10.0
MAX_LINE = 1 << 20


class RelayLost(OSError):
    pass


class Relay:
    """The one connection to the relay."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(REPLY_SECONDS)
        self.sock.connect(str(path))
        self.buffer = b""
        self.questions = []

    def close(self):
        self.sock.close()

    def _line(self):
        while b"\n" not in self.buffer:
            part = self.sock.recv(65536)
            if not part:
                raise RelayLost(errno.EPIPE, "relay closed the connection")
            self.buffer += part
            if len(self.buffer) > MAX_LINE:
                raise RelayLost(errno.EPROTO, "relay sent an oversized message")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)

    def call(self, message):
        self.sock.sendall(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        while True:
            reply = self._line()
            if "verify" not in reply:
                break
            self.questions.append(reply["verify"])
        # Questions that came with the reply: the socket will not announce them again.
        if b"\n" in self.buffer:
            self.receive()
        return reply

    def receive(self):
        """Read what has arrived; questions are answered by the caller."""
        first = True
        while first or b"\n" in self.buffer:
            first = False
            message = self._line()
            if "verify" not in message:
                raise RelayLost(errno.EPROTO, "relay sent an unexpected message")
            self.questions.append(message["verify"])

    def answer(self, number, ok):
        self.sock.sendall(json.dumps({"op": "verified", "id": number, "ok": bool(ok)}).encode() + b"\n")


class Authority:
    def __init__(self, config_path, relay_path=RELAY_SOCKET, root=None):
        from drlink_runtime_policy import ControlPlaneCache

        self.root = Path(root or "/")
        self.relay_path = relay_path
        self.cache = ControlPlaneCache(Path(config_path), "remote")
        self.relay = None
        self.sent = {}
        self.epoch = None
        self.stamp = None
        self.problems = {}
        self.revision = None
        self.error = "not started"
        self.next_full = 0.0
        self.next_connect = 0.0

    # -- database ----------------------------------------------------------
    def _directory_stamp(self):
        from drlink_web_publication import views_dir

        stamp = []
        base = views_dir(self.root)
        for directory in (base, base / "trust"):
            try:
                for entry in os.scandir(directory):
                    info = entry.stat(follow_symlinks=False)
                    stamp.append((entry.name, info.st_ino, info.st_mtime_ns, info.st_size))
            except OSError as exc:
                stamp.append((str(directory), exc.errno))
        return tuple(sorted(stamp, key=str))

    def look(self, full=False):
        """Compile the views again if anything they depend on may have changed."""
        from drlink_control_plane import coherent_read
        from drlink_web_publication import compile_views

        if full:
            self.cache.reload(force=True)
            self.next_full = time.monotonic() + FULL_CHECK_SECONDS
        plane, problem, cfg = self.cache.snapshot()
        if plane is None or problem:
            self.stamp = None
            raise ValueError(problem or "Control DB is unavailable")
        stamp = (self.cache.fingerprint, self._directory_stamp(), cfg.get("remote_service_idle_timeout_seconds"))
        if stamp == self.stamp:
            return None
        compiled = coherent_read(lambda p: (compile_views(
            p, self.root, int(cfg.get("remote_service_idle_timeout_seconds") or 3600)), p.current_revision()))(plane)
        self.stamp = stamp
        return compiled

    # -- relay -------------------------------------------------------------
    def disconnect(self, reason):
        if self.relay is not None:
            LOG.warning("relay connection ended: %s", reason)
            self.relay.close()
        self.relay, self.sent, self.epoch = None, {}, None

    def connect(self):
        self.relay = Relay(self.relay_path)
        self.sent, self.epoch, self.stamp = {}, None, None

    def publish(self, epoch, views):
        """Bring the relay to these views. Returns how many connections ended."""
        ended = 0

        def call(message):
            nonlocal ended
            reply = self.relay.call(message)
            ended += int(reply.get("ended") or 0)
            return reply

        if epoch != self.epoch:
            reply = call({"op": "begin", "epoch": epoch})
            if not reply.get("ok"):
                raise RelayLost(errno.EPROTO, "relay refused the session: %s" % reply.get("error"))
            self.epoch, self.sent = epoch, {}
            started = True
        else:
            started = False
        for lane in [lane for lane in self.sent if lane not in views]:
            if not call({"op": "withdraw", "lane": lane}).get("ok"):
                raise RelayLost(errno.EPROTO, "relay did not confirm a withdrawal")
            del self.sent[lane]
        changed = {lane: view for lane, view in views.items() if self.sent.get(lane) != view}
        refused = {}
        for lane, view in changed.items():
            reply = call({"op": "publish", "lane": lane, "view": view})
            if reply.get("ok"):
                self.sent[lane] = view
            else:
                refused[lane] = reply.get("error")
        if refused:
            # A name moved from one Agent to another is still held there until
            # both have let go of what they lose.
            for lane in refused:
                call({"op": "publish", "lane": lane, "view": {**views[lane], "routes": []}})
            for lane in list(refused):
                reply = call({"op": "publish", "lane": lane, "view": views[lane]})
                if reply.get("ok"):
                    self.sent[lane] = views[lane]
                    del refused[lane]
        for lane, reason in refused.items():
            # Never leave a view behind that no longer matches the database.
            self.sent.pop(lane, None)
            if not call({"op": "withdraw", "lane": lane}).get("ok"):
                raise RelayLost(errno.EPROTO, "relay did not confirm a withdrawal")
            LOG.error("web lane %s refused by the relay: %s", lane, reason)
            for route in views[lane]["routes"]:
                self.problems[route["id"]] = "relay refused the Agent's view: %s" % reason
        if started and not call({"op": "sync", "lanes": sorted(self.sent)}).get("ok"):
            raise RelayLost(errno.EPROTO, "relay did not confirm the complete state")
        return ended

    def refresh(self, full=False):
        """Make the relay's views the current authority, or raise."""
        try:
            compiled = self.look(full)
            if compiled is None:
                return 0
            (epoch, views, problems), revision = compiled
            self.problems = problems
            if self.relay is None:
                self.stamp = None
                raise ValueError("web relay is not connected")
            ended = self.publish(epoch, views)
            self.revision, self.error = revision, None
            return ended
        except Exception as exc:
            self.stamp = None
            error = str(exc) or type(exc).__name__
            if error != self.error:
                LOG.error("authority cannot be verified: %s", error)
            self.error = error
            if isinstance(exc, OSError):
                self.disconnect(exc)
            raise

    def answer(self):
        """Answer waiting questions with a look at the database that begins now."""
        while self.relay is not None and self.relay.questions:
            number = self.relay.questions[-1]
            try:
                self.refresh()
                ok = True
            except OSError:
                return
            except Exception:
                ok = False
            if self.relay.questions[-1] != number:
                continue
            self.relay.questions.clear()
            try:
                self.relay.answer(number, ok)
            except OSError as exc:
                self.disconnect(exc)

    def tick(self):
        now = time.monotonic()
        if self.relay is None and now >= self.next_connect:
            try:
                self.connect()
                self.refresh(full=True)
                LOG.info("web relay connected; %d Agents published", len(self.sent))
            except Exception as exc:
                self.next_connect = now + 0.5
                if self.relay is None and str(exc) != self.error:
                    self.error = str(exc)
                    LOG.warning("web relay is not reachable: %s", exc)
        elif self.relay is not None:
            try:
                self.refresh(full=now >= self.next_full)
            except Exception:
                self.next_full = min(self.next_full, now + 1)

    # -- management --------------------------------------------------------
    def handle(self, message):
        op = message.get("op")
        if op == "apply":
            if self.relay is None:
                self.connect()
            ended = self.refresh(full=True)
            return {"ok": True, "revision": self.revision, "ended": ended, "problems": self.problems}
        if op == "status":
            state = self.relay.call({"op": "status"}) if self.relay is not None else {}
            return {"ok": True, "serving": self.relay is not None and self.error is None, "error": self.error,
                    "revision": self.revision, "problems": self.problems, "lanes": state.get("lanes", {})}
        return {"ok": False, "error": "unknown request"}


def peer_uid(conn):
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def serve(authority, listener, uids, stop, interval=0.1):
    """One thread: nothing a client does can overlap a publication."""
    listener.setblocking(False)
    while not stop():
        authority.tick()
        authority.answer()
        with selectors.DefaultSelector() as poll:
            poll.register(listener, selectors.EVENT_READ)
            if authority.relay is not None:
                poll.register(authority.relay.sock, selectors.EVENT_READ)
            ready = [key.fileobj for key, _ in poll.select(interval)]
        if authority.relay is not None and authority.relay.sock in ready:
            try:
                authority.relay.receive()
            except (OSError, ValueError) as exc:
                authority.disconnect(exc)
            authority.answer()
        if listener in ready:
            try:
                conn, _ = listener.accept()
            except OSError as exc:
                LOG.warning("management request not accepted: %s", exc)
                continue
            with conn:
                try:
                    if peer_uid(conn) not in uids:
                        continue
                    conn.settimeout(1)
                    data = b""
                    while not data.endswith(b"\n") and len(data) < 4096:
                        part = conn.recv(4096)
                        if not part:
                            break
                        data += part
                    conn.settimeout(5)
                    try:
                        reply = authority.handle(json.loads(data))
                    except OSError as exc:
                        authority.disconnect(exc)
                        reply = {"ok": False, "error": "web relay is unavailable: %s" % exc}
                    except Exception as exc:
                        reply = {"ok": False, "error": str(exc) or type(exc).__name__}
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError as exc:
                    LOG.warning("management request failed: %s", exc)


def request(op, path=APPLY_SOCKET, timeout=30.0):
    """Management side of ``handle``."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(json.dumps({"op": op}).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            part = sock.recv(65536)
            if not part:
                raise OSError(errno.EPIPE, "web authority closed the connection")
            data += part
    return json.loads(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/drlink/config.json")
    parser.add_argument("--root", default="/")
    parser.add_argument("--relay", default=RELAY_SOCKET)
    parser.add_argument("--management-uids", default="0")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("the management socket is provided by the service manager")
    listener = socket.socket(fileno=3)
    stopped = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stopped.append(1))
    serve(Authority(args.config, args.relay, args.root), listener,
          {int(u) for u in args.management_uids.split(",")}, lambda: stopped)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
