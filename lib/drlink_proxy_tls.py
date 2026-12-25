#!/usr/bin/env python3
"""TLS front for the Controlled Egress proxy (client -> proxy hop only).

Proxy User passwords travel in ``Proxy-Authorization: Basic``, which is readable
on a plain HTTP proxy connection. This module terminates TLS for the hop between
the client and the proxy and hands the gateway an ordinary stream socket. It
never looks at, terminates or intercepts the application TLS inside a CONNECT
tunnel: those bytes are relayed as they arrive.
"""
from __future__ import annotations

import json
import os
import select
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

DEFAULT_TLS_PORT = 6104
DEFAULT_CERT = "/etc/drlink/egress-tls/server.crt"
DEFAULT_KEY = "/etc/drlink/egress-tls/server.key"
HANDSHAKE_TIMEOUT = 10.0
FLUSH_TIMEOUT = 30.0
CHUNK = 65536
MAX_BUFFER = 256 * 1024
MAX_WRITES_PER_TURN = 16
CONNECT_ESTABLISHED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
AUTHENTICATE_HEADER = 'Proxy-Authenticate: Basic realm="Data Relay Link", charset="UTF-8"\r\n'
CHALLENGE_BODY = b"proxy authentication required\n"
# The answer to a first request without credentials. The connection stays open for the
# second one: curl 8.18 (observed: git and curl of Ubuntu 26.04) cannot connect to an
# HTTPS proxy again after a 407 that closes the connection.
CHALLENGE_KEPT_OPEN = (
    "HTTP/1.1 407 Proxy Authentication Required\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "Content-Length: %d\r\n"
    "Connection: keep-alive\r\n"
    "Proxy-Connection: keep-alive\r\n"
    "%s\r\n" % (len(CHALLENGE_BODY), AUTHENTICATE_HEADER)
).encode("ascii") + CHALLENGE_BODY


class ProxyTlsError(Exception):
    pass


def tls_settings(cfg: Optional[dict]) -> dict[str, Any]:
    """Return ``{"port", "cert", "key"}`` for the TLS proxy port."""
    data = cfg if isinstance(cfg, dict) else {}
    raw = data.get("egress_tls_listen_port")
    env = os.environ.get("FRP_EGRESS_TLS_LISTEN_PORT", "").strip()
    if env:
        raw = env
    if raw is None or str(raw).strip() == "":
        raw = DEFAULT_TLS_PORT
    try:
        port = int(raw)
    except (TypeError, ValueError) as exc:
        raise ProxyTlsError("egress_tls_listen_port is not a number") from exc
    if not 1 <= port <= 65535:
        raise ProxyTlsError("egress_tls_listen_port is out of range")
    root = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")

    def rooted(value: str) -> str:
        if root and value.startswith("/") and not value.startswith(root):
            return root.rstrip("/") + value
        return value

    return {
        "port": port,
        "cert": rooted(str(data.get("egress_tls_cert") or DEFAULT_CERT)),
        "key": rooted(str(data.get("egress_tls_key") or DEFAULT_KEY)),
    }


def proxy_endpoint(root: Optional[str] = None) -> dict[str, Any]:
    """Describe the TLS proxy port for the CLI and Web: address, state, error.

    ``state`` is what the running gateway last reported, or ``unknown``.
    """
    base = Path(root or "/")

    def read(name: str) -> dict[str, Any]:
        try:
            data = json.loads((base / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    config = read("etc/drlink/config.json")
    live = read("run/drlink/egress/effective.json").get("proxy_tls")
    live = live if isinstance(live, dict) else {}
    host = str(config.get("public_hostname") or config.get("public_host") or "")
    try:
        port = tls_settings(config)["port"]
    except ProxyTlsError as exc:
        return {"address": None, "port": None, "state": "error", "error": str(exc)}
    state = live.get("state")
    return {
        "address": "https://%s:%d" % (host or "<SERVER>", port),
        "port": port,
        "state": state if state in ("listening", "off", "error") else "unknown",
        "error": str(live.get("error") or "") if state == "error" else "",
    }


def server_context(cert: str, key: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    context.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    try:
        context.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    try:
        context.load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as exc:
        raise ProxyTlsError(
            "TLS certificate or key for the proxy port cannot be loaded: %s"
            % (getattr(exc, "strerror", None) or type(exc).__name__)
        ) from exc
    return context


def certificate_stamp(cert: str, key: str) -> Optional[tuple]:
    """Identify the files on disk so a replaced certificate is picked up."""
    out = []
    for path in (cert, key):
        try:
            info = os.stat(path)
        except OSError:
            return None
        out.append((info.st_ino, info.st_mtime_ns, info.st_size))
    return tuple(out)


def accept_tls(
    context: ssl.SSLContext, raw: socket.socket, *, timeout: float = HANDSHAKE_TIMEOUT
) -> ssl.SSLSocket:
    """Finish a server handshake within one overall deadline.

    A per-read timeout would let a client hold a slot by sending one byte at a
    time, so the deadline covers the whole handshake.
    """
    raw.setblocking(False)
    tls = context.wrap_socket(
        raw, server_side=True, do_handshake_on_connect=False, suppress_ragged_eofs=True
    )
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                tls.do_handshake()
                return tls
            except ssl.SSLWantReadError:
                readers, writers = [tls], []
            except ssl.SSLWantWriteError:
                readers, writers = [], [tls]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProxyTlsError("TLS handshake timed out")
            ready = select.select(readers, writers, [], remaining)
            if not ready[0] and not ready[1]:
                raise ProxyTlsError("TLS handshake timed out")
    except ProxyTlsError:
        tls.close()
        raise
    except (OSError, ValueError) as exc:
        tls.close()
        raise ProxyTlsError("TLS handshake failed") from exc


class _RecordFramer:
    """Send each record of the tunnelled TLS session in TLS records of its own.

    A CONNECT client runs its own TLS inside this TLS. Some client libraries
    (observed: git with libcurl-gnutls 8.5) take one inner record, leave the next
    one decrypted in memory and then wait for the socket, which has nothing more
    to deliver, so the transfer hangs. Not packing two inner records into one
    outer record avoids that. Only the 5-byte record header is read, never the
    encrypted content; a stream that is not TLS is passed on unchanged.
    """

    def __init__(self) -> None:
        self.seen = 0          # bytes of the CONNECT answer matched so far
        self.answer: Optional[bytes] = None
        self.framing: Optional[bool] = None
        self.left = 0          # bytes left of the current inner record

    def limit(self, data: bytearray, more_expected: bool) -> int:
        """How many bytes of ``data`` may go out in the next write."""
        if self.framing is None:
            for answer in (self.answer,) if self.answer else (CONNECT_ESTABLISHED, CHALLENGE_KEPT_OPEN):
                wanted = answer[self.seen:]
                if bytes(data[: len(wanted)]) == wanted:
                    self.answer = answer
                    return len(wanted)
            self.framing = False
        if not self.framing:
            return len(data)
        if self.left == 0:
            if len(data) < 5:
                if more_expected:
                    return 0
                self.framing = False
                return len(data)
            if not (20 <= data[0] <= 24 and data[1] == 3):
                self.framing = False
                return len(data)
            self.left = 5 + int.from_bytes(data[3:5], "big")
        return min(self.left, len(data))

    def sent(self, count: int) -> None:
        if self.framing is None:
            self.seen += count
            if self.seen >= len(self.answer or b""):
                if self.answer == CONNECT_ESTABLISHED:
                    self.framing = True
                self.seen, self.answer = 0, None  # after a challenge, another answer follows
        elif self.framing:
            self.left -= count


def pump(tls: ssl.SSLSocket, inner: socket.socket, finished: threading.Event) -> None:
    """Copy bytes between the TLS client and the gateway's stream socket.

    Every TLS call happens in this one thread. A full buffer stops reading from
    the side that fills it, so a slow peer slows the other side down instead of
    growing memory.
    """
    tls.setblocking(False)
    inner.setblocking(False)
    to_gateway = bytearray()
    to_client = bytearray()
    framer = _RecordFramer()
    client_open = True      # the client may still send
    gateway_open = True     # the gateway may still send
    gateway_reads = True    # the gateway still accepts bytes
    read_wants_write = False
    write_wants_read = False
    close_sent = False
    flush_deadline: Optional[float] = None
    try:
        while True:
            now = time.monotonic()
            if finished.is_set() and flush_deadline is None:
                flush_deadline = now + FLUSH_TIMEOUT
            if flush_deadline is not None and now >= flush_deadline:
                return
            if not gateway_open and not to_client:
                if not close_sent:
                    # Tell the client the response ended here rather than being cut.
                    try:
                        tls.unwrap()
                    except (OSError, ValueError):
                        pass
                    close_sent = True
                if finished.is_set() or not client_open or not gateway_reads:
                    return
            if not client_open and not to_gateway and gateway_reads:
                try:
                    inner.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                gateway_reads = False

            # Reading goes on after close_notify was sent: TLS closes each direction
            # separately, and the client's own close ends the gateway's wait.
            can_read_tls = client_open and gateway_reads and len(to_gateway) < MAX_BUFFER
            readers = []
            writers = []
            if can_read_tls:
                (writers if read_wants_write else readers).append(tls)
            can_send = bool(to_client) and framer.limit(to_client, gateway_open) > 0
            if can_send:
                target = readers if write_wants_read else writers
                if tls not in target:
                    target.append(tls)
            if gateway_open and len(to_client) < MAX_BUFFER:
                readers.append(inner)
            if to_gateway and gateway_reads:
                writers.append(inner)
            pending = can_read_tls and tls.pending() > 0
            if pending:
                wait = 0.0
            elif gateway_open:
                wait = 0.5
            else:
                wait = 0.05
            if readers or writers:
                readable, writable, _ = select.select(readers, writers, [], wait)
            else:
                readable, writable = [], []
                time.sleep(wait)

            if can_read_tls and (pending or tls in readable or tls in writable):
                read_wants_write = False
                try:
                    data = tls.recv(CHUNK)
                    if data:
                        to_gateway.extend(data)
                    else:
                        client_open = False
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLWantWriteError:
                    read_wants_write = True
                except ssl.SSLZeroReturnError:
                    client_open = False
                except (OSError, ValueError):
                    return
            if can_send and (tls in writable or tls in readable):
                write_wants_read = False
                try:
                    for _ in range(MAX_WRITES_PER_TURN):
                        size = framer.limit(to_client, gateway_open) if to_client else 0
                        if size <= 0:
                            break
                        sent = tls.send(memoryview(bytes(to_client[:size])))
                        framer.sent(sent)
                        del to_client[:sent]
                except ssl.SSLWantWriteError:
                    pass
                except ssl.SSLWantReadError:
                    write_wants_read = True
                except (OSError, ValueError):
                    return
            if inner in readable:
                try:
                    data = inner.recv(CHUNK)
                    if data:
                        to_client.extend(data)
                    else:
                        gateway_open = False
                except BlockingIOError:
                    pass
                except OSError:
                    gateway_open = False
            if inner in writable and to_gateway:
                try:
                    sent = inner.send(to_gateway)
                    del to_gateway[:sent]
                except BlockingIOError:
                    pass
                except OSError:
                    # The gateway finished with this request; drop the rest.
                    gateway_reads = False
                    to_gateway.clear()
    finally:
        for sock in (tls, inner):
            try:
                sock.close()
            except OSError:
                pass


def serve_tls_client(
    tls: ssl.SSLSocket,
    handle: Callable[[socket.socket], None],
    *,
    stream_timeout: float,
) -> None:
    """Run ``handle`` on a stream carrying the decrypted proxy conversation."""
    try:
        gateway_side, pump_side = socket.socketpair()
    except OSError:
        tls.close()
        raise
    finished = threading.Event()
    worker = threading.Thread(
        target=pump, args=(tls, pump_side, finished), name="egress-tls-pump", daemon=True
    )
    try:
        worker.start()
    except RuntimeError:
        for sock in (tls, gateway_side, pump_side):
            sock.close()
        raise
    try:
        gateway_side.settimeout(stream_timeout)
        handle(gateway_side)
    finally:
        try:
            gateway_side.close()
        except OSError:
            pass
        finished.set()
        worker.join(FLUSH_TIMEOUT + 5.0)
