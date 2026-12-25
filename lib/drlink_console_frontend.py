#!/usr/bin/env python3
"""Unprivileged network frontend of the optional Data Relay Link console.

This process owns the listening TCP socket, TLS and HTTP framing. It runs as a
dedicated account that cannot read Core state. Every accepted request is
rebuilt from an allowlist and passed over a private Unix socket to the console
Core process, which alone authenticates, authorizes and changes anything.

It imports nothing from Core, so a parser defect here is not a defect inside a
process that can write the Core database or restart services.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

DEFAULT_LISTEN = "127.0.0.1"
DEFAULT_PORT = 8741
DEFAULT_CORE_SOCKET = "/run/drlink-console/core.sock"

# Set only by this frontend. A client that sends them is refused, and the Core
# process accepts them only from this account over the private socket.
PEER_HEADER = "X-Drlink-Console-Peer"
TLS_HEADER = "X-Drlink-Console-Tls"

MAX_REQUEST_BYTES = 64 * 1024  # same bound as the console Core process
MAX_RESPONSE_BYTES = 64 * 1024 * 1024
MAX_TARGET_BYTES = 8192
MAX_CONNECTIONS = 64
HANDSHAKE_SECONDS = 10
IDLE_SECONDS = 30
REQUEST_READ_SECONDS = 30
# Restore and certificate operations are synchronous Core requests.
CORE_SECONDS = 1800

SINGLE_REQUEST_HEADERS = ("Cookie", "Authorization", "X-CSRF-Token", "User-Agent", "Content-Type")
# Duplicates of these are meaningful to Core, which refuses ambiguous ones.
REPEATED_REQUEST_HEADERS = ("X-Forwarded-For", "Idempotency-Key")
RESPONSE_HEADERS = (
    "Content-Type", "Cache-Control", "Set-Cookie", "Content-Security-Policy",
    "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
)


def is_loopback(value: str) -> bool:
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def bind_error(listen: str, tls_cert: Optional[str], tls_key: Optional[str]) -> Optional[str]:
    """Why this bind is refused, or None. Plain HTTP never leaves the host."""
    cert, key = str(tls_cert or "").strip(), str(tls_key or "").strip()
    if bool(cert) != bool(key):
        return "Console TLS requires both a certificate and a key."
    if not cert and not is_loopback(listen):
        return "Remote console bind requires an explicit TLS certificate and key."
    if cert and not (os.access(cert, os.R_OK) and os.access(key, os.R_OK)):
        return "Console TLS certificate/key is not readable by the console account."
    return None


class _CoreConnection(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("drlink-console", timeout=CORE_SECONDS)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.settimeout(5)
            self.sock.connect(self._path)
            self.sock.settimeout(self.timeout)
        except OSError:
            self.sock.close()
            self.sock = None
            raise


class ConsoleFrontendHandler(BaseHTTPRequestHandler):
    server_version = "DataRelayLinkWeb/3.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = IDLE_SECONDS

    def log_message(self, fmt: str, *args) -> None:
        if os.environ.get("DRLINK_WEB_QUIET") != "1":
            super().log_message(fmt, *args)

    def handle_one_request(self) -> None:
        # The socket timeout bounds one read. This bounds the whole request, so
        # a client sending a byte at a time cannot hold a connection slot.
        self._deadline = threading.Timer(REQUEST_READ_SECONDS, self._abort_read)
        self._deadline.daemon = True
        self._deadline.start()
        try:
            super().handle_one_request()
        finally:
            self._deadline.cancel()

    def _abort_read(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError):
            pass

    def _refuse(self, status: int, message: str) -> None:
        self.close_connection = True
        raw = (json.dumps({"error": message}, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def _request_body(self) -> Optional[bytes]:
        """The exact declared body, or None after a refusal was sent."""
        if self.headers.get("Transfer-Encoding") is not None:
            self._refuse(400, "Transfer-Encoding is not supported.")
            return None
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) > 1 or any(not (v.isascii() and v.isdigit()) for v in lengths):
            self._refuse(400, "Invalid Content-Length.")
            return None
        length = int(lengths[0]) if lengths else 0
        if length > MAX_REQUEST_BYTES:
            self._refuse(413, "Request body is too large.")
            return None
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            self.close_connection = True
            return None
        return body

    def _forward(self) -> None:
        if (len(self.path) > MAX_TARGET_BYTES or not self.path.startswith("/")
                or any(not 0x21 <= ord(ch) <= 0x7e for ch in self.path)):
            self._refuse(400, "Invalid request target.")
            return
        if any(self.headers.get(name) is not None for name in (PEER_HEADER, TLS_HEADER)):
            self._refuse(400, "Reserved request header.")
            return
        headers = []
        for name in SINGLE_REQUEST_HEADERS:
            values = self.headers.get_all(name) or []
            if len(values) > 1:
                self._refuse(400, "Duplicate %s header." % name)
                return
            headers.extend((name, value) for value in values)
        for name in REPEATED_REQUEST_HEADERS:
            headers.extend((name, value) for value in self.headers.get_all(name) or [])
        body = self._request_body()
        if body is None:
            return
        self._deadline.cancel()

        core = _CoreConnection(self.server.core_socket)
        sent = False
        try:
            try:
                core.connect()
                sent = True
                core.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
                core.putheader("Host", "drlink-console")
                core.putheader("Connection", "close")
                core.putheader(PEER_HEADER, str(self.client_address[0]).split("%", 1)[0])
                core.putheader(TLS_HEADER, "1" if self.server.tls else "0")
                for name, value in headers:
                    core.putheader(name, value)
                core.putheader("Content-Length", str(len(body)))
                core.endheaders(body)
                reply = core.getresponse()
                payload = reply.read(MAX_RESPONSE_BYTES + 1)
                if len(payload) > MAX_RESPONSE_BYTES:
                    raise http.client.HTTPException("oversized Core reply")
            except (OSError, ValueError, http.client.HTTPException):
                if not sent:
                    self._refuse(503, "Console Core process is not available.")
                elif self.command == "GET":
                    self._refuse(502, "Console Core process did not answer.")
                else:
                    # The change may have been committed before the reply was lost.
                    self._refuse(502, "Outcome UNKNOWN. Check the current state before retrying.")
                return
            self.send_response(reply.status)
            for name in RESPONSE_HEADERS:
                for value in reply.headers.get_all(name) or []:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        finally:
            core.close()

    do_GET = _forward
    do_POST = _forward


class ConsoleFrontend(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, core_socket: str, tls: Optional[ssl.SSLContext] = None):
        self.core_socket = core_socket
        self.tls = tls
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        if ":" in str(address[0]):
            self.address_family = socket.AF_INET6
        super().__init__(address, ConsoleFrontendHandler)

    def server_bind(self) -> None:
        # HTTPServer.server_bind does a reverse DNS lookup that can stall start.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.server_name, self.server_port = str(self.server_address[0]), self.server_address[1]

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        # The TLS handshake runs here, never in the accept loop, so one silent
        # client cannot stop the console from accepting everybody else.
        try:
            if self.tls is not None:
                request.settimeout(HANDSHAKE_SECONDS)
                request = self.tls.wrap_socket(request, server_side=True)
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            try:
                self.shutdown_request(request)
            finally:
                self._slots.release()

    def handle_error(self, request, client_address) -> None:
        # A dropped connection or failed handshake is not a console failure.
        if not isinstance(sys.exc_info()[1], (OSError, ValueError)):
            super().handle_error(request, client_address)


def create_frontend(
    *, listen: str = DEFAULT_LISTEN, port: int = DEFAULT_PORT,
    core_socket: str = DEFAULT_CORE_SOCKET,
    tls_cert: Optional[str] = None, tls_key: Optional[str] = None,
) -> ConsoleFrontend:
    refused = bind_error(listen, tls_cert, tls_key)
    if refused:
        raise ValueError(refused)
    context = None
    if tls_cert and tls_key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(tls_cert), str(tls_key))
    return ConsoleFrontend((listen, int(port)), str(Path(core_socket)), context)


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Data Relay Link console network frontend")
    parser.add_argument("--listen", default=DEFAULT_LISTEN)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--core-socket", default=DEFAULT_CORE_SOCKET)
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    args = parser.parse_args(argv)
    if os.geteuid() == 0:
        print("ERROR: the console frontend must not run as root.", file=sys.stderr)
        return 2
    try:
        server = create_frontend(
            listen=args.listen, port=args.port, core_socket=args.core_socket,
            tls_cert=args.tls_cert, tls_key=args.tls_key,
        )
    except (OSError, ValueError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
