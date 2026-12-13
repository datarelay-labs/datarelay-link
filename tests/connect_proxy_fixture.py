#!/usr/bin/env python3
"""Test-only HTTP CONNECT proxy used to prove customer-proxy chaining.

NOT a product component: it stands in for a customer's proxy on a registered
test host.  Optional Basic auth; logs one line per CONNECT (no credentials).
Usage: connect_proxy_fixture.py --listen HOST:PORT [--auth user:pass] [--log FILE]
"""
import argparse
import base64
import select
import socket
import socketserver
import sys
import threading
import time


class Handler(socketserver.StreamRequestHandler):
    def log(self, msg):
        line = "%s %s %s\n" % (time.strftime("%H:%M:%S"), self.client_address[0], msg)
        with self.server.log_lock:
            if self.server.log_path:
                with open(self.server.log_path, "a") as fh:
                    fh.write(line)
            self.server.events.append(msg)

    def handle(self):
        head = self.rfile.readline(8192).decode("latin-1").strip()
        headers = {}
        while True:
            line = self.rfile.readline(8192).decode("latin-1")
            if line in ("\r\n", "\n", ""):
                break
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        parts = head.split()
        if len(parts) < 3 or parts[0].upper() != "CONNECT":
            self.log("REJECT non-CONNECT %s" % (parts[0] if parts else "?"))
            self.wfile.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            return
        target = parts[1]
        if self.server.auth:
            want = "Basic " + base64.b64encode(self.server.auth.encode()).decode()
            if headers.get("proxy-authorization") != want:
                self.log("DENY 407 CONNECT %s" % target)
                self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                                 b"Proxy-Authenticate: Basic realm=\"fixture\"\r\n"
                                 b"Content-Length: 0\r\n\r\n")
                return
        host, _, port = target.rpartition(":")
        try:
            up = socket.create_connection((host.strip("[]"), int(port)), timeout=10)
        except OSError as exc:
            self.log("FAIL 502 CONNECT %s %s" % (target, exc.__class__.__name__))
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        self.log("OK CONNECT %s" % target)
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.wfile.flush()
        socks = [self.connection, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 120)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is self.connection else self.connection).sendall(data)
        finally:
            up.close()


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, auth=None, log_path=None):
        super().__init__(addr, Handler)
        self.auth, self.log_path = auth, log_path
        self.log_lock = threading.Lock()
        self.events = []


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True)
    ap.add_argument("--auth", default=None)
    ap.add_argument("--log", default=None)
    a = ap.parse_args(argv)
    host, _, port = a.listen.rpartition(":")
    srv = Server((host, int(port)), a.auth, a.log)
    print("connect-proxy-fixture listening on %s" % a.listen, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
