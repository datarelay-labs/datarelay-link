#!/usr/bin/env python3
"""A few slow connections must not take the management port away from all Agents."""
import http.client
import importlib.util
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_bounded_server as bounded  # noqa: E402
import frp_pki  # noqa: E402

spec = importlib.util.spec_from_file_location("allocator_slow", ROOT / "server/frp-port-allocator.py")
allocator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(allocator)


def wait(condition, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(.02)
    return condition()


class ManagementPortTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        pki = frp_pki.ensure_pki(str(Path(self.tmp.name) / "pki"), "127.0.0.1")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki["server_crt"], pki["server_key"])
        self.client = ssl.create_default_context(cafile=pki["ca_crt"])
        self.artifacts = Path(self.tmp.name) / "artifacts"
        self.artifacts.mkdir()
        patches = [mock.patch.object(allocator, "ALLOCATOR_REQUEST_TIMEOUT_SEC", 2),
                   mock.patch.object(allocator, "ALLOCATOR_ARTIFACT_TIMEOUT_SEC", 2, create=True)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.server = allocator.make_allocator_server(mock.Mock(), "127.0.0.1", 0, context)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def connect(self):
        plain = socket.create_connection(self.server.server_address, timeout=5)
        plain.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        connection = self.client.wrap_socket(plain, server_hostname="127.0.0.1")
        self.addCleanup(connection.close)
        return connection

    def ended_after(self, connection, byte):
        """Seconds until the Server gives a connection up that sends one byte again and again."""
        started = time.monotonic()
        while time.monotonic() - started < 6:
            try:
                connection.sendall(byte)
                connection.settimeout(.2)
                if connection.recv(1) == b"":
                    break
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
        return time.monotonic() - started

    def test_a_request_must_arrive_as_a_whole(self):
        for start in (b"GET /healthz HTTP/1.1\r\nX-Slow: ",
                      b"POST /v1/mgmt/heartbeat HTTP/1.1\r\nHost: a\r\nContent-Length: 500\r\n\r\n"):
            with self.subTest(start=start):
                connection = self.connect()
                connection.sendall(start)
                self.assertLess(self.ended_after(connection, b"a"), 4)

    def test_a_silent_sender_is_answered_by_a_busy_server(self):
        handler = self.server.RequestHandlerClass
        read = handler._read_exact_management_body

        def slowly(self, length):
            try:
                return read(self, length)
            except OSError:
                time.sleep(1.5)  # the worker gets no processor time before it answers
                raise
        connection = self.connect()
        with mock.patch.object(handler, "_read_exact_management_body", slowly):
            connection.sendall(b"POST /v1/ai-jobs/claim HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n{")
            self.assertTrue(connection.recv(1024).startswith(b"HTTP/1.1 400 "))

    def test_a_download_must_be_taken(self):
        name = self.artifacts / "large"
        name.write_bytes(b"x" * (32 << 20))
        with mock.patch.object(allocator.QA, "resolve_http_path", return_value=name), \
                mock.patch.object(allocator, "ALLOCATOR_MIN_BODY_RATE", 1 << 40):
            connection = self.connect()
            connection.sendall(b"GET /artifacts/large HTTP/1.1\r\nHost: a\r\n\r\n")
            self.assertTrue(connection.recv(1024))
            started = time.monotonic()
            self.assertTrue(wait(lambda: self.server._slot_sem._value == self.server.max_concurrent, 6))
            self.assertLess(time.monotonic() - started, 4)

    def test_a_large_file_gets_the_time_that_a_slow_line_needs(self):
        name = self.artifacts / "large"
        name.write_bytes(b"x" * (32 << 20))
        with mock.patch.object(allocator.QA, "resolve_http_path", return_value=name), \
                mock.patch.object(allocator, "ALLOCATOR_ARTIFACT_TIMEOUT_SEC", 1), \
                mock.patch.object(allocator, "ALLOCATOR_MIN_BODY_RATE", 1 << 18):
            connection = self.connect()
            connection.sendall(b"GET /artifacts/large HTTP/1.1\r\nHost: a\r\n\r\n")
            self.assertTrue(connection.recv(1024))
            taken = 0
            end = time.monotonic() + 3
            while time.monotonic() < end:
                taken += len(connection.recv(1 << 14))
                time.sleep(.05)
            self.assertNotEqual(self.server._slot_sem._value, self.server.max_concurrent)
            while taken < 2 << 20:
                part = connection.recv(1 << 16)
                self.assertTrue(part)
                taken += len(part)

    def test_a_request_in_time_is_answered_and_leaves_no_limit(self):
        connection = http.client.HTTPSConnection(*self.server.server_address, context=self.client, timeout=5)
        for _ in range(2):
            connection.request("GET", "/healthz")
            answer = connection.getresponse()
            self.assertEqual((answer.status, json.loads(answer.read())["status"]), (200, "ok"))
        connection.close()
        self.assertTrue(wait(lambda: not self.server._transfers))


class SourceLimitTests(unittest.TestCase):
    def test_one_address_leaves_places_to_the_others(self):
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def handle(self):
                release.wait(10)

        class Server(bounded.BoundedThreadingMixIn, HTTPServer):
            max_concurrent, max_per_source = 4, 3

        server = Server(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(release.set)
        peers = []

        def arrive(address):
            here, there = socket.socketpair()
            peers.append(here)
            self.addCleanup(here.close)
            server.process_request(there, (address, 1))
            here.settimeout(.2)
            try:
                return here.recv(1) != b""
            except (TimeoutError, socket.timeout):
                return True  # still served

        self.assertEqual([arrive("192.0.2.1") for _ in range(4)], [True, True, True, False])
        self.assertTrue(arrive("192.0.2.2"))
        release.set()
        self.assertTrue(wait(lambda: server._slot_sem._value == 4))
        self.assertTrue(wait(lambda: not server._sources))

    def test_a_frontend_on_this_host_is_no_single_address(self):
        self.assertIsNone(bounded.source_of(("127.0.0.1", 1)))
        self.assertIsNone(bounded.source_of(("::1", 1, 0, 0)))
        self.assertIsNone(bounded.source_of(("::ffff:127.0.0.1", 1, 0, 0)))
        self.assertEqual(bounded.source_of(("2001:db8::1", 1, 0, 0)), bounded.source_of(("2001:db8::2:1", 1, 0, 0)))
        self.assertNotEqual(bounded.source_of(("192.0.2.1", 1)), bounded.source_of(("192.0.2.2", 1)))

    def test_a_held_request_counts_neither_as_place_nor_for_its_address(self):
        parked, go_on, done = threading.Event(), threading.Event(), []

        class Handler(BaseHTTPRequestHandler):
            def handle(self):
                with bounded.parked_slot():
                    parked.set()
                    go_on.wait(5)
                done.append(dict(self.server._sources))

        class Server(bounded.BoundedThreadingMixIn, HTTPServer):
            max_concurrent, max_per_source = 2, 1

        server = Server(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        here, there = socket.socketpair()
        self.addCleanup(here.close)
        server.process_request(there, ("192.0.2.1", 1))
        self.assertTrue(parked.wait(5))
        self.assertEqual(server._sources, {})
        go_on.set()
        self.assertTrue(wait(lambda: done))
        self.assertEqual(list(done[0].values()), [1])
        self.assertTrue(wait(lambda: not server._sources and server._slot_sem._value == 2))


if __name__ == "__main__":
    unittest.main()
