#!/usr/bin/env python3
"""The access decision service goes on when a connection it just gave up, or one that fails, has something to read."""
from __future__ import annotations

import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_bounded_server as bs  # noqa: E402


class Application:
    """Answers every request; ``hold`` keeps the server between two turns."""

    def __init__(self):
        self.running, self.held = threading.Event(), threading.Event()
        self.running.set()

    def attach(self, server):
        self.server = server

    def close(self):
        pass

    def request(self, req):
        self.server.reply(req, 200 if req.body is not None else 400, {})

    def tick(self, _now):
        if not self.running.is_set():
            self.held.set()
            self.running.wait(10)
            self.held.clear()
        return 0.05


class Overload(unittest.TestCase):
    def setUp(self):
        self.app = Application()
        self.server = bs.CallbackServer(("127.0.0.1", 0), self.app)
        self.addCleanup(self.server.server_close)
        self.server.max_incomplete = 1
        self.failure = None

        def run():
            try:
                self.server.serve_forever(0.05)
            except BaseException as exc:  # what would end the service
                self.failure = exc

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.app.running.set()
        if self.thread.is_alive():
            self.server.shutdown()
        self.thread.join(5)

    def connect(self, data=b""):
        sock = socket.create_connection(self.server.server_address, timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(data)
        return sock

    def pause(self):
        self.app.running.clear()
        self.assertTrue(self.app.held.wait(5))

    def answered(self):
        sock = self.connect(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}")
        return sock.recv(100).startswith(b"HTTP/1.1 200")

    def test_the_oldest_connection_is_given_up_while_it_has_data(self):
        for started in (b"POST / HTTP/1.1\r\n", b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n{"):
            with self.subTest(started=started):
                oldest = self.connect(started)
                self.assertTrue(self.answered())
                self.pause()
                newer = self.connect(b"POST")
                oldest.sendall(b"x")
                self.app.running.set()
                self.assertTrue(self.answered(), self.failure)
                self.assertIsNone(self.failure)
                newer.close()

    def test_a_failure_with_one_connection_ends_only_that_one(self):
        broken = self.connect(b"POST")
        self.assertTrue(self.answered())
        with mock.patch.object(bs.CallbackRequest, "feed", side_effect=RuntimeError("defect")):
            try:
                broken.sendall(b"x")
                left = broken.recv(10)
            except (ConnectionResetError, BrokenPipeError):
                left = b""  # the server can have read the first bytes only now, and ended the connection before these
            self.assertEqual(left, b"")
        self.assertTrue(self.answered(), self.failure)


if __name__ == "__main__":
    unittest.main()
