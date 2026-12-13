#!/usr/bin/env python3
"""Isolated real socket tests for the private NRA handoff, no installed service."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_egress_handoff as handoff


def tcp_pair():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=3)
        server, _ = listener.accept()
        server.settimeout(3)
        return client, server


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux Server IPC only")
class HandoffTests(unittest.TestCase):
    def test_canonical_frame(self):
        data = handoff.frame(bytes(range(1, 17)), 42, ("127.0.0.1", 1234), ("::1", 443, 0, 0))
        self.assertEqual(len(data), 75)
        self.assertEqual(data[:5], b"DRNE\x01")
        self.assertEqual(data[21:29], (42).to_bytes(8, "big"))
        self.assertEqual(data[29:34], b"\x04\x7f\x00\x00\x01")
        self.assertEqual(data[52:69], b"\x06" + bytes(15) + b"\x01")
        for bad in [("hostname", 80), ("127.0.0.1", 0), ("::1", 443, 1, 0)]:
            with self.assertRaises(ValueError):
                handoff.frame(b"x"*16, 0, bad, ("127.0.0.1", 443))
        with self.assertRaises(ValueError):
            handoff.frame(bytes(16), 0, ("127.0.0.1", 1234), ("127.0.0.1", 443))

    def test_bad_worker_uid_or_peer_consumes_both_sockets(self):
        for bad_uid in (True, False):
            sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            client_peer, client = tcp_pair()
            upstream, upstream_peer = tcp_pair()
            with sender, receiver, client_peer, client, upstream, upstream_peer:
                wrong = ("127.0.0.1", 1) if not bad_uid else upstream.getpeername()
                with self.assertRaises(PermissionError):
                    handoff.transfer(sender, client, upstream,
                        worker_uid=os.geteuid() + int(bad_uid), session=b"x"*16,
                        revision=42, client_peer=client.getpeername(), upstream_peer=wrong)
                self.assertEqual(client.fileno(), -1)
                self.assertEqual(upstream.fileno(), -1)
                receiver.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    receiver.recv(1)
                self.assertEqual(client_peer.recv(1), b"")
                self.assertEqual(upstream_peer.recv(1), b"")

    def test_python_to_rust_descriptor_transfer(self):
        probe = os.environ.get("DRLINK_NRA_IPC_PROBE")
        if not probe:
            self.skipTest("set DRLINK_NRA_IPC_PROBE to built Rust test example")
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        client_peer, client = tcp_pair()
        upstream, upstream_peer = tcp_pair()
        with sender, receiver, client_peer, client, upstream, upstream_peer:
            handoff.transfer(sender, client, upstream, worker_uid=os.geteuid(),
                session=b"x"*16, revision=42, client_peer=client.getpeername(),
                upstream_peer=upstream.getpeername())
            self.assertEqual(client.fileno(), -1)
            self.assertEqual(upstream.fileno(), -1)
            client_peer.sendall(b"test")
            result = subprocess.run([probe, str(receiver.fileno()), str(os.geteuid())],
                pass_fds=(receiver.fileno(),), capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "NRA_IPC_TRANSFER=PASS")
            self.assertEqual(upstream_peer.recv(4), b"test")
            self.assertEqual(client_peer.recv(4), b"okay")


if __name__ == "__main__":
    unittest.main()

