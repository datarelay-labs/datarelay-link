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

    def _session(self, *, authorize):
        probe = os.environ.get("DRLINK_NRA_IPC_PROBE")
        if not probe:
            self.skipTest("set DRLINK_NRA_IPC_PROBE to built Rust test example")
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        client_peer, client = tcp_pair()
        upstream, upstream_peer = tcp_pair()
        for sock in (sender, receiver, client_peer, client, upstream, upstream_peer):
            self.addCleanup(sock.close)
        cp, up = client.getpeername(), upstream.getpeername()
        broker = handoff.BrokerSession(sender, worker_uid=os.geteuid(),
            session=b"x"*16, revision=42, client_peer=cp, upstream_peer=up,
            authorize=authorize)
        handoff.transfer(sender, client, upstream, worker_uid=os.geteuid(),
            session=b"x"*16, revision=42, client_peer=cp, upstream_peer=up)
        process = subprocess.Popen([probe, str(receiver.fileno()), str(os.geteuid()), "session"],
            pass_fds=(receiver.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        receiver.close()
        def cleanup():
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=3)
        self.addCleanup(cleanup)
        return broker, client_peer, upstream_peer, process

    def _step(self, broker):
        import select
        ready, _, _ = select.select([broker.channel], [], [], 3)
        self.assertTrue(ready, "worker control record timed out")
        return broker.step()

    def _result(self, process):
        stdout, stderr = process.communicate(timeout=4)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertTrue(stdout.startswith("NRA_SESSION="), stdout)
        return stdout

    def test_session_initial_deny_never_forwards(self):
        broker, client, origin, process = self._session(authorize=lambda *_: None)
        client.sendall(b"must not forward")
        self.assertIsNone(self._step(broker))
        receipt = self._step(broker)
        self.assertEqual(receipt["outcome"], 3)
        self.assertEqual(receipt["upstream_bytes"], 0)
        self.assertEqual(origin.recv(1), b"")
        self.assertIn("PolicyRevoked", self._result(process))

    def test_session_fresh_revision_and_periodic_revocation(self):
        calls = []
        def authorize(cp, up, rev):
            calls.append((cp, up, rev))
            return 43 if len(calls) == 1 else None
        broker, client, origin, process = self._session(authorize=authorize)
        self.assertIsNone(self._step(broker))
        client.sendall(b"okay")
        self.assertEqual(origin.recv(4), b"okay")
        self.assertIsNone(self._step(broker))
        receipt = self._step(broker)
        self.assertEqual([c[2] for c in calls], [42, 43])
        self.assertEqual(calls[0][:2], calls[1][:2])
        self.assertEqual(receipt["outcome"], 3)
        self.assertEqual(receipt["upstream_bytes"], 4)
        self.assertEqual(receipt["revision"], 43)
        self.assertIn("PolicyRevoked", self._result(process))

    def test_session_broker_disconnect_revokes_live_stream(self):
        broker, client, origin, process = self._session(authorize=lambda *args: args[-1])
        self.assertIsNone(self._step(broker))
        client.sendall(b"okay")
        self.assertEqual(origin.recv(4), b"okay")
        broker.close()
        self.assertEqual(origin.recv(1), b"")
        result = self._result(process)
        self.assertIn("PolicyRevoked", result)
        self.assertIn("queued=false", result)

    def test_session_half_close_and_terminal_byte_receipt(self):
        broker, client, origin, process = self._session(authorize=lambda *args: args[-1])
        self.assertIsNone(self._step(broker))
        client.sendall(b"abcd")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(4), b"abcd")
        self.assertEqual(origin.recv(1), b"")
        origin.sendall(b"xyz")
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(3), b"xyz")
        self.assertEqual(client.recv(1), b"")
        receipt = self._step(broker)
        while receipt is None:
            receipt = self._step(broker)
        self.assertIn(receipt["outcome"], (0, 1))
        self.assertEqual((receipt["upstream_bytes"], receipt["downstream_bytes"]), (4, 3))
        self.assertIn("queued=true", self._result(process))

    def test_session_stale_and_replayed_response_fail_closed(self):
        for scenario in ("stale", "replay"):
            with self.subTest(scenario=scenario):
                broker, client, origin, process = self._session(authorize=lambda *args: args[-1])
                if scenario == "replay":
                    self.assertIsNone(self._step(broker))
                    client.sendall(b"okay")
                    self.assertEqual(origin.recv(4), b"okay")
                broker.channel.settimeout(2)
                check = broker.channel.recv(handoff.CONTROL_LEN)
                self.assertEqual(check[5], handoff.CHECK)
                response = bytearray(check)
                response[5] = handoff.ALLOW
                if scenario == "stale":
                    response[30:38] = (41).to_bytes(8, "big")
                else:
                    response[22:30] = (1).to_bytes(8, "big")
                broker.channel.sendall(response)
                # The fixture bypassed the broker's normal step; parse only
                # the raw terminal receipt to verify the worker's rejection.
                result = broker.channel.recv(handoff.CONTROL_LEN)
                self.assertEqual(result[5], handoff.RECEIPT)
                self.assertEqual(result[38], 3)
                self.assertEqual(origin.recv(1), b"")
                self.assertIn("PolicyRevoked", self._result(process))

    def test_session_missing_authority_reply_times_out(self):
        broker, client, origin, process = self._session(authorize=lambda *_: 42)
        client.sendall(b"must not forward")
        broker.channel.settimeout(2)
        check = broker.channel.recv(handoff.CONTROL_LEN)
        self.assertEqual(check[5], handoff.CHECK)
        receipt = broker.channel.recv(handoff.CONTROL_LEN)
        self.assertEqual(receipt[5], handoff.RECEIPT)
        self.assertEqual(receipt[38], 3)
        self.assertEqual(receipt[39:47], bytes(8))
        self.assertEqual(origin.recv(1), b"")
        self.assertIn("PolicyRevoked", self._result(process))

    def test_session_unsolicited_rights_are_closed_and_revoke(self):
        import array
        broker, client, origin, process = self._session(authorize=lambda *args: args[-1])
        self.assertIsNone(self._step(broker))
        client.sendall(b"okay")
        self.assertEqual(origin.recv(4), b"okay")
        peer, attached = tcp_pair()
        with peer, attached:
            broker.channel.sendmsg([bytes(handoff.CONTROL_LEN)],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [attached.fileno()]))])
            attached.close()
            self.assertEqual(peer.recv(1), b"")
        broker.channel.settimeout(2)
        receipt = broker.channel.recv(handoff.CONTROL_LEN)
        self.assertEqual(receipt[5], handoff.RECEIPT)
        self.assertEqual(receipt[38], 3)
        self.assertEqual(origin.recv(1), b"")
        self.assertIn("PolicyRevoked", self._result(process))


if __name__ == "__main__":
    unittest.main()

