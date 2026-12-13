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

    def _listener(self, limit, worker_uid=None):
        import tempfile
        probe = os.environ.get("DRLINK_NRA_IPC_PROBE")
        if not probe:
            self.skipTest("set DRLINK_NRA_IPC_PROBE to built Rust test example")
        directory = tempfile.TemporaryDirectory(prefix="nra-ipc-")
        self.addCleanup(directory.cleanup)
        path = str(Path(directory.name) / "worker.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(path)
        listener.listen(8)
        stop, stop_child = socket.socketpair()
        stop_child.setblocking(False)
        for sock in (listener, stop, stop_child):
            self.addCleanup(sock.close)
        uid = os.geteuid() if worker_uid is None else worker_uid
        process = subprocess.Popen(
            [probe, str(listener.fileno()), str(uid), "listener",
             str(stop_child.fileno()), str(limit)],
            pass_fds=(listener.fileno(), stop_child.fileno()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        listener.close()
        stop_child.close()
        def cleanup():
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=3)
        self.addCleanup(cleanup)
        return path, stop, process

    def _listener_broker(self, path, session):
        sender = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(sender.close)
        sender.settimeout(3)
        sender.connect(path)
        client_peer, client = tcp_pair()
        upstream, upstream_peer = tcp_pair()
        for sock in (client_peer, client, upstream, upstream_peer):
            self.addCleanup(sock.close)
        cp, up = client.getpeername(), upstream.getpeername()
        broker = handoff.BrokerSession(sender, worker_uid=os.geteuid(),
            session=session, revision=42, client_peer=cp, upstream_peer=up,
            authorize=lambda *args: args[-1])
        handoff.transfer(sender, client, upstream, worker_uid=os.geteuid(),
            session=session, revision=42, client_peer=cp, upstream_peer=up)
        return broker, client_peer, upstream_peer

    def _listener_result(self, stop, process):
        stop.sendall(b"s")
        stdout, stderr = process.communicate(timeout=5)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertTrue(stdout.startswith("NRA_LISTENER "), stdout)
        return dict((k, int(v)) for k, v in
                    (item.split("=", 1) for item in stdout.split()[1:]))

    def test_listener_two_sessions_capacity_and_graceful_stop(self):
        path, stop, process = self._listener(2)
        sessions = [self._listener_broker(path, bytes([i])*16) for i in (1, 2)]
        for broker, client, origin in sessions:
            self.assertIsNone(self._step(broker))
            client.sendall(b"ping")
            self.assertEqual(origin.recv(4), b"ping")
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as excess:
            excess.settimeout(3)
            excess.connect(path)
            self.assertEqual(excess.recv(1), b"")
        stats = self._listener_result(stop, process)
        for broker, client, origin in sessions:
            self.assertEqual(origin.recv(1), b"")
            receipt = self._step(broker)
            self.assertEqual(receipt["outcome"], 3)
            self.assertEqual(receipt["upstream_bytes"], 4)
        self.assertEqual(stats, dict(accepted=3, rejected_peer=0,
            rejected_capacity=1, completed=2, receipts_queued=2, failed=0))

    def test_listener_duplicate_live_session_rejected(self):
        path, stop, process = self._listener(2)
        broker, client, origin = self._listener_broker(path, b"a"*16)
        self.assertIsNone(self._step(broker))
        duplicate, dup_client, dup_origin = self._listener_broker(path, b"a"*16)
        self.assertEqual(dup_origin.recv(1), b"")
        self.assertEqual(dup_client.recv(1), b"")
        client.sendall(b"good")
        self.assertEqual(origin.recv(4), b"good")
        stats = self._listener_result(stop, process)
        self.assertEqual(self._step(broker)["outcome"], 3)
        self.assertEqual(stats["completed"], 1)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["accepted"], 2)

    def test_listener_wrong_broker_uid_rejected_before_handoff(self):
        path, stop, process = self._listener(1, worker_uid=os.geteuid()+1)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as bad:
            bad.settimeout(3)
            bad.connect(path)
            self.assertEqual(bad.recv(1), b"")
        stats = self._listener_result(stop, process)
        self.assertEqual(stats["rejected_peer"], 1)
        self.assertEqual(stats["completed"], 0)
        self.assertEqual(stats["failed"], 0)

    def test_coordinator_parallel_policy_and_terminal_cleanup(self):
        import queue
        import threading
        from drlink_egress_broker import BrokerCoordinator
        path, stop, process = self._listener(4)
        coordinator = BrokerCoordinator(max_sessions=2, policy_workers=2, completion_workers=1,
                                        decision_timeout=0.8, control_timeout=3)
        self.addCleanup(coordinator.close)
        outcomes = queue.Queue()
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        slow, slow_client, slow_origin = self._listener_broker(path, b"s"*16)
        def slow_auth(*args):
            entered.set()
            if not release.wait(2):
                return None
            return args[-1]
        slow.authorize = slow_auth
        self.assertTrue(coordinator.submit(slow, lambda r: outcomes.put(("slow", r))))
        self.assertTrue(entered.wait(2))
        fast, client, origin = self._listener_broker(path, b"f"*16)
        self.assertTrue(coordinator.submit(fast, lambda r: outcomes.put(("fast", r))))
        client.sendall(b"ping")
        client.shutdown(socket.SHUT_WR)
        self.assertEqual(origin.recv(4), b"ping")
        self.assertEqual(origin.recv(1), b"")
        origin.shutdown(socket.SHUT_WR)
        self.assertEqual(client.recv(1), b"")
        name, receipt = outcomes.get(timeout=2)
        self.assertEqual(name, "fast")
        self.assertEqual(receipt["upstream_bytes"], 4)
        release.set()
        slow_client.sendall(b"slow")
        slow_client.shutdown(socket.SHUT_WR)
        self.assertEqual(slow_origin.recv(4), b"slow")
        self.assertEqual(slow_origin.recv(1), b"")
        slow_origin.shutdown(socket.SHUT_WR)
        self.assertEqual(slow_client.recv(1), b"")
        self.assertEqual(outcomes.get(timeout=2)[0], "slow")
        coordinator.close()
        stats = self._listener_result(stop, process)
        self.assertEqual(stats["completed"], 2)

    def test_coordinator_capacity_timeout_and_shutdown(self):
        import queue
        import threading
        from drlink_egress_broker import BrokerCoordinator
        path, stop, process = self._listener(4)
        coordinator = BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1,
                                        decision_timeout=0.15, control_timeout=3)
        self.addCleanup(coordinator.close)
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        outcomes = queue.Queue()
        broker, client, origin = self._listener_broker(path, b"1"*16)
        def stuck(*args):
            entered.set()
            release.wait(2)
            return args[-1]
        broker.authorize = stuck
        self.assertTrue(coordinator.submit(broker, outcomes.put))
        self.assertTrue(entered.wait(2))
        other, oc, oo = self._listener_broker(path, b"2"*16)
        self.assertFalse(coordinator.submit(other, outcomes.put))
        other.close()
        self.assertIsNone(outcomes.get(timeout=2))
        self.assertEqual(origin.recv(1), b"")
        self.assertEqual(oo.recv(1), b"")
        release.set()
        coordinator.close()
        self.assertTrue(outcomes.empty())
        stats = self._listener_result(stop, process)
        self.assertEqual(stats["completed"], 2)

    def test_coordinator_immediate_shutdown_completes_every_admitted_slot(self):
        import queue
        from drlink_egress_broker import BrokerCoordinator
        path, stop, process = self._listener(4)
        coordinator = BrokerCoordinator(max_sessions=3, policy_workers=1, completion_workers=1)
        self.addCleanup(coordinator.close)
        outcomes = queue.Queue()
        for i in range(1, 4):
            broker, client, origin = self._listener_broker(path, bytes([i])*16)
            self.assertTrue(coordinator.submit(broker, outcomes.put))
        coordinator.close()
        self.assertEqual(outcomes.qsize(), 3)
        self.assertFalse(coordinator.submit(broker, outcomes.put))
        self._listener_result(stop, process)


if __name__ == "__main__":
    unittest.main()

