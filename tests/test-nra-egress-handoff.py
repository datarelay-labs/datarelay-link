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
        self.assertEqual(len(data), 76)
        self.assertEqual(data[75], handoff.DUPLEX)
        self.assertEqual(data[:5], b"DRNE\x02")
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

    def test_coordinator_close_failure_still_completes_and_releases_slot(self):
        import queue
        import threading
        from drlink_egress_broker import BrokerCoordinator
        coordinator = BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1)
        self.addCleanup(coordinator.close)
        receipts = queue.Queue()
        class Session:
            def __init__(self, channel, fail):
                self.channel = channel
                self.fail = fail
            def receive(self):
                self.channel.recv(1)
                return {"outcome": 0, "upstream_bytes": 1, "downstream_bytes": 0}
            def close(self):
                self.channel.close()
                if self.fail:
                    raise OSError("injected close failure")
        # The terminal callback runs in its own pool. Wait for the released
        # admission permit instead of treating callback entry as slot release.
        for fail in (True, False):
            left, right = socket.socketpair()
            with left, right:
                session = Session(left, fail)
                import time
                end = time.monotonic() + 3
                while not coordinator.submit(session, receipts.put):
                    self.assertLess(time.monotonic(), end, "broker permit leaked")
                    threading.Event().wait(.005)
                right.sendall(b"x")
                receipt = receipts.get(timeout=3)
                if fail:
                    self.assertIsNone(receipt)
                else:
                    self.assertEqual(receipt["upstream_bytes"],1)
        coordinator.close()
        self.assertTrue(receipts.empty())

    def test_coordinator_startup_failure_is_reported_without_waiting_forever(self):
        from unittest.mock import patch
        from drlink_egress_broker import BrokerCoordinator
        with patch("drlink_egress_broker.asyncio.new_event_loop",
                   side_effect=OSError("injected loop failure")):
            with self.assertRaisesRegex(RuntimeError,"broker startup failed"):
                BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1)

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

    def test_fixed_tcp_native_handoff_holds_slots_and_revokes_changed_target(self):
        import importlib.util
        import threading
        import time
        from unittest.mock import patch, MagicMock
        from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("nra_fixed_tcp", root / "server/drlink-tcp-egress.py")
        tcp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tcp)
        path, stop, process = self._listener(2)
        coordinator = BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1)
        self.addCleanup(coordinator.close)

        def connect_control():
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                sock.settimeout(1)
                sock.connect(path)
                return sock
            except BaseException:
                sock.close()
                raise

        broker = NativeRelayBroker(coordinator, connect_control, os.geteuid())
        self.addCleanup(broker.close)
        client, request = tcp_pair()
        upstream, origin = tcp_pair()
        for sock in (client, request, upstream, origin):
            self.addCleanup(sock.close)
        port = upstream.getpeername()[1]
        cache = MagicMock()
        cache.engine.snapshot.return_value.generation = 43
        state = tcp.TcpEgressState(cache, max_concurrent=1, per_source_limit=1,
                                   native_broker=broker)
        # Isolated fixture injects policy and DNS/connector; no real destination
        # validation is bypassed in product code. Kernel peers are real.
        state.dns.resolve_validated = lambda host, source: ["127.0.0.1"]
        state.connect_fn = lambda *args: upstream
        allowed = {"decision": tcp.EG.DECISION_ALLOW, "hostname": "fixed.test",
                   "port": port, "profile_id": "profile", "policy_generation": 42,
                   "authorized_candidates": ["127.0.0.1"]}
        current = dict(allowed)
        changed = threading.Event()
        records = []
        def policy(*args, **kwargs):
            return dict(current if changed.is_set() else allowed), {}
        with patch.object(tcp, "_authorize_fixed_tcp_isolated", side_effect=policy), \
                patch.object(tcp.RT, "happy_eyeballs_connect", return_value=upstream), \
                patch.object(tcp.RT, "relay_bidirectional", side_effect=AssertionError("legacy fallback")), \
                patch.object(tcp.EG, "emit_conn_log", side_effect=lambda row, **kw: records.append(row)):
            self.assertTrue(tcp.handle_tcp_client(state, request, request.getpeername(), "relay"))
            self.assertFalse(state.try_acquire("relay"))
            self.assertFalse(state.try_acquire_source("127.0.0.1"))
            client.sendall(b"ping")
            self.assertEqual(origin.recv(4), b"ping")
            current["hostname"] = "different.test"
            current["policy_generation"] = 43
            changed.set()
            origin.settimeout(5)
            self.assertEqual(origin.recv(1), b"")
            end = time.monotonic() + 2
            while state._sessions and time.monotonic() < end:
                time.sleep(0.01)
            self.assertFalse(state._sessions)
            coordinator.close()
            self.assertTrue(state.try_acquire("relay"))
            state.release("relay")
            self.assertTrue(state.try_acquire_source("127.0.0.1"))
            state.release_source("127.0.0.1")
            self.assertEqual([r["outcome"] for r in records],
                             [tcp.EG.AUDIT_CONNECTED, tcp.EG.AUDIT_POLICY_REVOKED])
        self.assertEqual(self._listener_result(stop, process)["completed"], 1)

    def test_connect_native_handoff_keeps_sni_and_global_slot(self):
        import importlib.util
        import threading
        import time
        from unittest.mock import patch, MagicMock
        from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("nra_gateway", root / "server/frp-egress-gateway.py")
        gw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gw)
        fixture_spec = importlib.util.spec_from_file_location("nra_tls_fixture", root / "tests/run-egress-benchmark-worker.py")
        fixture = importlib.util.module_from_spec(fixture_spec)
        fixture_spec.loader.exec_module(fixture)
        path, stop, process = self._listener(2)
        coordinator = BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1)
        self.addCleanup(coordinator.close)

        def connect_control():
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                sock.settimeout(1)
                sock.connect(path)
                return sock
            except BaseException:
                sock.close()
                raise

        broker = NativeRelayBroker(coordinator, connect_control, os.geteuid())
        self.addCleanup(broker.close)
        upstream, origin = tcp_pair()
        self.addCleanup(upstream.close)
        self.addCleanup(origin.close)
        port = upstream.getpeername()[1]
        cache = MagicMock()
        cache.snapshot.return_value = (None, None, {}, None)
        cache.engine.snapshot.return_value.generation = 43
        current = {"decision": gw.EG.DECISION_ALLOW, "authorized_candidates": ["127.0.0.1"],
                   "candidate_ips": ["127.0.0.1"], "profile_id": "profile", "policy_generation": 42}
        cache.authorize.side_effect = lambda **kwargs: dict(current)
        state = gw.GatewayState(cache, max_concurrent=1, per_source_limit=1, native_broker=broker)
        server = gw.ThreadedTCPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.addCleanup(cleanup)
        records = []
        with patch.object(gw, "_authorize_and_connect", return_value=(upstream, dict(current))), \
                patch.object(gw.RT, "relay_bidirectional", side_effect=AssertionError("legacy fallback")), \
                patch.object(gw.EG, "emit_conn_log", side_effect=lambda row, **kw: records.append(row)):
            with socket.create_connection(server.server_address, timeout=3) as client:
                client.sendall(("CONNECT example.test:%d HTTP/1.1\r\nHost: example.test:%d\r\n\r\n" %
                               (port, port)).encode())
                response = b""
                while not response.endswith(b"\r\n\r\n"):
                    response += client.recv(1)
                self.assertIn(b"200 Connection Established", response)
                hello = fixture.build_client_hello("example.test")
                client.sendall(hello)
                got = bytearray()
                while len(got) < len(hello):
                    part = origin.recv(len(hello)-len(got))
                    self.assertTrue(part)
                    got.extend(part)
                self.assertEqual(got, hello)
                client.sendall(b"ping")
                self.assertEqual(origin.recv(4), b"ping")
                self.assertFalse(server._slot_sem.acquire(blocking=False))
                self.assertFalse(state.try_acquire_source("127.0.0.1"))
                self.assertEqual(state._active, 1)
                self.assertTrue(state._sessions)
                current["decision"] = gw.EG.DECISION_DENY
                current["policy_generation"] = 43
                origin.settimeout(5)
                self.assertEqual(origin.recv(1), b"")
                self.assertEqual(client.recv(1), b"")
            end = time.monotonic() + 2
            while state._sessions and time.monotonic() < end:
                time.sleep(0.01)
            coordinator.close()
            self.assertFalse(state._sessions)
            self.assertEqual(state._active, 0)
            self.assertTrue(server._slot_sem.acquire(blocking=False))
            server._slot_sem.release()
            self.assertTrue(state.try_acquire_source("127.0.0.1"))
            state.release_source("127.0.0.1")
            self.assertEqual([row["outcome"] for row in records], [gw.EG.AUDIT_POLICY_REVOKED])
        self.assertEqual(self._listener_result(stop, process)["completed"], 1)

    def test_worker_binary_signal_shutdown(self):
        import tempfile
        import signal
        worker = os.environ.get("DRLINK_NRA_WORKER")
        if not worker:
            self.skipTest("set DRLINK_NRA_WORKER to the built worker executable")
        with tempfile.TemporaryDirectory(prefix="nra-worker-") as directory:
            path = str(Path(directory) / "worker.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
                listener.bind(path)
                listener.listen(4)
                process = subprocess.Popen(
                    [worker, str(listener.fileno()), str(os.geteuid()), "2", "2000", "5000"],
                    pass_fds=(listener.fileno(),), stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True)
                listener.close()
                try:
                    broker, client, origin = self._listener_broker(path, b"w"*16)
                    self.assertIsNone(self._step(broker))
                    client.sendall(b"ping")
                    self.assertEqual(origin.recv(4), b"ping")
                    process.send_signal(signal.SIGTERM)
                    receipt = self._step(broker)
                    self.assertEqual(receipt["outcome"], 3)
                    self.assertEqual(receipt["upstream_bytes"], 4)
                    self.assertEqual(origin.recv(1), b"")
                    stdout, stderr = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0, stderr)
                    self.assertIn("NRA_WORKER_STOP accepted=1", stderr)
                finally:
                    if process.poll() is None:
                        process.kill()
                    process.communicate(timeout=3)

    def test_setup_pool_does_not_queue_or_create_unbounded_workers(self):
        import threading
        from drlink_egress_broker import SetupPool
        pool = SetupPool(1)
        self.addCleanup(pool.close)
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        self.addCleanup(release.set)
        names = []
        def work():
            names.append(threading.current_thread().name)
            entered.set()
            release.wait(3)
            finished.set()
        self.assertTrue(pool.submit(work))
        self.assertTrue(entered.wait(2))
        for _ in range(32):
            self.assertFalse(pool.submit(work))
        release.set()
        self.assertTrue(finished.wait(2))
        pool.close()
        self.assertEqual(len(names), 1)
        self.assertTrue(names[0].startswith("egress-setup"))
        self.assertFalse(pool.submit(work))

    def test_service_setup_workers_follow_admitted_sessions_with_hard_cap(self):
        import importlib.util
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        for filename in ("frp-egress-gateway.py", "drlink-tcp-egress.py"):
            spec = importlib.util.spec_from_file_location("nra_setup_capacity",root/"server"/filename)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            native = MagicMock()
            with patch.object(module,"_load_module",return_value=native):
                for limit,want in ((1,1),(8,8),(21,21),(32,32),(256,128)):
                    with self.subTest(service=filename,limit=limit):
                        module._open_native_worker("/unused",limit)
                        self.assertEqual(native.NativeWorker.call_args.kwargs["max_sessions"],limit)
                        self.assertEqual(native.NativeWorker.call_args.kwargs["setup_workers"],want)

    def test_one_source_sets_up_all_connections_that_it_may_have(self):
        """The part of one source holds as many connections as its limit allows, and leaves room for others."""
        import importlib.util
        import threading
        from unittest.mock import patch, MagicMock
        from drlink_egress_broker import SetupPool
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("nra_setup_share", root / "server/frp-egress-gateway.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        native = MagicMock()
        with patch.object(module, "_load_module", return_value=native):
            module._open_native_worker("/unused", module.DEFAULT_MAX_CONCURRENT)
        pool = SetupPool(native.NativeWorker.call_args.kwargs["setup_workers"])
        self.addCleanup(pool.close)
        release = threading.Event()
        self.addCleanup(release.set)
        def silent():
            release.wait(10)
        limit = module.DEFAULT_PER_SOURCE_LIMIT
        self.assertEqual([pool.submit(silent, source="192.0.2.1") for _ in range(limit)], [True] * limit)
        self.assertFalse(pool.submit(silent, source="192.0.2.1"))
        self.assertEqual([pool.submit(silent, source="192.0.2.2") for _ in range(limit)], [True] * limit)

    def test_connect_setup_pool_saturation_releases_global_slot(self):
        import importlib.util
        import threading
        from unittest.mock import patch, MagicMock
        from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("nra_gateway_pool", root / "server/frp-egress-gateway.py")
        gw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gw)
        coordinator = BrokerCoordinator(max_sessions=2, policy_workers=1, completion_workers=1)
        broker = NativeRelayBroker(coordinator, lambda: None, os.geteuid(), setup_workers=1)
        self.addCleanup(broker.close)
        release = threading.Event()
        entered = threading.Event()
        self.addCleanup(release.set)
        def occupied():
            entered.set()
            release.wait(3)
        self.assertTrue(broker.setup.submit(occupied))
        self.assertTrue(entered.wait(2))
        cache = MagicMock()
        cache.snapshot.return_value = (None, None, {}, None)
        state = gw.GatewayState(cache, max_concurrent=2, native_broker=broker)
        with gw.ThreadedTCPServer(("127.0.0.1", 0), state) as server:
            client, accepted = tcp_pair()
            with client, accepted, patch.object(gw.EG, "emit_conn_log") as emit:
                server.process_request(accepted, accepted.getpeername())
                self.assertIn(b"503 Service Unavailable", client.recv(1024))
                row = emit.call_args.args[0]
                self.assertEqual(row["outcome"],gw.EG.AUDIT_RESOURCE_LIMIT)
                self.assertTrue(row["connection_id"])
                self.assertTrue(server._slot_sem.acquire(blocking=False))
                self.assertTrue(server._slot_sem.acquire(blocking=False))
                server._slot_sem.release()
                server._slot_sem.release()
        release.set()
        broker.close()

    def test_native_http_response_never_forwards_second_request(self):
        import importlib.util
        import threading
        from unittest.mock import patch, MagicMock
        from drlink_egress_broker import BrokerCoordinator, NativeRelayBroker
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("nra_http_gateway", root / "server/frp-egress-gateway.py")
        gw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gw)
        path, stop, process = self._listener(2)
        coordinator = BrokerCoordinator(max_sessions=1, policy_workers=1, completion_workers=1)
        self.addCleanup(coordinator.close)
        def control():
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                sock.settimeout(1)
                sock.connect(path)
                return sock
            except BaseException:
                sock.close()
                raise
        broker = NativeRelayBroker(coordinator, control, os.geteuid(), setup_workers=1)
        self.addCleanup(broker.close)
        upstream, origin = tcp_pair()
        self.addCleanup(upstream.close)
        self.addCleanup(origin.close)
        port = upstream.getpeername()[1]
        cache = MagicMock()
        cache.snapshot.return_value = (None, None, {}, None)
        cache.engine.snapshot.return_value.generation = 42
        decision = {"decision": gw.EG.DECISION_ALLOW, "authorized_candidates": ["127.0.0.1"],
                    "profile_id": "profile", "policy_generation": 42}
        cache.authorize.return_value = dict(decision)
        state = gw.GatewayState(cache, max_concurrent=1, per_source_limit=1, native_broker=broker)
        server = gw.ThreadedTCPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def cleanup():
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.addCleanup(cleanup)
        records = []
        with patch.object(gw, "_authorize_policy_only", return_value=(dict(decision), {})), \
                patch.object(gw, "_connect_after_authorize", return_value=(upstream, dict(decision))), \
                patch.object(gw, "_relay_upstream_response", side_effect=AssertionError("legacy response relay")), \
                patch.object(gw.EG, "emit_conn_log", side_effect=lambda row, **kw: records.append(row)):
            with socket.create_connection(server.server_address, timeout=3) as client:
                client.sendall(("GET http://example.test:%d/one HTTP/1.1\r\nHost: example.test:%d\r\n\r\n" %
                                (port, port)).encode())
                request = b""
                while not request.endswith(b"\r\n\r\n"):
                    part = origin.recv(1)
                    self.assertTrue(part)
                    request += part
                self.assertTrue(request.startswith(b"GET /one HTTP/1.1\r\n"))
                self.assertIn(b"Connection: close", request)
                client.sendall(b"GET /two HTTP/1.1\r\nHost: example.test\r\n\r\n")
                self.assertEqual(origin.recv(1), b"")
                response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
                origin.sendall(response)
                origin.shutdown(socket.SHUT_WR)
                received = b""
                while True:
                    part = client.recv(4096)
                    if not part:
                        break
                    received += part
                self.assertEqual(received, response)
            # Terminal cleanup is asynchronous; broker close drains it.
            import time
            end = time.monotonic() + 2
            while state._sessions and time.monotonic() < end:
                time.sleep(0.01)
            broker.close()
            self.assertFalse(state._sessions)
            self.assertEqual(state._active, 0)
            self.assertEqual(state._spool_used, 0)
            self.assertTrue(server._slot_sem.acquire(blocking=False))
            server._slot_sem.release()
            self.assertEqual([row["outcome"] for row in records], [gw.EG.AUDIT_UPSTREAM_CLOSED])
        self.assertEqual(self._listener_result(stop, process)["completed"], 1)

    def test_owned_native_worker_revokes_on_parent_guard_loss(self):
        import queue
        import stat
        from drlink_egress_worker import NativeWorker
        worker = os.environ.get("DRLINK_NRA_WORKER")
        if not worker:
            self.skipTest("set DRLINK_NRA_WORKER to the built worker executable")
        outcomes = queue.Queue()
        with NativeWorker(worker, max_sessions=2, setup_workers=1,
                          policy_workers=1, completion_workers=1) as owned:
            path = Path(owned.path)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            client, a = tcp_pair()
            b, origin = tcp_pair()
            with client, a, b, origin:
                self.assertTrue(owned.broker.handoff(
                    a, b, client_peer=a.getpeername(), upstream_peer=b.getpeername(),
                    revision=42, authorize=lambda *args: args[-1], complete=outcomes.put))
                client.sendall(b"live")
                self.assertEqual(origin.recv(4), b"live")
                # The parent's guard FD is the only lifetime authority. Closing
                # it emulates parent death without killing the test runner.
                owned._guard.close()
                receipt = outcomes.get(timeout=3)
                self.assertIsNotNone(receipt)
                self.assertEqual(receipt["outcome"], 3)
                self.assertEqual(receipt["upstream_bytes"], 4)
                self.assertEqual(origin.recv(1), b"")
                self.assertEqual(owned.process.wait(timeout=3), 0)
                with self.assertRaises(OSError):
                    owned._connect()
            client, a = tcp_pair()
            b, origin = tcp_pair()
            with client, a, b, origin:
                self.assertFalse(owned.broker.handoff(
                    a, b, client_peer=a.getpeername(), upstream_peer=b.getpeername(),
                    revision=42, authorize=lambda *args: args[-1], complete=outcomes.put))
                self.assertEqual(origin.recv(1), b"")
                self.assertEqual(client.recv(1), b"")
                self.assertTrue(outcomes.empty())
        self.assertFalse(path.parent.exists())

    def test_native_broker_counts_only_admitted_sessions_and_terminal_receipts(self):
        import queue
        from drlink_egress_worker import NativeWorker
        worker = os.environ.get("DRLINK_NRA_WORKER")
        if not worker:
            self.skipTest("set DRLINK_NRA_WORKER")
        outcomes = queue.Queue()
        with NativeWorker(worker, max_sessions=1, setup_workers=1,
                          policy_workers=1, completion_workers=1) as owned:
            broker = owned.broker
            client, a = tcp_pair()
            b, origin = tcp_pair()
            with client, a, b, origin:
                self.assertTrue(broker.handoff(
                    a, b, client_peer=a.getpeername(), upstream_peer=b.getpeername(),
                    revision=42, authorize=lambda *args: args[-1], complete=outcomes.put))
                import time
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    live = broker.runtime_snapshot()
                    if live["worker_metrics_available"] and live["worker_active_sessions"] == 1:
                        break
                    time.sleep(.01)
                self.assertTrue(live["worker_metrics_available"])
                self.assertEqual(live["worker_active_sessions"],1)
                self.assertEqual(live["active_sessions"],1)
                self.assertEqual(live["worker_pending_payload_bytes"],0)
                client.sendall(b"ping")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(origin.recv(4), b"ping")
                self.assertEqual(origin.recv(1), b"")
                origin.sendall(b"pong")
                origin.shutdown(socket.SHUT_WR)
                self.assertEqual(client.recv(4), b"pong")
                self.assertEqual(client.recv(1), b"")
                self.assertIsNotNone(outcomes.get(timeout=3))
            snapshot = broker.runtime_snapshot()
            self.assertTrue(snapshot["worker_metrics_available"])
            self.assertEqual(snapshot["worker_active_sessions"],0)
            self.assertEqual(snapshot["worker_pending_payload_bytes"],0)
            self.assertGreaterEqual(snapshot["worker_peak_pending_payload_bytes"],4)
            self.assertEqual(snapshot["active_sessions"],0)
            self.assertEqual(snapshot["peak_active_sessions"],1)
            owned.close()
            self.assertFalse(broker.runtime_snapshot()["worker_metrics_available"])
            self.assertEqual(snapshot["handoff_attempted"], 1)
            self.assertEqual(snapshot["handoff_admitted"], 1)
            self.assertEqual(snapshot["terminal_receipts"], 1)
            self.assertEqual(snapshot["terminal_missing"], 0)
            self.assertEqual(snapshot["relay_upstream_bytes"], 4)
            self.assertEqual(snapshot["relay_downstream_bytes"], 4)
            snapshot["handoff_attempted"] = -1
            self.assertEqual(broker.runtime_snapshot()["handoff_attempted"], 1)

    def test_shared_worker_native_accept_in_both_gateway_classes(self):
        import importlib.util
        from types import SimpleNamespace
        from unittest.mock import patch
        from drlink_egress_worker import NativeWorker
        executable = os.environ.get("DRLINK_NRA_WORKER")
        if not executable:
            self.skipTest("set DRLINK_NRA_WORKER")
        root = Path(__file__).resolve().parents[1]
        modules = []
        for filename in ("frp-egress-gateway.py", "drlink-tcp-egress.py"):
            spec = importlib.util.spec_from_file_location("nra_ingress_"+filename, root / "server" / filename)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            modules.append(module)
        http, tcp = modules
        with NativeWorker(executable, max_sessions=4) as worker:
            state = tcp.TcpEgressState(SimpleNamespace(), native_worker=worker,
                                       native_broker=worker.broker)
            with http.ThreadedTCPServer(("127.0.0.1",0), SimpleNamespace(max_concurrent=2)) as first:
                first.enable_native_accept(worker)
                with tcp.RelayServer(("127.0.0.1",0), state, "fixture") as second:
                    self.assertNotEqual(first.fileno(),first.socket.fileno())
                    self.assertNotEqual(second.fileno(),second.socket.fileno())
                    self.assertNotEqual(first.fileno(),second.fileno())
                    with self.assertRaises(OSError):
                        worker.register_listener(first.socket)
                    # Test the actual gateway socketserver get_request seam.
                    # Neither Python listener may accept; the Rust worker must.
                    for server, payload in ((first,b"http"),(second,b"fixed")):
                        server.timeout = 3
                        with socket.create_connection(server.server_address,timeout=3) as client:
                            client.sendall(payload)
                            seen = []
                            def admitted(sock, peer):
                                with sock:
                                    sock.settimeout(3)
                                    seen.append((sock.recv(16),peer,sock.getsockname()))
                            with patch.object(socket.socket,"accept",side_effect=AssertionError("Python accept forbidden")), \
                                    patch.object(server,"process_request",side_effect=admitted):
                                server.handle_request()
                            self.assertEqual(seen,[(payload,client.getsockname(),server.server_address)])
                    removed = second.server_address
                # Removal acknowledges native listener closure before rebind.
                with tcp.RelayServer(removed,state,"replacement") as replacement:
                    with socket.create_connection(replacement.server_address,timeout=3) as client:
                        client.sendall(b"new")
                        accepted, peer = replacement.get_request()
                        with accepted:
                            accepted.settimeout(3)
                            self.assertEqual(accepted.recv(3),b"new")
                            self.assertEqual(peer,client.getsockname())
                self.assertTrue(worker.healthy())
                self.assertGreaterEqual(first.fileno(),0)

    def test_native_ingress_rejects_descriptor_from_another_listener(self):
        import array
        from drlink_egress_worker import NativeIngress, _ACCEPT_READY, _ACCEPTED
        owner, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with owner, sender, socket.socket() as expected:
            expected.bind(("127.0.0.1",0))
            expected.listen(1)
            sender.sendall(_ACCEPT_READY)
            ingress = NativeIngress(owner,expected)
            client, wrong = tcp_pair()
            with client, wrong:
                self.assertNotEqual(wrong.getsockname(),expected.getsockname())
                sender.sendmsg([_ACCEPTED],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[wrong.fileno()]))])
                with self.assertRaisesRegex(RuntimeError,"refusing fallback"):
                    ingress.take()
            sender.close()
            ingress.close()

    def _native_setup(self):
        from drlink_egress_worker import NativeConnectIO
        executable = os.environ.get("DRLINK_NRA_WORKER")
        if not executable:
            self.skipTest("set DRLINK_NRA_WORKER")
        return NativeConnectIO(Path(executable).with_name("libdrlink_egress.so"))

    def test_native_numeric_race_uses_existing_budget_and_no_python_threads(self):
        import threading
        from unittest.mock import patch
        import frp_egress_runtime as rt
        native = self._native_setup()
        budget = threading.BoundedSemaphore(1)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(2)
            listener.settimeout(2)
            port = listener.getsockname()[1]
            # The IPv6 candidate fails locally, then the same reserved slot
            # can be reused for the validated IPv4 address.
            with patch.object(threading,"Thread",side_effect=AssertionError("Python dial thread")), \
                    patch.object(socket,"getaddrinfo",side_effect=AssertionError("DNS forbidden")):
                with rt.happy_eyeballs_connect(rt.default_connect,["::1","127.0.0.1"],
                        port,"unused.test",total_timeout=2,stagger=.01,
                        connect_sem=budget,native_io=native) as connected:
                    self.assertEqual(connected.getpeername(),("127.0.0.1",port))
                    self.assertFalse(connected.get_inheritable())
                    accepted,_ = listener.accept()
                    accepted.close()
            self.assertTrue(budget.acquire(blocking=False))
            self.assertFalse(budget.acquire(blocking=False))
            budget.release()

    def test_native_numeric_race_failure_cancel_and_limits_release_slots(self):
        import threading
        import frp_egress_runtime as rt
        native=self._native_setup()
        budget=threading.BoundedSemaphore(2)
        with socket.socket() as closed_origin:
            closed_origin.bind(("127.0.0.1",0))
            port=closed_origin.getsockname()[1]
            for candidates, cancelled in ((["127.0.0.1","::1"],lambda:False),
                                           (["127.0.0.1"],lambda:True),
                                           (["unresolved.invalid"],lambda:False),
                                           (["fe80::1%lo"],lambda:False)):
                before=len(os.listdir("/proc/self/fd"))
                with self.assertRaises(OSError):
                    native.connect(candidates,port,timeout=.1,stagger=.01,
                        max_candidates=8,semaphore=budget,cancelled=cancelled)
                self.assertEqual(len(os.listdir("/proc/self/fd")),before)
                self.assertTrue(budget.acquire(blocking=False))
                self.assertTrue(budget.acquire(blocking=False))
                self.assertFalse(budget.acquire(blocking=False))
                budget.release()
                budget.release()
            # Exhausted shared budget must not start another dial.
            budget.acquire()
            budget.acquire()
            try:
                with self.assertRaises(OSError):
                    native.connect(["127.0.0.1"],port,timeout=.02,stagger=.01,
                        max_candidates=8,semaphore=budget,cancelled=lambda:False)
            finally:
                budget.release()
                budget.release()

    def test_native_numeric_race_candidate_cap_and_inflight_cancel(self):
        import threading
        native=self._native_setup()
        budget=threading.BoundedSemaphore(2)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(2)
            listener.settimeout(.05)
            port=listener.getsockname()[1]
            # No listener on the IPv6 loopback at this IPv4-only port.
            with self.assertRaises(OSError):
                native.connect(["::1","127.0.0.1"],port,timeout=.2,stagger=.01,
                    max_candidates=1,semaphore=budget,cancelled=lambda:False)
            with self.assertRaises(socket.timeout):
                listener.accept()
            calls=[]
            def cancel():
                calls.append(True)
                # First two checks are Python admission; third is the native
                # pre-launch check, then cancel after launch/readiness.
                return len(calls)>=4
            before=len(os.listdir("/proc/self/fd"))
            with self.assertRaises(OSError):
                native.connect(["127.0.0.1"],port,timeout=.5,stagger=.01,
                    max_candidates=1,semaphore=budget,cancelled=cancel)
            self.assertGreaterEqual(len(calls),4)
            self.assertEqual(len(os.listdir("/proc/self/fd")),before)
            # The pending connection may reach the local accept queue, but
            # the cancelled native socket must be closed, with no bytes sent.
            try:
                accepted,_=listener.accept()
            except socket.timeout:
                accepted=None
            if accepted is not None:
                with accepted:
                    accepted.settimeout(.5)
                    self.assertEqual(accepted.recv(1),b"")
            self.assertTrue(budget.acquire(blocking=False))
            self.assertTrue(budget.acquire(blocking=False))
            self.assertFalse(budget.acquire(blocking=False))
            budget.release()
            budget.release()

    def test_native_http_connect_seam_uses_numeric_race_without_python_dial(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import importlib.util
        import threading
        root=Path(__file__).resolve().parents[1]
        spec=importlib.util.spec_from_file_location("nra_native_http_connect_seam",root/"server/frp-egress-gateway.py")
        gateway=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)
        native=self._native_setup()
        # This is the internal post-authorization seam, not a policy allow
        # for loopback or a change to the public DNS/SSRF boundary.
        state=SimpleNamespace(connect_fn=gateway.default_connect,native_broker=object(),
                              native_connect_io=native,shutting_down=False)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            listener.settimeout(2)
            port=listener.getsockname()[1]
            with patch.object(threading,"Thread",side_effect=AssertionError("Python dial thread")), \
                    patch.object(gateway.EG,"emit_conn_log"):
                sock,decision=gateway._connect_authorized(state,{"decision":"ALLOW"},
                    hostname="fixture.invalid",port=port,connect_ips=["127.0.0.1"],cfg={})
            self.assertIsNotNone(sock)
            with sock:
                self.assertEqual(sock.getpeername(),("127.0.0.1",port))
                self.assertEqual(decision["outcome"],gateway.EG.AUDIT_CONNECTED)
                accepted,_=listener.accept()
                accepted.close()

    def test_native_client_hello_parser_matches_canonical_status_and_binding(self):
        import importlib.util
        import random
        root=Path(__file__).resolve().parents[1]
        spec=importlib.util.spec_from_file_location("nra_setup_hello_fixture",root/"tests/test-egress-control.py")
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        gateway=module.EG_SERVER
        native=self._native_setup()
        hello=module.build_client_hello("allowed.test")
        handshake=hello[5:]
        split=3
        def record(fragment):
            return b"\x16\x03\x01"+len(fragment).to_bytes(2,"big")+fragment
        fragmented=record(handshake[:split])+record(handshake[split:])
        # Exercise all truncation boundaries and a fixed-seed malformed corpus.
        samples=[hello[:i] for i in range(len(hello)+1)]
        samples += [fragmented[:i] for i in range(len(fragmented)+1)]
        samples += [hello+b"next",b"SSH",b"\x16\x03\x01\xff\xff",
                    record(handshake+b"x"),module.build_client_hello("")]
        # Explicit extension negatives are not left to random coverage.
        body=handshake[4:]
        extensions=body[43:]
        def hello_with_extensions(ext):
            data=body[:41]+len(ext).to_bytes(2,"big")+ext
            return record(b"\x01"+len(data).to_bytes(3,"big")+data)
        ech=hello_with_extensions(extensions+b"\xfe\x0d\x00\x04"+bytes(4))
        duplicate=hello_with_extensions(extensions+extensions)
        self.assertEqual(native.parse_hello(bytearray(ech)),("error","ECH present"))
        self.assertEqual(native.parse_hello(bytearray(duplicate)),("error","duplicate SNI"))
        samples.extend((ech,duplicate))
        rng=random.Random(14)
        for _ in range(300):
            changed=bytearray(hello)
            changed[rng.randrange(len(changed))]=rng.randrange(256)
            samples.append(bytes(changed))
        for i,sample in enumerate(samples):
            with self.subTest(sample=i):
                self.assertEqual(native.parse_hello(bytearray(sample)),
                                 gateway._parse_tls_client_hello_sni(sample))
        for expected in ("allowed.test","other.test"):
            reader,writer=socket.socketpair()
            with reader,writer:
                writer.sendall(fragmented)
                writer.shutdown(socket.SHUT_WR)
                result=gateway._read_and_validate_client_hello(reader,
                    expected_hostname=expected,native_io=native)
                if expected=="allowed.test":
                    self.assertEqual(result,(fragmented,"allowed.test",None))
                else:
                    self.assertEqual(result,(None,"allowed.test","SNI mismatch"))

    def test_native_http_framing_and_exact_body_boundaries(self):
        from drlink_egress_worker import NativeHttpIO
        executable = os.environ.get("DRLINK_NRA_WORKER")
        if not executable:
            self.skipTest("set DRLINK_NRA_WORKER")
        native = NativeHttpIO(Path(executable).with_name("libdrlink_egress.so"))
        import threading
        header = b"POST http://allowed.test/ HTTP/1.1\r\nContent-Length: 7\r\n\r\n"
        reader, writer = socket.socketpair()
        with reader, writer:
            sent = threading.Event()
            def feed():
                writer.sendall(header[:-2])
                sent.set()
                writer.sendall(header[-2:] + b"abc")
            thread = threading.Thread(target=feed)
            thread.start()
            try:
                self.assertTrue(sent.wait(2))
                captured = native.read_head(reader,65536,2)
                self.assertTrue(captured.startswith(header))
                prefix = captured[len(header):]
                writer.sendall(b"defgNEXT")
                remaining = native.read_body(reader,7-len(prefix),2)
                self.assertEqual(prefix+remaining,b"abcdefg")
                self.assertEqual(reader.recv(4),b"NEXT")
            finally:
                thread.join(2)
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.sendall(b"x"*65)
            with self.assertRaises(ValueError):
                native.read_head(reader,64,2)
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.sendall(b"short")
            writer.shutdown(socket.SHUT_WR)
            with self.assertRaises(TimeoutError):
                native.read_body(reader,6,2)
            self.assertGreaterEqual(reader.fileno(),0)
        reader, writer = socket.socketpair()
        with reader, writer:
            with self.assertRaises(TimeoutError):
                native.read_head(reader,65536,.02)

    def test_native_http_large_body_spool_and_transmit_exact_bytes(self):
        import importlib.util
        import threading
        import stat
        from drlink_egress_worker import NativeHttpIO
        executable = os.environ.get("DRLINK_NRA_WORKER")
        if not executable:
            self.skipTest("set DRLINK_NRA_WORKER")
        native = NativeHttpIO(Path(executable).with_name("libdrlink_egress.so"))
        path = Path(__file__).resolve().parents[1]/"server/frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("nra_http_io_gateway",path)
        gw = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gw)
        payload = bytes(range(256))*2048
        prefix = payload[:93]
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.settimeout(3)
            thread = threading.Thread(target=writer.sendall,args=(payload[len(prefix):]+b"NEXT",))
            thread.start()
            try:
                spool = gw._spool_exact_body(reader,prefix,len(payload),native_io=native)
                self.addCleanup(spool.close)
                thread.join(3)
                self.assertFalse(thread.is_alive())
                metadata = os.fstat(spool._file.fileno())
                self.assertEqual(metadata.st_nlink,0)
                self.assertEqual(stat.S_IMODE(metadata.st_mode),0o600)
                self.assertEqual(metadata.st_size,len(payload))
                self.assertEqual(reader.recv(4),b"NEXT")
                upstream, peer = socket.socketpair()
                with upstream, peer:
                    upstream.settimeout(3)
                    peer.settimeout(3)
                    received = bytearray()
                    def receive():
                        while len(received)<len(payload):
                            part = peer.recv(65536)
                            if not part: break
                            received.extend(part)
                    drain = threading.Thread(target=receive)
                    drain.start()
                    spool.send_to(upstream)
                    drain.join(3)
                    self.assertFalse(drain.is_alive())
                    self.assertEqual(received,payload)
            finally:
                thread.join(3)

    def test_worker_startup_rejects_nonready_executable(self):
        import tempfile
        from drlink_egress_worker import NativeWorker
        with tempfile.TemporaryDirectory(prefix="nra-readiness-") as directory:
            with self.assertRaisesRegex(OSError, "readiness failed"):
                NativeWorker("/bin/true", max_sessions=1, parent_dir=directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_service_entry_points_close_owned_worker_on_startup_failure(self):
        import importlib.util
        from unittest.mock import MagicMock, patch
        root = Path(__file__).resolve().parents[1]
        for filename in ("frp-egress-gateway.py", "drlink-tcp-egress.py"):
            with self.subTest(service=filename):
                spec = importlib.util.spec_from_file_location("nra_service_failure", root / "server" / filename)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                worker = MagicMock()
                cache = MagicMock()
                cache.cfg = {}
                if filename.startswith("frp"):
                    with patch.object(module, "PolicyCache", return_value=cache), \
                            patch.object(module, "_open_native_worker", return_value=worker), \
                            patch.object(module.EG, "listen_bind", return_value=("127.0.0.1", 0)), \
                            patch.object(module, "ThreadedTCPServer", side_effect=OSError("fixture bind failure")):
                        with self.assertRaisesRegex(OSError, "fixture bind failure"):
                            module.serve(Path("/unused"), native_worker_executable="/unused")
                else:
                    with patch.object(module.RT, "PolicyCache", return_value=cache), \
                            patch.object(module, "_open_native_worker", return_value=worker), \
                            patch.object(module, "sync_listeners", side_effect=OSError("fixture sync failure")):
                        with self.assertRaisesRegex(OSError, "fixture sync failure"):
                            module.serve(Path("/unused"), native_worker_executable="/unused")
                worker.close.assert_called_once()

    def test_service_entry_points_terminate_on_native_worker_exit(self):
        import importlib.util
        import threading
        import queue
        from unittest.mock import MagicMock, patch
        root = Path(__file__).resolve().parents[1]
        executable = os.environ.get("DRLINK_NRA_WORKER")
        if not executable:
            self.skipTest("set DRLINK_NRA_WORKER")
        for filename in ("frp-egress-gateway.py", "drlink-tcp-egress.py"):
            with self.subTest(service=filename):
                spec = importlib.util.spec_from_file_location("nra_service_lifecycle", root / "server" / filename)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                stop = threading.Event()
                ready = threading.Event()
                workers = []
                results = queue.Queue()
                cache = MagicMock()
                cache.cfg = {}
                opener = module._open_native_worker
                def open_worker(*args):
                    worker = opener(*args)
                    workers.append(worker)
                    return worker
                def snapshot(*args):
                    ready.set()
                def invoke():
                    try:
                        module.serve(Path("/unused"), native_worker_executable=executable,
                                     stop_event=stop)
                    except BaseException as exc:
                        results.put(exc)
                    else:
                        results.put(None)
                from contextlib import ExitStack
                with ExitStack() as stack:
                    stack.enter_context(patch.object(module, "_open_native_worker", side_effect=open_worker))
                    if filename.startswith("frp"):
                        stack.enter_context(patch.object(module, "PolicyCache", return_value=cache))
                        stack.enter_context(patch.object(module.EG, "listen_bind", return_value=("127.0.0.1", 0)))
                        stack.enter_context(patch.object(module, "_write_effective_config", side_effect=snapshot))
                    else:
                        stack.enter_context(patch.object(module.RT, "PolicyCache", return_value=cache))
                        stack.enter_context(patch.object(module, "sync_listeners"))
                        stack.enter_context(patch.object(module, "_write_effective", side_effect=snapshot))
                    thread = threading.Thread(target=invoke, daemon=True)
                    thread.start()
                    try:
                        self.assertTrue(ready.wait(5))
                        worker = workers[0]
                        self.assertTrue(worker.healthy())
                        path = Path(worker.path)
                        worker.process.terminate()
                        worker.process.wait(timeout=3)
                        result = results.get(timeout=5)
                        self.assertIsInstance(result, RuntimeError)
                        self.assertIn("refusing fallback", str(result))
                    finally:
                        stop.set()
                        thread.join(5)
                        for worker in workers:
                            worker.close()
                    self.assertFalse(thread.is_alive())
                    self.assertFalse(path.parent.exists())

    def _real_policy_fixture(self, name):
        """Use existing disposable SQLite fixture; no mocked policy or peers."""
        import importlib.util
        from drlink_egress_worker import NativeWorker
        worker = os.environ.get("DRLINK_NRA_WORKER")
        if not worker:
            self.skipTest("set DRLINK_NRA_WORKER")
        root = Path(__file__).resolve().parents[1]
        filename, cls = {
            "http": ("test-egress-control.py", "EgressProxyFunctionalTests"),
            "tcp": ("test-fixed-tcp-egress.py", "SQLiteFixedTcpRuntimeTests"),
        }[name]
        spec = importlib.util.spec_from_file_location("nra_policy_" + name, root / "tests" / filename)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = getattr(module, cls)()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        owned = NativeWorker(worker, max_sessions=4, setup_workers=2,
                             policy_workers=2, completion_workers=1)
        self.addCleanup(owned.close)
        state = fixture.gw_state if name == "http" else fixture.state
        state.native_broker = owned.broker
        if name == "http":
            state.native_http_io = owned.http_io()
            state.native_connect_io = owned.connect_io()
        return module, fixture, owned

    def test_actual_sqlite_policy_native_connect_rejects_wrong_kernel_peer_before_payload(self):
        import time
        module, fixture, owned = self._real_policy_fixture("http")
        # The legacy fixture deliberately maps a public DNS answer to its
        # local origin. Native mode MUST reject this mapping. No forged peer.
        result = fixture._raw(b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n"
                              + module.build_client_hello("allowed.test"))
        self.assertIn(b"502 Bad Gateway", result)
        self.assertEqual(len(fixture.connect_calls), 1)
        deadline = time.monotonic() + 2
        while fixture.origin.session_count() < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(fixture.origin.session_count(), 1)
        self.assertEqual(fixture.origin.total_bytes(), b"")
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"], 0)
        self.assertFalse(fixture.gw_state._sessions)

    def test_actual_sqlite_policy_native_http_rejects_wrong_kernel_peer_before_payload(self):
        import time
        module, fixture, owned = self._real_policy_fixture("http")
        result = fixture._raw(b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
        self.assertIn(b"502 Bad Gateway", result)
        self.assertEqual(len(fixture.connect_calls), 1)
        deadline = time.monotonic() + 2
        while fixture.origin.session_count() < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(fixture.origin.session_count(), 1)
        self.assertEqual(fixture.origin.total_bytes(), b"")
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"], 0)
        self.assertEqual(fixture.gw_state._spool_used, 0)

    def test_actual_sqlite_policy_native_denies_unapproved_and_unsafe_targets(self):
        module, fixture, owned = self._real_policy_fixture("http")
        self.assertIn(b"403 Forbidden", fixture._raw(
            b"CONNECT denied.test:443 HTTP/1.1\r\nHost: denied.test:443\r\n\r\n"))
        # Allowed hostname, genuinely unsafe resolved IP. The production
        # DnsResolver still validates all addresses and rejects loopback.
        fixture.gw_state.dns.resolve_fn = lambda host: ["127.0.0.1"]
        self.assertIn(b"403 Forbidden", fixture._raw(
            b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n"))
        self.assertFalse(fixture.connect_calls)
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"], 0)

    def test_actual_sqlite_native_http_body_rejects_before_dial(self):
        from unittest.mock import patch
        module, fixture, owned = self._real_policy_fixture("http")
        native = fixture.gw_state.native_http_io
        # Denied uploads must never enter the native body-spool path.
        with patch.object(native,"read_body",side_effect=AssertionError("denied body read")), \
                patch.object(native,"spool_body",side_effect=AssertionError("denied spool")):
            response = fixture._raw(b"POST http://denied.test/ HTTP/1.1\r\nHost: denied.test\r\nContent-Length: 7\r\n\r\n")
            self.assertIn(b"403 Forbidden",response)
        response = fixture._raw(b"POST http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 7\r\n\r\nshort")
        self.assertIn(b"400 Bad Request",response)
        response = fixture._raw(b"POST http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nX")
        self.assertIn(b"400 Bad Request",response)
        self.assertFalse(fixture.connect_calls)
        self.assertEqual(fixture.gw_state._spool_used,0)
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"],0)

    def test_actual_sqlite_policy_native_http_reauthorizes_before_dial(self):
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24
        module, fixture, owned = self._real_policy_fixture("http")
        gw = fixture.GW
        state = fixture.gw_state
        decision, cfg = gw._authorize_policy_only(
            state, source_ip="127.0.0.1", hostname="allowed.test", port=80,
            method="GET", protocol=gw.EG.PROTOCOL_HTTP, connection_id="fixture")
        self.assertEqual(decision["decision"], gw.EG.DECISION_ALLOW)
        writer = ControlPlane(str(fixture.root))
        try:
            v24.set_access_rule(writer, "internet", "allow-http", mode="whitelist",
                source="proxy-src", destination="allowed-host", service="http",
                enabled=False, oneshot=True)
            writer.compile_runtime()
        finally:
            writer.close()
        upstream, current = gw._connect_after_authorize(
            state, decision, hostname="allowed.test", port=80, cfg=cfg)
        self.assertIsNone(upstream)
        self.assertEqual(current["decision"], gw.EG.DECISION_DENY)
        self.assertFalse(fixture.connect_calls)
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"], 0)

    def test_actual_sqlite_policy_native_fixed_tcp_rejects_wrong_kernel_peer(self):
        module, fixture, owned = self._real_policy_fixture("tcp")
        attempts = []
        def connect(ip, port, hostname, timeout):
            attempts.append((ip, port, hostname))
            return socket.create_connection(("127.0.0.1", fixture.echo_port), timeout=timeout)
        fixture.state.connect_fn = connect
        with socket.create_connection(("127.0.0.1", fixture.listen_port), timeout=3) as client:
            client.sendall(b"must not be relayed")
            try:
                self.assertEqual(client.recv(128), b"")
            except ConnectionResetError:
                pass
        self.assertEqual(attempts, [("8.8.8.8", 443, "fixed.test")])
        self.assertEqual(owned.broker.runtime_snapshot()["handoff_attempted"], 0)
        self.assertFalse(fixture.state._sessions)


if __name__ == "__main__":
    unittest.main()
