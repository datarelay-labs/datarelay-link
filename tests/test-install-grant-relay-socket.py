#!/usr/bin/env python3
"""Socket-level proof for the management-ingress grant CONNECT splice."""
from __future__ import annotations

import importlib.util
import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_install_grant as IG  # noqa: E402


def client_hello(host):
    name = host.encode("ascii")
    entry = b"\x00" + len(name).to_bytes(2, "big") + name
    names = len(entry).to_bytes(2, "big") + entry
    extension = b"\x00\x00" + len(names).to_bytes(2, "big") + names
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00\x00\x02\x00\x2f\x01\x00"
    body += len(extension).to_bytes(2, "big") + extension
    hello = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hello).to_bytes(2, "big") + hello


def load_gateway():
    path = ROOT / "server" / "frp-egress-gateway.py"
    spec = importlib.util.spec_from_file_location("install_grant_socket_gateway", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GrantConnectSplice(unittest.TestCase):
    def test_authenticated_connect_checks_sni_and_splices_with_existing_relay(self):
        gateway = load_gateway()
        client, ingress = socket.socketpair()
        upstream, origin = socket.socketpair()
        for sock in (client, ingress, upstream, origin):
            sock.settimeout(3)
        relay_state = {"registered": False, "active": True, "expires_at": time.time() + 60}

        class GrantStore:
            def authenticate_relay(self, grant_id, secret, **_kwargs):
                if (grant_id != "ig_0123456789abcdef" or secret != "one-time-secret" or
                        relay_state["expires_at"] <= time.time()):
                    return None
                return {"repositories": ["repo.example.test:443"]}
            def register_relay_session(self, *_args, **_kwargs):
                relay_state["registered"] = True
                grant_id, _secret, session_id, sock = _args[:4]
                with IG._ACTIVE_RELAY_LOCK:
                    IG._ACTIVE_RELAY_SESSIONS.setdefault(grant_id, {})[session_id] = sock
                return relay_state["active"]
            def relay_session_active(self, *_args, **_kwargs):
                return relay_state["active"] and relay_state["expires_at"] > time.time()
            def unregister_relay_session(self, *_args):
                relay_state["registered"] = False
                IG.unregister_relay_session(*_args)

        class Cache:
            lock = threading.RLock()
            cfg = {"internet_access_mode": "disabled"}
            engine = type("Engine", (), {
                "snapshot": lambda _self: type("Snapshot", (), {"generation": 1})()
            })()

        class Gateway:
            cache = Cache()
            dns = type("DNS", (), {"resolve_validated": lambda _self, _host, _source="": ["93.184.216.34"]})()
            def try_acquire(self): return True
            def try_acquire_source(self, _source): return True
            def bump_active(self, _delta): pass
            def release_source(self, _source): pass
            def release(self): pass

        received = []
        errors = []
        def echo_origin():
            try:
                while True:
                    chunk = origin.recv(65536)
                    if not chunk:
                        return
                    received.append(chunk)
                    origin.sendall(chunk)
            finally:
                origin.close()

        echo_thread = threading.Thread(target=echo_origin, daemon=True)
        echo_thread.start()
        def run_handler():
            try:
                gateway.handle_install_connect(
                    Gateway(), ingress,
                    hostname="repo.example.test", port=443,
                    grant_id="ig_0123456789abcdef", session_secret="one-time-secret",
                    grant_module=GrantStore(), grant_store="/unused/test-store",
                )
            except BaseException as exc:
                errors.append(exc)

        worker = threading.Thread(target=run_handler, daemon=True)
        hello = client_hello("repo.example.test")
        with mock.patch.object(gateway, "_connect_authorized",
                               return_value=(upstream, {"decision": "ALLOW"})), \
             mock.patch.dict(os.environ, {"DRLINK_EGRESS_RUNTIME": "python"}), \
             mock.patch.object(gateway, "SESSION_REVALIDATE_INTERVAL", 0.05):
            worker.start()
            try:
                response = bytearray()
                while b"\r\n\r\n" not in response:
                    response.extend(client.recv(4096))
                self.assertIn(b"200 Connection Established", response)
                client.sendall(hello)
                echoed = bytearray()
                while len(echoed) < len(hello):
                    echoed.extend(client.recv(len(hello) - len(echoed)))
                self.assertEqual(bytes(echoed), hello)
                # Grant close/revoke must close an already-established tunnel.
                IG._terminate_relay_sessions("ig_0123456789abcdef")
                self.assertEqual(client.recv(1), b"")
            finally:
                client.close()
                worker.join(timeout=5)
                echo_thread.join(timeout=5)
                ingress.close()
                upstream.close()
        self.assertFalse(worker.is_alive(), "relay did not terminate after grant revocation")
        self.assertEqual(errors, [])
        self.assertTrue(relay_state["registered"] is False)
        self.assertEqual(b"".join(received), hello)

    def test_wrong_expired_and_out_of_scope_grants_never_dial_upstream(self):
        gateway = load_gateway()

        class Cache:
            lock = threading.RLock()
            cfg = {"internet_access_mode": "disabled"}

        class Gateway:
            cache = Cache()

        class GrantStore:
            def __init__(self, active, repositories, *, expected_secret="secret", expires_at=None):
                self.active = active
                self.repositories = repositories
                self.expected_secret = expected_secret
                self.expires_at = expires_at
            def authenticate_relay(self, _grant_id, secret, **_kwargs):
                if (not self.active or secret != self.expected_secret or
                        (self.expires_at is not None and self.expires_at <= time.time())):
                    return None  # wrong secret, expired, closed, or revoked
                return {"repositories": self.repositories}

        cases = (
            (True, ["repo.example.test:443"], "wrong", None,
             "repo.example.test", 443, 407),
            (True, ["repo.example.test:443"], "secret", 0,
             "repo.example.test", 443, 407),
            (True, ["repo.example.test:443"], "secret", None,
             "other.example.test", 443, 403),
        )
        with mock.patch.object(gateway, "_connect_authorized",
                               side_effect=AssertionError("denied grant must not dial upstream")):
            for active, repositories, secret, expires_at, host, port, expected_status in cases:
                with self.subTest(active=active, host=host):
                    client, ingress = socket.socketpair()
                    try:
                        gateway.handle_install_connect(
                            Gateway(), ingress, hostname=host, port=port,
                            grant_id="ig_0123456789abcdef", session_secret=secret,
                            grant_module=GrantStore(active, repositories, expires_at=expires_at),
                            grant_store="/unused/test-store",
                        )
                        response = client.recv(4096)
                        self.assertIn(("%d " % expected_status).encode("ascii"), response)
                    finally:
                        client.close()
                        ingress.close()


if __name__ == "__main__":
    unittest.main()
