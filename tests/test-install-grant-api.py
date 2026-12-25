#!/usr/bin/env python3
"""IE-2: Agent-identity-bound installation grants over the management API.

The grant route reuses the existing authenticated management channel. It does
not mutate ordinary Internet Access rules or add an unsigned path.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane  # noqa: E402
import drlink_install_grant as IG  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_runtime_policy as RP  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_mgmt_auth as MGMT  # noqa: E402

MACHINE_A = "a" * 32
OPEN_PATH = "/v1/install-grant"
CLOSE_PATH = "/v1/install-grant/close"
REPOS = ["archive.ubuntu.com:80", "security.ubuntu.com:443"]


def _write_identity(root: Path, machine_id: str, hostname: str):
    frp = root / "etc/frp"
    frp.mkdir(parents=True, exist_ok=True)
    (frp / "client-state.json").write_text(
        json.dumps({"machine_id": machine_id, "hostname": hostname, "label": hostname}) + "\n",
        encoding="utf-8")
    (frp / "frpc.toml").write_text("[common]\n", encoding="utf-8")
    key = frp / "client-identity.key"
    pub = frp / "client-identity.pub"
    MGMT.generate_keypair(key, pub)
    os.chmod(key, 0o600)
    mac = MGMT.new_mac_key()
    (frp / "client-identity.mac").write_text(mac, encoding="utf-8")
    os.chmod(frp / "client-identity.mac", 0o600)
    return key, pub.read_text(encoding="utf-8"), mac


def _signed_headers(key, machine_id, body, op, method, path):
    ts = int(time.time())
    nonce = MGMT.new_nonce()
    message = MGMT.signed_message(machine_id, body, ts, nonce, op=op, method=method, path=path)
    return {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Machine-Id": machine_id,
        "X-Timestamp": str(ts),
        "X-Mgmt-Nonce": nonce,
        "X-Mgmt-Signature": MGMT.sign_message(key, message),
        "X-Mgmt-Auth": "1",
    }


class InstallGrantApi(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "allocator_install_grant_test", ROOT / "server/frp-port-allocator.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        self.tmp = tempfile.TemporaryDirectory(prefix="install-grant-api-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.cfg = {
            "control_plane_root": str(root),
            "registry_file": str(root / "registry.json"),
            "enrollments_dir": str(root / "enrollments"),
            "token_file": str(root / "test-token"),
            "egress_control_file": str(root / "egress-control.json"),
            "egress_listen_addr": "0.0.0.0",
            "egress_listen_port": 18080,
            "allocator_public_url": "https://xyz.example.test:6099",
        }
        path = root / "config.json"
        path.write_text(json.dumps(self.cfg), encoding="utf-8")
        self.allocator = self.mod.Allocator(str(path))
        self.plane = ControlPlane(str(root))
        self.addCleanup(self.plane.close)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
        self.addCleanup(os.environ.pop, "FRP_DEPLOY_TEST_ROOT", None)
        self.plane.upsert_client(MACHINE_A, label="agent-a")
        self.key, pub, mac = _write_identity(root / "agent", MACHINE_A, "agent-a")
        state = self.mod.empty_registry()
        state["clients"][MACHINE_A] = {
            "hostname": "agent-a", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub, "mgmt_mac_key": mac,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        self.verifier = mgmt.AllocatorMgmtVerifier(self.allocator)
        self.store = IG.store_path_for(self.plane)

    def call(self, path, payload, *, op, headers=None, peer="203.0.113.77"):
        if path == OPEN_PATH and "os_family" not in payload:
            payload = dict(payload, os_family="ubuntu")
        body = json.dumps(payload).encode("utf-8")
        head = headers if headers is not None else _signed_headers(
            self.key, MACHINE_A, body, op, "POST", path)
        return mgmt.handle_allocator_http(
            self.plane, "POST", path, head, body, verifier=self.verifier, peer_host=peer)

    def profiles(self):
        """No installer-grant rules enter ordinary Internet Access policy."""
        return [r["name"] for r in self.plane.conn.execute(
            "SELECT name FROM policy_rules WHERE plane = 'internet' AND name LIKE ?",
            (IG.RULE_PREFIX + "%",))]

    def decide(self, host, port, source="203.0.113.77"):
        return RP.authorize_internet(
            self.plane, source_ip=source, hostname=host, port=port,
            protocol="https" if port == 443 else "http")["decision"]

    def test_signed_agent_request_opens_a_scoped_grant(self):
        code, payload = self.call(OPEN_PATH, {"repositories": REPOS},
                                  op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 200, payload)
        self.assertTrue(payload.get("grant_id"))
        self.assertTrue(payload.get("session_secret"))
        stored = self.store.read_text(encoding="utf-8")
        self.assertNotIn(payload["session_secret"], stored)
        self.assertEqual(payload.get("repositories"), REPOS)
        self.assertGreater(int(payload["expires_at"]), int(time.time()))
        self.assertEqual(int(payload["proxy"]["port"]), 6099)
        self.assertEqual(payload["proxy"]["host"], "xyz.example.test")
        self.assertEqual(self.profiles(), [])
        self.assertEqual(self.decide("security.ubuntu.com", 443), "DENY")
        self.assertEqual(self.decide("archive.ubuntu.com", 80), "DENY")
        self.assertEqual(self.decide("example.com", 443), "DENY")
        self.assertEqual(self.decide("security.ubuntu.com", 443, source="198.51.100.9"), "DENY")

    def test_existing_management_tls_handler_exposes_connect_method(self):
        handler = self.mod.make_handler(self.allocator)
        self.assertTrue(callable(getattr(handler, "do_CONNECT", None)))
        self.assertIs(self.mod.INSTALL_GRANT, self.mod.MGMT_SYNC.INSTALL_GRANT)

    def test_allocator_does_not_log_connect_authority_or_credentials(self):
        handler_type = self.mod.make_handler(self.allocator)
        handler = object.__new__(handler_type)
        handler.command = "CONNECT"
        with mock.patch("builtins.print") as printed:
            handler.log_message("request=%s proxy_auth=%s",
                                "repo.example.test:443", "Basic secret-value")
        printed.assert_not_called()

    def test_bootstrap_grant_is_ticket_bound_server_scoped_and_closed_on_enrollment(self):
        ticket_id = "a1" * 8
        enrollment_id = "b2" * 8
        ticket_secret = "c3" * 32
        now = int(time.time())
        self.allocator.save_enrollment(self.allocator.enrollment_path(enrollment_id), {
            "id": enrollment_id, "secret": "enrollment-secret",
            "expires_at": now + 600, "revoked_at": None,
        })
        ticket_path = self.allocator.bootstrap_path(ticket_id)
        self.allocator.save_bootstrap(ticket_path, {
            "schema": 1, "id": ticket_id,
            "secret_hash": self.mod.hash_bootstrap_secret(ticket_secret),
            "bt1_wrapped": {"ciphertext": "fixture"},
            "enrollment_id": enrollment_id, "expires_at": now + 600,
            "bound_machine_id": None, "completed_at": None,
        })
        payload = json.dumps({
            "ticket": "bt1.%s.%s" % (ticket_id, ticket_secret),
            "machine_id": "machine-bootstrap-01", "os_family": "ubuntu",
            "repositories": ["attacker.example:443"],
        }).encode("utf-8")
        code, grant = self.allocator.open_bootstrap_install_grant(
            payload, peer_host="203.0.113.77", plane=self.plane)
        self.assertEqual(code, 200, grant)
        self.assertNotIn("attacker.example:443", grant["repositories"])
        self.assertEqual(set(grant["repositories"]), set(
            mgmt.DEFAULT_INSTALL_REPOSITORIES["ubuntu"]))
        self.assertNotIn(grant["session_secret"], self.store.read_text(encoding="utf-8"))
        self.assertEqual(self.profiles(), [])
        self.assertEqual(self.decide("archive.ubuntu.com", 80), "DENY")
        self.assertEqual(self.allocator.load_bootstrap(ticket_id)[0]["bound_machine_id"],
                         "machine-bootstrap-01")

        class FakeSocket:
            closed = False
            def shutdown(self, _how): pass
            def close(self): self.closed = True

        active = FakeSocket()
        self.assertTrue(IG.register_relay_session(
            grant["grant_id"], grant["session_secret"], "bootstrap-active", active,
            store_path=self.store))
        different_machine = json.dumps({
            "ticket": "bt1.%s.%s" % (ticket_id, ticket_secret),
            "machine_id": "machine-bootstrap-02", "os_family": "ubuntu",
        }).encode("utf-8")
        denied, _ = self.allocator.open_bootstrap_install_grant(
            different_machine, peer_host="203.0.113.77", plane=self.plane)
        self.assertEqual(denied, 409)
        self.assertTrue(self.allocator.complete_bootstrap_for_enrollment(
            enrollment_id, "machine-bootstrap-01"))
        self.assertTrue(active.closed)
        self.assertIsNone(IG.active_grant(grant["grant_id"], store_path=self.store))

    def test_missing_observed_source_fails_closed(self):
        code, payload = self.call(OPEN_PATH, {"repositories": REPOS},
                                  op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN, peer="")
        self.assertEqual(code, 400, payload)
        self.assertEqual(self.profiles(), [])

    def test_store_lock_timeout_returns_retryable_server_busy(self):
        with mock.patch.object(IG, "purge_expired_grants",
                               side_effect=IG.GrantBusyError("installation grant store lock timed out")):
            code, payload = self.call(OPEN_PATH, {"repositories": REPOS},
                                      op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 503, payload)
        self.assertEqual(payload.get("error_class"), "SERVER_BUSY")
        self.assertIn("Retry the operation shortly", payload.get("error", ""))
        self.assertEqual(self.profiles(), [])

    def test_agent_classifies_explicit_server_busy_response_as_retryable(self):
        response = urllib.error.HTTPError(
            "https://xyz.example.test/v1/install-grant", 503, "busy", {},
            io.BytesIO(json.dumps({"error": "temporarily busy",
                                   "error_class": "SERVER_BUSY"}).encode()))

        class Opener:
            def open(self, *args, **kwargs):
                raise response

        with mock.patch.object(mgmt, "_sign_request_headers", return_value={}), \
             mock.patch.object(mgmt.AGENT_PROXY, "load_proxy", return_value=None), \
             mock.patch.object(mgmt.AGENT_PROXY, "build_opener", return_value=Opener()), \
             mock.patch.object(mgmt, "_tls_context", return_value=None):
            with self.assertRaises(mgmt.MgmtUnavailableError):
                mgmt._request_json("POST", "https://xyz.example.test/v1/install-grant",
                                   {"repositories": REPOS}, root=self.tmp.name)

    def test_unsigned_request_is_refused_and_changes_nothing(self):
        body = json.dumps({"repositories": REPOS, "os_family": "ubuntu"}).encode("utf-8")
        code, payload = mgmt.handle_allocator_http(
            self.plane, "POST", OPEN_PATH,
            {"Content-Type": "application/json", "X-Machine-Id": MACHINE_A},
            body, verifier=self.verifier, peer_host="203.0.113.77")
        self.assertEqual(code, 403, payload)
        self.assertEqual(self.profiles(), [])

    def test_replayed_signature_is_refused(self):
        body = json.dumps({"repositories": REPOS, "os_family": "ubuntu"}).encode("utf-8")
        headers = _signed_headers(self.key, MACHINE_A, body,
                                  MGMT.MGMT_OP_INSTALL_GRANT_OPEN, "POST", OPEN_PATH)
        first = mgmt.handle_allocator_http(self.plane, "POST", OPEN_PATH, headers, body,
                                           verifier=self.verifier, peer_host="203.0.113.77")
        self.assertEqual(first[0], 200, first)
        second = mgmt.handle_allocator_http(self.plane, "POST", OPEN_PATH, headers, body,
                                            verifier=self.verifier, peer_host="203.0.113.77")
        self.assertEqual(second[0], 403, second)
        self.assertEqual(second[1].get("error_class"), "REPLAY_REJECTED")

    def test_non_approved_repositories_are_refused(self):
        for repos in (["archive.ubuntu.com:22"], ["*.ubuntu.com:443"], ["10.0.0.5:443"], []):
            with self.subTest(repos=repos):
                code, payload = self.call(OPEN_PATH, {"repositories": repos},
                                          op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
                self.assertEqual(code, 400, payload)
                self.assertEqual(self.profiles(), [])

    def test_server_repository_scope_is_required_and_cannot_be_widened_by_agent(self):
        code, payload = self.call(
            OPEN_PATH, {"repositories": REPOS, "os_family": "unknown-linux"},
            op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 400, payload)
        self.allocator.cfg["install_repository_allowlist"] = {
            "ubuntu": ["mirror.example.test:443"]
        }
        code, payload = self.call(
            OPEN_PATH, {"repositories": REPOS, "os_family": "ubuntu"},
            op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 400, payload)
        self.assertEqual(self.profiles(), [])

    def test_the_server_grants_its_own_list_when_none_is_named(self):
        self.allocator.cfg["install_repository_allowlist"] = {"ubuntu": ["mirror.example.test:443"]}
        code, payload = self.call(OPEN_PATH, {"os_family": "ubuntu"}, op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual((code, payload.get("repositories")), (200, ["mirror.example.test:443"]), payload)

    def test_a_setup_command_with_a_locator_gets_a_grant_before_enrollment(self):
        machine, name = "machine-entry-01", "entry-host"
        self.allocator.cfg["install_repository_allowlist"] = {"ubuntu": ["mirror.example.test:443"]}
        issued = self.allocator.issue_bootstrap_ticket([], 600, entry_platform="linux")
        values = [value for part in issued for value in (part.values() if isinstance(part, dict) else [part])]
        locator = next(value for value in values if isinstance(value, str) and self.mod.ZT.is_bootstrap_locator(value))
        key, _pub, _mac = _write_identity(Path(self.tmp.name) / "entry", machine, name)
        other, _pub, _mac = _write_identity(Path(self.tmp.name) / "other", machine, name)

        def post(_root, path, payload):
            if path == "/bootstrap/entry/request":
                return self.allocator.request_entry_registration(payload)[1]
            return self.allocator.open_bootstrap_install_grant(
                json.dumps(payload).encode(), peer_host="203.0.113.77", plane=self.plane)[1]

        def grant(key_path=key, machine_id=machine, **patched):
            with mock.patch.object(mgmt, "_bootstrap_post", patched.get("post", post)), \
                    mock.patch.object(mgmt, "resolve_mgmt_base_url", return_value="https://server.example.test"):
                return mgmt.open_entry_install_grant_on_server(locator=locator, machine_id=machine_id, hostname=name,
                                                               key_path=key_path, os_family="ubuntu")

        opened = grant()
        self.assertEqual(opened["repositories"], ["mirror.example.test:443"])
        ticket = next(iter(Path(self.allocator.bootstrap_dir).glob("*.json")))
        record = json.loads(ticket.read_text())
        self.assertIsNone(record.get("bound_machine_id") or None, "the command is not used up")
        self.assertFalse(record.get("completed_at"))
        self.assertTrue(record["install_grant_holder_id"].startswith("bootstrap:"))
        # Another key or machine, or a claim that was made for something else, gets nothing.
        with self.assertRaises(mgmt.MgmtSyncError):
            grant(key_path=other)
        with self.assertRaises(mgmt.MgmtSyncError):
            grant(machine_id="machine-entry-02")

        def replayed(root, path, payload):
            return post(root, path, payload) if path.endswith("request") else post(root, path, dict(payload, nonce="0" * 64))
        with self.assertRaises(mgmt.MgmtSyncError):
            grant(post=replayed)
        record["revoked_at"] = "2026-01-01T00:00:00Z"
        ticket.write_text(json.dumps(record))
        with self.assertRaises(mgmt.MgmtSyncError):
            grant()

    def test_close_removes_the_grant_and_is_idempotent(self):
        code, payload = self.call(OPEN_PATH, {"repositories": REPOS},
                                  op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 200, payload)
        grant_id = payload["grant_id"]
        code, closed = self.call(CLOSE_PATH, {"grant_id": grant_id},
                                 op=MGMT.MGMT_OP_INSTALL_GRANT_CLOSE)
        self.assertEqual(code, 200, closed)
        self.assertTrue(closed.get("closed"))
        self.assertEqual(self.profiles(), [])
        self.assertEqual(self.decide("security.ubuntu.com", 443), "DENY")
        code, again = self.call(CLOSE_PATH, {"grant_id": grant_id},
                                op=MGMT.MGMT_OP_INSTALL_GRANT_CLOSE)
        self.assertEqual(code, 200, again)
        self.assertFalse(again.get("closed"))

    def test_another_agents_grant_cannot_be_closed(self):
        code, payload = self.call(OPEN_PATH, {"repositories": REPOS},
                                  op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 200, payload)
        machine_b = "b" * 32
        self.plane.upsert_client(machine_b, label="agent-b")
        key_b, pub_b, mac_b = _write_identity(Path(self.tmp.name) / "agent-b", machine_b, "agent-b")
        state = json.loads(Path(self.cfg["registry_file"]).read_text(encoding="utf-8"))
        state["clients"][machine_b] = {
            "hostname": "agent-b", "services": {}, "mgmt_status": "enrolled",
            "mgmt_pubkey": pub_b, "mgmt_mac_key": mac_b,
        }
        self.mod.atomic_write_json(self.cfg["registry_file"], state)
        body = json.dumps({"grant_id": payload["grant_id"]}).encode("utf-8")
        headers = _signed_headers(key_b, machine_b, body,
                                  MGMT.MGMT_OP_INSTALL_GRANT_CLOSE, "POST", CLOSE_PATH)
        code, out = mgmt.handle_allocator_http(self.plane, "POST", CLOSE_PATH, headers, body,
                                               verifier=self.verifier, peer_host="203.0.113.77")
        self.assertEqual(code, 200, out)
        self.assertFalse(out.get("closed"))
        self.assertEqual(self.profiles(), [])
        self.assertEqual(self.decide("security.ubuntu.com", 443), "DENY")

    def test_expired_grant_is_purged_by_the_next_signed_management_request(self):
        # The gateway honours a grant only until its own expiry, so the grant
        # must outlive the signing and database work before the first check.
        code, payload = self.call(OPEN_PATH, {"repositories": REPOS, "lifetime_sec": 60},
                                  op=MGMT.MGMT_OP_INSTALL_GRANT_OPEN)
        self.assertEqual(code, 200, payload)
        self.assertEqual(self.decide("security.ubuntu.com", 443), "DENY")
        record = json.loads(self.store.read_text(encoding="utf-8"))
        for grant in record["grants"].values():
            grant["expires_at"] = int(time.time()) - 5
        self.store.write_text(json.dumps(record), encoding="utf-8")
        mgmt._INSTALL_GRANT_PURGE["at"] = 0.0
        headers = _signed_headers(self.key, MACHINE_A, b"", MGMT.MGMT_OP_CATALOG_READ,
                                  "GET", "/v1/catalog")
        code, _out = mgmt.handle_allocator_http(
            self.plane, "GET", "/v1/catalog", headers, b"",
            verifier=self.verifier, peer_host="203.0.113.77")
        self.assertEqual(code, 200)
        self.assertEqual(self.profiles(), [])
        self.assertEqual(self.decide("security.ubuntu.com", 443), "DENY")


if __name__ == "__main__":
    unittest.main()
