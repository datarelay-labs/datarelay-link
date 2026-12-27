#!/usr/bin/env python3
"""IE-1/IE-2: authenticated, scoped installation grant regressions."""
from __future__ import annotations

import json
import base64
import errno
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
import drlink_install_grant as IG  # noqa: E402
import drlink_runtime_policy as RP  # noqa: E402
import drlink_v24 as v24  # noqa: E402

REPOS = ["archive.ubuntu.com:80", "security.ubuntu.com:443"]
SOURCE = "203.0.113.77"
NOW = 1_800_000_000


def decide(plane, host, port, *, source=SOURCE, protocol=None, at=NOW):
    """Authorize as the live gateway does, with the wall clock pinned to ``at``."""
    proto = protocol or ("https" if port == 443 else "http")
    with mock.patch.object(IG.time, "time", return_value=at):
        return RP.authorize_internet(
            plane, source_ip=source, hostname=host, port=port, protocol=proto)["decision"]


class PolicyCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        self.addCleanup(os.environ.pop, "FRP_DEPLOY_TEST_ROOT", None)
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(self.plane.close)
        v24.ensure_policy_mode(self.plane, "internet", "whitelist", oneshot=True)
        self.store = self.root / "install-grants.json"

    def open(self, **kw):
        params = dict(holder_kind="enrollment", holder_id="enr-1234567890",
                      source_ip=SOURCE, repositories=REPOS, now=NOW,
                      plane=self.plane, store_path=self.store)
        params.update(kw)
        return IG.open_grant(**params)

    def rules(self):
        return [r["name"] for r in self.plane.conn.execute(
            "SELECT name FROM policy_rules WHERE plane = 'internet'")]

    def objects(self):
        return [r["name"] for r in self.plane.conn.execute("SELECT name FROM objects")]


class GrantLifecycle(PolicyCase):
    def test_allocator_installer_relay_limiter_preserves_management_capacity(self):
        import importlib.util
        path = ROOT / "server" / "frp-port-allocator.py"
        spec = importlib.util.spec_from_file_location("install_grant_allocator_limiter_test", path)
        allocator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(allocator)
        limiter = allocator.InstallRelayLimiter(maximum=3, per_grant=2)

        self.assertTrue(limiter.acquire("grant-a"))
        self.assertTrue(limiter.acquire("grant-a"))
        self.assertFalse(limiter.acquire("grant-a"), "one grant must not occupy all relays")
        self.assertTrue(limiter.acquire("grant-b"))
        self.assertFalse(limiter.acquire("grant-c"), "global installer relay cap must be enforced")
        limiter.release("grant-a")
        self.assertTrue(limiter.acquire("grant-c"), "released tunnel capacity must be reusable")

    def test_grant_relay_reauthorizes_without_an_internet_access_generation(self):
        import importlib.util
        gw_path = ROOT / "server" / "frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("install_reauth_gateway_test", gw_path)
        gateway = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)
        runtime = gateway.RT

        class FakeSocket:
            closed = False
            def setblocking(self, _value): pass
            def close(self): self.closed = True

        client, upstream = FakeSocket(), FakeSocket()
        authorize = mock.Mock(return_value=False)
        with mock.patch.object(runtime, "_native_relay", return_value=None), \
             mock.patch.object(runtime.time, "monotonic", side_effect=[0.0, 0.0, 1.0]), \
             mock.patch.dict(os.environ, {"DRLINK_EGRESS_RUNTIME": "python"}):
            outcome = runtime.relay_bidirectional(
                client, upstream, authorize_fn=authorize,
                revalidate_interval=0.5, idle_timeout=10,
            )
        self.assertEqual(outcome, runtime.EG.AUDIT_POLICY_REVOKED)
        authorize.assert_called_once_with()
        self.assertTrue(client.closed)
        self.assertTrue(upstream.closed)

    def test_controlled_egress_relay_uses_grant_identity_and_exact_scope(self):
        import importlib.util
        import threading
        gw_path = ROOT / "server" / "frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("install_relay_gateway_test", gw_path)
        gateway = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)

        class FakeSocket:
            def __init__(self):
                self.sent = []
                self.closed = False
            def sendall(self, data): self.sent.append(data)
            def close(self): self.closed = True
            def shutdown(self, _how): pass
            def settimeout(self, _timeout): pass
            def setblocking(self, _value): pass

        class FakeGrant:
            record = {"repositories": ["security.ubuntu.com:443"]}
            def authenticate_relay(self, _gid, _secret, **_kw): return self.record
            def register_relay_session(self, *_args, **_kw): return True
            def relay_session_active(self, *_args, **_kw): return True
            def unregister_relay_session(self, *_args): pass

        class FakeCache:
            lock = threading.RLock()
            cfg = {}
            def authorize(self, **_kw): raise AssertionError("ordinary IA must not authorize grants")

        class FakeGateway:
            cache = FakeCache()
            dns = type("DNS", (), {"resolve_validated": lambda self, _host, _source="": ["203.0.113.9"]})()
            def __init__(self): self.acquired = 0; self.released = 0
            def try_acquire(self): self.acquired += 1; return True
            def release(self): self.released += 1
            def try_acquire_source(self, _source): return True
            def release_source(self, _source): pass
            def bump_active(self, _delta): pass

        fake_grant = FakeGrant()
        gw = FakeGateway()
        client = FakeSocket()
        upstream = FakeSocket()
        with mock.patch.object(gateway, "_connect_authorized",
                               return_value=(upstream, {"decision": "ALLOW"})), \
             mock.patch.object(gateway, "_read_and_validate_client_hello",
                               return_value=(b"hello", "security.ubuntu.com", None)), \
             mock.patch.object(gateway.RT, "relay_bidirectional") as relay:
            gateway.handle_install_connect(
                gw, client, hostname="security.ubuntu.com", port=443,
                grant_id="ig_0123456789abcdef", session_secret="session-secret",
                grant_module=fake_grant, grant_store=self.store)
        self.assertEqual(client.sent, [b"HTTP/1.1 200 Connection Established\r\n\r\n"])
        self.assertEqual(gw.acquired, 1)
        self.assertEqual(gw.released, 1)
        self.assertIs(relay.call_args.kwargs["cache"], gw.cache)
        self.assertEqual(relay.call_args.kwargs["session"]["source_ip"], "<install-grant>")
        self.assertTrue(relay.call_args.kwargs["authorize_fn"]())

        fake_grant.record = {"repositories": ["archive.ubuntu.com:80"]}
        denied_gateway = FakeGateway()
        denied = FakeSocket()
        gateway.handle_install_connect(
            denied_gateway, denied, hostname="security.ubuntu.com", port=443,
            grant_id="ig_0123456789abcdef", session_secret="session-secret",
            grant_module=fake_grant, grant_store=self.store)
        self.assertIn(b"403 Forbidden", denied.sent[0])
        self.assertEqual(denied_gateway.acquired, 0)

        fake_grant.authenticate_relay = lambda *_args, **_kw: None
        unauthenticated_gateway = FakeGateway()
        unauthenticated = FakeSocket()
        gateway.handle_install_connect(
            unauthenticated_gateway, unauthenticated,
            hostname="security.ubuntu.com", port=443,
            grant_id="ig_0123456789abcdef", session_secret="wrong-session",
            grant_module=fake_grant, grant_store=self.store)
        self.assertIn(b"407 Proxy Authentication Required", unauthenticated.sent[0])
        self.assertEqual(unauthenticated_gateway.acquired, 0)

    def test_http_repository_tunnel_uses_scoped_grant_without_tls_sni_probe(self):
        import importlib.util
        import threading
        gw_path = ROOT / "server" / "frp-egress-gateway.py"
        spec = importlib.util.spec_from_file_location("install_http_relay_gateway_test", gw_path)
        gateway = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gateway)

        class FakeSocket:
            def __init__(self): self.sent = []
            def sendall(self, data): self.sent.append(data)
            def close(self): pass
            def shutdown(self, _how): pass
            def settimeout(self, _timeout): pass
            def setblocking(self, _value): pass

        class Grant:
            def authenticate_relay(self, *_args, **_kwargs):
                return {"repositories": ["archive.ubuntu.com:80"]}
            def register_relay_session(self, *_args, **_kwargs): return True
            def relay_session_active(self, *_args, **_kwargs): return True
            def unregister_relay_session(self, *_args): pass

        class Cache:
            lock = threading.RLock()
            cfg = {}

        class GW:
            cache = Cache()
            dns = type("DNS", (), {"resolve_validated": lambda _self, _host, _source="": ["93.184.216.34"]})()
            def try_acquire(self): return True
            def try_acquire_source(self, _source): return True
            def bump_active(self, _delta): pass
            def release_source(self, _source): pass
            def release(self): pass

        request, upstream = FakeSocket(), FakeSocket()
        with mock.patch.object(gateway, "_connect_authorized",
                               return_value=(upstream, {"decision": "ALLOW"})), \
             mock.patch.object(gateway, "_read_and_validate_client_hello",
                               side_effect=AssertionError("HTTP mirror must not require TLS SNI")), \
             mock.patch.object(gateway.RT, "relay_bidirectional") as relay:
            gateway.handle_install_connect(
                GW(), request, hostname="archive.ubuntu.com", port=80,
                grant_id="ig_0123456789abcdef", session_secret="secret",
                grant_module=Grant(), grant_store=self.store, response_upgrade=True)
        self.assertEqual(request.sent, [
            b"HTTP/1.1 101 Switching Protocols\r\n"
            b"Connection: Upgrade\r\nUpgrade: drlink-install/1\r\n\r\n"
        ])
        self.assertEqual(relay.call_args.kwargs["session"]["protocol"], gateway.EG.PROTOCOL_HTTP)

    def test_relay_authorization_accepts_only_strict_basic_grant_credentials(self):
        secret = "A" * 43
        token = base64.b64encode(("ig_0123456789abcdef:" + secret).encode()).decode()
        self.assertEqual(IG.parse_relay_authorization("Basic " + token),
                         ("ig_0123456789abcdef", secret))
        for bad in ("", "Bearer " + token, "Basic " + token + " extra",
                    "Basic !!!", "Basic " + base64.b64encode(b"wrong").decode(),
                    "Basic " + base64.b64encode(b"ig_BAD:secret").decode(),
                    "Basic " + base64.b64encode(b"ig_0123456789abcdef:").decode()):
            with self.subTest(value=bad):
                self.assertIsNone(IG.parse_relay_authorization(bad))

    def test_session_secret_is_hashed_and_bound_to_one_grant_at_shared_nat(self):
        first = self.open()
        second = self.open(holder_id="enr-0987654321")
        self.assertEqual(first["source_ip"], second["source_ip"])
        self.assertIsNotNone(IG.authenticate_relay(
            first["id"], first["session_secret"], store_path=self.store, now=NOW))
        self.assertIsNone(IG.authenticate_relay(
            first["id"], second["session_secret"], store_path=self.store, now=NOW))
        self.assertIsNone(IG.authenticate_relay(
            second["id"], first["session_secret"], store_path=self.store, now=NOW))
        raw = self.store.read_text(encoding="utf-8")
        self.assertNotIn(first["session_secret"], raw)
        self.assertNotIn(second["session_secret"], raw)

    def test_close_expiry_and_revoke_close_registered_relay_sockets(self):
        class FakeSocket:
            def __init__(self):
                self.closed = False

            def shutdown(self, _how):
                pass

            def close(self):
                self.closed = True

        for action in ("close", "expire", "revoke"):
            with self.subTest(action=action):
                grant = self.open(holder_id="enr-%s" % action, lifetime_sec=60)
                sock = FakeSocket()
                self.assertTrue(IG.register_relay_session(
                    grant["id"], grant["session_secret"], "sess-%s" % action, sock,
                    store_path=self.store, now=NOW + 1))
                self.assertTrue(IG.relay_session_active(
                    grant["id"], "sess-%s" % action, store_path=self.store, now=NOW + 2))
                if action == "close":
                    IG.close_grant(grant["id"], plane=self.plane, store_path=self.store,
                                   now=NOW + 3)
                elif action == "expire":
                    IG.purge_expired_grants(plane=self.plane, store_path=self.store,
                                            now=NOW + 60)
                else:
                    IG.revoke_grants_for_holder(
                        "enrollment", "enr-%s" % action, plane=self.plane,
                        store_path=self.store, now=NOW + 3)
                self.assertTrue(sock.closed)
                self.assertFalse(IG.relay_session_active(
                    grant["id"], "sess-%s" % action, store_path=self.store,
                    now=NOW + 61))

    def test_wrong_or_expired_secret_cannot_register_a_relay_socket(self):
        grant = self.open(lifetime_sec=30)

        class FakeSocket:
            closed = False

        sock = FakeSocket()
        self.assertFalse(IG.register_relay_session(
            grant["id"], "wrong-secret", "wrong", sock, store_path=self.store, now=NOW))
        self.assertFalse(IG.register_relay_session(
            grant["id"], grant["session_secret"], "expired", sock,
            store_path=self.store, now=NOW + 30))
        self.assertFalse(IG.relay_session_active(
            grant["id"], "wrong", store_path=self.store, now=NOW))

    def test_grant_allows_only_the_granted_repositories_from_the_observed_source(self):
        grant = self.open()
        self.assertTrue(grant["id"])
        self.assertEqual(grant["expires_at"], NOW + IG.DEFAULT_LIFETIME_SEC)
        self.assertEqual(grant["repositories"], REPOS)
        # The grant is usable only through its authenticated relay credential;
        # ordinary Internet Access stays default-deny, including at this NAT IP.
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443), "DENY")
        self.assertEqual(decide(self.plane, "archive.ubuntu.com", 80), "DENY")
        for host, port in (("evil.example", 443), ("security.ubuntu.com", 8443),
                           ("archive.ubuntu.com", 443), ("security.ubuntu.com", 80)):
            self.assertEqual(decide(self.plane, host, port), "DENY", (host, port))
        self.assertEqual(
            decide(self.plane, "security.ubuntu.com", 443, source="198.51.100.9"), "DENY")

    def test_grant_scope_is_not_materialized_as_shared_source_ip_rules(self):
        grant = self.open()
        self.assertEqual(grant["rules"], [])
        stored = IG.read_store(self.store)["grants"][grant["id"]]
        self.assertEqual(stored["objects"], [])
        self.assertEqual(self.rules(), [])
        self.assertEqual(self.objects(), [])

    def test_policy_mode_is_never_changed_and_is_not_a_grant_prerequisite(self):
        before = v24.get_access_policy(self.plane, "internet")
        self.open()
        self.assertEqual(v24.get_access_policy(self.plane, "internet"), before)
        other = ControlPlane(tempfile.mkdtemp(prefix="ig-nomode-"))
        self.addCleanup(other.close)
        grant = IG.open_grant(holder_kind="enrollment", holder_id="enr-1234567890",
                              source_ip=SOURCE, repositories=REPOS, now=NOW, plane=other,
                              store_path=self.root / "other-grants.json")
        self.assertTrue(grant["id"])
        self.assertEqual([r for r in other.conn.execute("SELECT name FROM policy_rules")], [])

    def old_rule(self, name, description="", *, host="security.ubuntu.com"):
        """An allow rule like the ones that a grant made before it had its own relay."""
        plane = self.plane
        plane.set_object_type(name + "-src", "host")
        plane.set_object_value(name + "-src", SOURCE)
        plane.set_object_type(name + "-dst", "fqdn")
        plane.set_object_value(name + "-dst", host)
        plane.set_rule("internet", name)
        plane.set_rule_source("internet", name, name + "-src")
        plane.set_rule_destination("internet", name, name + "-dst")
        plane.set_rule_service("internet", name, "tcp", 443)
        plane.set_rule_action("internet", name, "allow")
        plane.set_rule_enabled("internet", name, True, confirm=True)
        plane.conn.execute("UPDATE policy_rules SET description = ? WHERE name = ?", (description, name))
        plane.conn.commit()

    def test_close_removes_the_old_rules_and_is_idempotent(self):
        grant = self.open()
        rule = IG.RULE_PREFIX + "old"
        self.old_rule(rule, "%s%d" % (IG.EXPIRY_MARKER, NOW + 600))
        record = json.loads(self.store.read_text(encoding="utf-8"))
        record["grants"][grant["id"]]["rules"] = [rule]
        self.store.write_text(json.dumps(record), encoding="utf-8")
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443), "ALLOW")
        self.assertTrue(IG.close_grant(grant["id"], plane=self.plane,
                                       store_path=self.store, now=NOW + 10))
        self.assertEqual(self.rules(), [])
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443), "DENY")
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 10))
        self.assertFalse(IG.close_grant(grant["id"], plane=self.plane,
                                        store_path=self.store, now=NOW + 11))

    def test_expiry_closes_the_grant_and_denies_again(self):
        grant = self.open()
        later = NOW + IG.DEFAULT_LIFETIME_SEC + 1
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=later))
        self.assertEqual(
            IG.purge_expired_grants(plane=self.plane, store_path=self.store, now=later),
            [grant["id"]])
        self.assertEqual(IG.read_store(self.store)["grants"][grant["id"]]["status"], "expired")

    def test_expired_grant_denies_new_access_without_waiting_for_a_purge(self):
        """Expiry is enforced where access is decided, not by a later cleanup."""
        grant = self.open(lifetime_sec=60)
        self.assertEqual(grant["expires_at"], NOW + 60)
        self.assertTrue(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 59))
        for at in (NOW + 60, NOW + 61, NOW + 75):
            self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=at), at)

    def test_expired_grant_rule_never_hides_another_allow_rule(self):
        """An expired grant is ignored, not turned into a blanket deny."""
        self.old_rule(IG.RULE_PREFIX + "old", "%s%d" % (IG.EXPIRY_MARKER, NOW + 60))
        self.old_rule("keep-rule")
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443, at=NOW + 600), "ALLOW")
        self.assertEqual(decide(self.plane, "archive.ubuntu.com", 443, at=NOW + 600), "DENY")

    def test_an_old_grant_rule_allows_only_until_its_own_expiry(self):
        """The decision itself reads the expiry: no purge runs here and no grant file exists."""
        self.old_rule(IG.RULE_PREFIX + "old", "%s%d" % (IG.EXPIRY_MARKER, NOW + 60))
        for at, decision in ((NOW, "ALLOW"), (NOW + 59, "ALLOW"), (NOW + 60, "DENY"), (NOW + 600, "DENY")):
            self.assertEqual(decide(self.plane, "security.ubuntu.com", 443, at=at), decision, at)
        self.assertFalse(self.store.exists())

    def test_a_grant_rule_without_a_valid_expiry_is_never_honoured(self):
        for number, description in enumerate(("", IG.EXPIRY_MARKER, IG.EXPIRY_MARKER + "soon", "made by hand")):
            self.old_rule("%sbad-%d" % (IG.RULE_PREFIX, number), description)
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443), "DENY")
        self.old_rule("ordinary")
        self.assertEqual(decide(self.plane, "security.ubuntu.com", 443), "ALLOW")

    def test_only_an_allow_grant_rule_can_expire_a_deny_is_never_skipped(self):
        """Skipping a deny rule would widen access, so only allow rules lapse."""
        from drlink_control_plane import install_grant_rule_is_live as live

        marker = IG.EXPIRY_MARKER
        self.assertTrue(live("igrant-x", "%s%d" % (marker, NOW + 5), NOW))
        self.assertFalse(live("igrant-x", "%s%d" % (marker, NOW), NOW))
        self.assertFalse(live("igrant-x", "", NOW))
        self.assertTrue(live("igrant-x", "", NOW, "deny"))
        self.assertTrue(live("igrant-x", "%s%d" % (marker, NOW - 5), NOW, "DENY"))
        self.assertTrue(live("ordinary-rule", "", NOW))
        self.assertTrue(live("ordinary-rule", "%s%d" % (marker, NOW - 5), NOW))

    def test_malformed_expiry_values_are_never_live(self):
        from drlink_control_plane import install_grant_rule_is_live as live

        marker = IG.EXPIRY_MARKER
        for bad in ("\u00b2", "\u0663", " ", "-1", "0", "1e9", "%s%d" % (marker, 0),
                    marker + "\u0661\u0662", marker + " %d" % (NOW + 99),
                    marker + "-%d" % (NOW + 99), marker + "0x10"):
            self.assertFalse(live("igrant-x", bad, NOW), repr(bad))

    def test_a_grant_whose_stored_record_is_gone_authenticates_nobody(self):
        grant = self.open()
        self.assertTrue(IG.authenticate_relay(
            grant["id"], grant["session_secret"], store_path=self.store, now=NOW))
        self.store.unlink()
        self.assertIsNone(IG.authenticate_relay(
            grant["id"], grant["session_secret"], store_path=self.store, now=NOW))

    def test_an_established_session_is_cut_at_its_next_revalidation_after_expiry(self):
        """The gateway re-authorizes live sessions; expiry must reach them too."""
        grant = self.open(lifetime_sec=60)
        class FakeSocket:
            def shutdown(self, _how): pass
            def close(self): pass
        sock = FakeSocket()
        self.assertTrue(IG.register_relay_session(
            grant["id"], grant["session_secret"], "expire-session", sock,
            store_path=self.store, now=NOW + 10))
        self.assertTrue(IG.relay_session_active(
            grant["id"], "expire-session", store_path=self.store, now=NOW + 59))
        self.assertFalse(IG.relay_session_active(
            grant["id"], "expire-session", store_path=self.store, now=NOW + 60))

    def test_a_closed_or_replaced_grant_stops_allowing_at_once(self):
        first = self.open()
        self.assertTrue(IG.authenticate_relay(
            first["id"], first["session_secret"], store_path=self.store, now=NOW))
        second = self.open(repositories=["archive.ubuntu.com:80"])
        self.assertNotEqual(first["id"], second["id"])
        self.assertIsNone(IG.authenticate_relay(
            first["id"], first["session_secret"], store_path=self.store, now=NOW))
        self.assertTrue(IG.authenticate_relay(
            second["id"], second["session_secret"], store_path=self.store, now=NOW))

    def test_one_active_grant_per_holder(self):
        first = self.open()
        second = self.open(now=NOW + 5)
        self.assertNotEqual(first["id"], second["id"])
        self.assertIsNone(IG.active_grant(first["id"], store_path=self.store, now=NOW + 5))
        self.assertEqual(self.rules(), [])

    def test_revoking_a_holder_closes_its_grants(self):
        grant = self.open()
        IG.revoke_grants_for_holder("enrollment", "enr-1234567890", plane=self.plane,
                                    store_path=self.store, now=NOW + 1)
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 1))

    def test_store_is_owner_only_and_holds_no_plaintext_holder_id(self):
        self.open()
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o600)
        raw = self.store.read_text(encoding="utf-8")
        self.assertNotIn("enr-1234567890", raw)
        self.assertTrue(all(g.get("holder", {}).get("id_sha256")
                            for g in json.loads(raw)["grants"].values()))

    def test_existing_policy_is_untouched(self):
        self.plane.set_object_type("office", "network")
        self.plane.set_object_value("office", "198.51.100.0/24")
        self.plane.set_rule("internet", "ops-lane")
        self.plane.set_rule_source("internet", "ops-lane", "office")
        self.plane.set_object_type("repo", "fqdn")
        self.plane.set_object_value("repo", "repo.example.com")
        self.plane.set_rule_destination("internet", "ops-lane", "repo")
        self.plane.set_rule_service("internet", "ops-lane", "tcp", 443)
        self.plane.set_rule_enabled("internet", "ops-lane", True)

        def snapshot():
            return json.dumps([
                [tuple(r) for r in self.plane.conn.execute(
                    "SELECT name, enabled, action FROM policy_rules WHERE name = 'ops-lane'")],
                [tuple(r) for r in self.plane.conn.execute(
                    "SELECT name, type FROM objects WHERE name IN ('office','repo') ORDER BY name")],
            ])
        before = snapshot()
        grant = self.open()
        self.assertEqual(snapshot(), before)
        self.assertEqual(decide(self.plane, "repo.example.com", 443, source="198.51.100.9"),
                         "ALLOW")
        IG.close_grant(grant["id"], plane=self.plane, store_path=self.store, now=NOW + 1)
        self.assertEqual(snapshot(), before)

    def test_a_failed_open_leaves_no_partial_policy(self):
        with self.assertRaises(IG.GrantError):
            self.open(repositories=["archive.ubuntu.com:80", "10.0.0.5:443"])
        self.assertEqual([r for r in self.rules() if r.startswith(IG.RULE_PREFIX)], [])
        self.assertEqual([o for o in self.objects() if o.startswith(IG.OBJECT_PREFIX)], [])
        self.assertFalse(self.store.exists() and json.loads(
            self.store.read_text(encoding="utf-8"))["grants"])


class GrantValidation(PolicyCase):
    def test_repositories_must_be_approved_public_endpoints(self):
        for repos in ([], ["archive.ubuntu.com:22"], ["archive.ubuntu.com:8080"],
                      ["*.ubuntu.com:443"], ["127.0.0.1:443"], ["10.0.0.5:443"],
                      ["169.254.169.254:80"], ["[::1]:443"], ["archive.ubuntu.com:443/path"],
                      ["archive.ubuntu.com"], ["a" * 300 + ":443"],
                      ["archive.ubuntu.com:443 ;id"],
                      ["r%d.example.com:443" % i for i in range(IG.MAX_REPOSITORIES + 1)]):
            with self.subTest(repos=repos), self.assertRaises(IG.GrantError):
                self.open(repositories=repos)
            self.assertEqual([r for r in self.rules() if r.startswith(IG.RULE_PREFIX)], [])

    def test_holder_and_source_are_required(self):
        for kw in ({"holder_kind": ""}, {"holder_kind": "owner"}, {"holder_id": ""},
                   {"source_ip": ""}, {"source_ip": "not-an-ip"},
                   {"source_ip": "127.0.0.1"}, {"source_ip": "0.0.0.0"}):
            with self.subTest(kw=kw), self.assertRaises(IG.GrantError):
                self.open(**kw)

    def test_lifetime_is_bounded(self):
        for bad in (0, -1, IG.MAX_LIFETIME_SEC + 1, "abc"):
            with self.subTest(bad=bad), self.assertRaises(IG.GrantError):
                self.open(lifetime_sec=bad)
        grant = self.open(lifetime_sec=IG.MAX_LIFETIME_SEC)
        self.assertEqual(grant["expires_at"], NOW + IG.MAX_LIFETIME_SEC)

    def test_update_grants_bind_to_an_agent_identity(self):
        grant = self.open(holder_kind="agent", holder_id="host-a-0616534a")
        self.assertEqual(grant["holder_kind"], "agent")
        self.assertIsNotNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 1))

    def test_unknown_grant_id_is_not_active(self):
        self.assertIsNone(IG.active_grant("ig_doesnotexist", store_path=self.store, now=NOW))
        self.assertIsNone(IG.active_grant("", store_path=self.store, now=NOW))


class StoreWriteIsSerialised(PolicyCase):
    """Read-modify-write of the grant records must not interleave."""

    def test_mutators_wait_for_the_store_lock(self):
        import threading

        done = threading.Event()
        started = threading.Event()

        def purge():
            started.set()
            IG.purge_expired_grants(plane=self.plane, store_path=self.store, now=NOW)
            done.set()

        with IG._store_lock(self.store):
            t = threading.Thread(target=purge, daemon=True)
            t.start()
            self.assertTrue(started.wait(5), "mutator thread never started")
            self.assertFalse(done.wait(0.5), "mutator ran while the store lock was held")
        self.assertTrue(done.wait(5), "mutator never ran after the lock was released")
        t.join(5)

    def test_store_lock_is_reentrant_in_one_thread(self):
        import subprocess

        code = ("import sys; sys.path.insert(0, %r);"
                "import drlink_install_grant as IG;"
                "p=sys.argv[1];"
                "\nwith IG._store_lock(p):\n with IG._store_lock(p): print('REENTRANT=PASS')\n"
                % str(ROOT / "lib"))
        try:
            proc = subprocess.run([sys.executable, "-B", "-c", code, str(self.store)],
                                  capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("nested store lock deadlocked on its second flock")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("REENTRANT=PASS", proc.stdout)

    def test_symlinked_lock_file_oserror_is_a_clear_grant_error(self):
        if not hasattr(os, "O_NOFOLLOW"):
            self.skipTest("O_NOFOLLOW is unavailable on this platform")
        lock = self.store.with_name(self.store.name + ".lock")
        target = self.root / "lock-target"
        target.write_text("", encoding="utf-8")
        lock.symlink_to(target)
        with self.assertRaisesRegex(IG.GrantError, "lock file cannot be opened safely"):
            with IG._store_lock(self.store):
                self.fail("symlink lock file unexpectedly opened")

    def test_lock_open_errno_classifies_unsafe_and_retryable_failures(self):
        unsafe = (errno.ELOOP, errno.EACCES, errno.ENOTDIR, errno.EPERM)
        retryable = (errno.EMFILE, errno.ENFILE, errno.ENOSPC, errno.EAGAIN, errno.EINTR)
        for code in unsafe:
            with self.subTest(errno=code), mock.patch.object(IG.os, "open",
                                                              side_effect=OSError(code, "injected")):
                with self.assertRaises(IG.GrantError) as raised:
                    with IG._store_lock(self.store):
                        self.fail("unsafe lock open unexpectedly succeeded")
                self.assertNotIsInstance(raised.exception, IG.GrantBusyError)
                self.assertIn("lock file cannot be opened safely", str(raised.exception))
                self.assertNotIn(str(self.store), str(raised.exception))
        for code in retryable:
            with self.subTest(errno=code), mock.patch.object(IG.os, "open",
                                                              side_effect=OSError(code, "injected")):
                with self.assertRaises(IG.GrantBusyError) as raised:
                    with IG._store_lock(self.store):
                        self.fail("temporarily unavailable lock open unexpectedly succeeded")
                self.assertIn("temporarily unavailable", str(raised.exception))
                self.assertNotIn(str(self.store), str(raised.exception))

    def test_lock_file_is_private_and_separate_from_the_records(self):
        self.open()
        lock = self.store.with_name(self.store.name + ".lock")
        self.assertTrue(lock.is_file())
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        self.assertEqual(len(IG.read_store(self.store)["grants"]), 1)

    def test_other_process_cannot_write_while_lock_is_held(self):
        import subprocess

        code = ("import sys; sys.path.insert(0, %r);"
                "import drlink_install_grant as IG;"
                "IG.STORE_LOCK_TIMEOUT_SEC=0.25\n"
                "try: IG.purge_expired_grants(plane=None, store_path=sys.argv[1], now=1)\n"
                "except IG.GrantError as exc: print(str(exc)); raise SystemExit(23)"
                % str(ROOT / "lib"))
        with IG._store_lock(self.store):
            proc = subprocess.Popen([sys.executable, "-B", "-c", code, str(self.store)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            out, err = proc.communicate(timeout=3)
            self.assertEqual(proc.returncode, 23, out + err)
            self.assertIn("installation grant store lock timed out", out)


if __name__ == "__main__":
    unittest.main()
