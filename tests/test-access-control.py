#!/usr/bin/env python3
"""Unit coverage for Access Control Pack helpers."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_acl():
    path = ROOT / "lib" / "frp_access_control.py"
    spec = importlib.util.spec_from_file_location("frp_access_control", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ACL = load_acl()


class AccessControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.access_path = self.root / "access-control.json"
        self.log_path = self.root / "access-conn.jsonl"
        self.state = ACL.empty_access_state()
        self.registry = {
            "schema_version": 2,
            "clients": {
                "machine-aaa": {
                    "label": "alpha",
                    "hostname": "alpha-host",
                    "services": {
                        "ssh": {"remote_port": 6001, "enabled": True},
                        "web": {"remote_port": 6002, "enabled": True},
                    },
                }
            },
            "reserved": [6001, 6002],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_list_duplicate_name(self):
        lid, lst = ACL.create_access_list(self.state, "Office")
        self.assertTrue(lid.startswith("acl_"))
        self.assertEqual(lst["name"], "Office")
        with self.assertRaises(ACL.AccessError):
            ACL.create_access_list(self.state, "office")
        names = [v["name"] for v in self.state["access_lists"].values()]
        self.assertEqual(names, ["Office"])

    def test_cidr_canonicalize_ipv4_ipv6(self):
        self.assertEqual(ACL.canonicalize_cidr("192.0.2.10"), "192.0.2.10/32")
        self.assertEqual(ACL.canonicalize_cidr("192.0.2.0/24"), "192.0.2.0/24")
        self.assertEqual(ACL.canonicalize_cidr("2001:db8::1"), "2001:db8::1/128")
        self.assertEqual(ACL.canonicalize_cidr("2001:db8::/64"), "2001:db8::/64")

    def test_invalid_cidr(self):
        with self.assertRaises(ACL.AccessError):
            ACL.canonicalize_cidr("not-an-ip")
        with self.assertRaises(ACL.AccessError):
            ACL.canonicalize_cidr("192.0.2.0/99")

    def test_duplicate_equivalent_cidr(self):
        lid, _ = ACL.create_access_list(self.state, "Desk")
        ACL.add_source_entry(self.state, lid, "home", "192.0.2.8")
        with self.assertRaises(ACL.AccessError):
            ACL.add_source_entry(self.state, lid, "home2", "192.0.2.8/32")

    def test_ttl_parse_expires_at(self):
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        exp = ACL.parse_ttl("4h", now=now)
        self.assertEqual(exp, now + timedelta(hours=4))
        self.assertEqual(ACL.format_iso(exp), "2026-01-01T16:00:00Z")

    def test_public_allow(self):
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_ALLOW)
        self.assertEqual(result["reason"], ACL.REASON_PUBLIC)

    def test_allowlist_match_and_deny(self):
        lid, _ = ACL.create_access_list(self.state, "Allow")
        ACL.add_source_entry(self.state, lid, "net", "198.51.100.0/24")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        allow = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.20",
        )
        self.assertEqual(allow["decision"], ACL.DECISION_ALLOW)
        self.assertEqual(allow["reason"], ACL.REASON_CIDR_MATCH)
        deny = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="203.0.113.20",
        )
        self.assertEqual(deny["decision"], ACL.DECISION_DENY)
        self.assertEqual(deny["reason"], ACL.REASON_SOURCE_NOT_ALLOWED)

    def test_expired_deny(self):
        lid, _ = ACL.create_access_list(self.state, "Temp")
        past = (ACL.utc_now() - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        ACL.add_source_entry(self.state, lid, "old", "203.0.113.5", expires_at=past)
        # Force allowlist even with only expired entries via direct mutation.
        self.state.setdefault("service_access", {}).setdefault("machine-aaa", {})["ssh"] = {
            "access_mode": ACL.MODE_ALLOWLIST,
            "access_list_id": lid,
        }
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="203.0.113.5",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_ENTRY_EXPIRED)

    def test_missing_list_fail_closed(self):
        self.state.setdefault("service_access", {}).setdefault("machine-aaa", {})["ssh"] = {
            "access_mode": ACL.MODE_ALLOWLIST,
            "access_list_id": "acl_missing",
        }
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="203.0.113.5",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_ACCESS_LIST_MISSING)

    def test_referenced_delete_rejected(self):
        lid, _ = ACL.create_access_list(self.state, "Used")
        ACL.add_source_entry(self.state, lid, "net", "10.0.0.0/8")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        with self.assertRaises(ACL.AccessError) as ctx:
            ACL.delete_access_list(self.state, lid)
        msg = str(ctx.exception).lower()
        self.assertTrue(
            "still referenced" in msg or "still assigned" in msg,
            msg,
        )
        self.assertIn("unset acl", msg)

    def test_empty_allowlist_assign_rejected(self):
        lid, _ = ACL.create_access_list(self.state, "Empty")
        with self.assertRaises(ACL.AccessError) as ctx:
            ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        self.assertIn("No allowed sources", str(ctx.exception))

    def test_release_binding_cleanup_helpers(self):
        lid, _ = ACL.create_access_list(self.state, "Cleanup")
        ACL.add_source_entry(self.state, lid, "net", "10.1.0.0/16")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        ACL.set_service_binding(self.state, "machine-aaa", "web", ACL.MODE_ALLOWLIST, lid)
        self.assertTrue(ACL.clear_service_binding(self.state, "machine-aaa", "ssh"))
        self.assertEqual(
            ACL.get_service_binding(self.state, "machine-aaa", "ssh")["access_mode"],
            ACL.MODE_PUBLIC,
        )
        removed = ACL.clear_client_bindings(self.state, "machine-aaa")
        self.assertEqual(removed, 1)
        self.assertNotIn("machine-aaa", self.state.get("service_access") or {})

    def test_conn_log_allow_deny_without_secrets(self):
        event = {
            "timestamp": ACL.utc_now_iso(),
            "client_id": "machine-aaa",
            "client_label": "alpha",
            "service_id": "ssh",
            "public_port": 6001,
            "source_ip": "198.51.100.1",
            "access_mode": ACL.MODE_PUBLIC,
            "decision": ACL.DECISION_ALLOW,
            "reason": ACL.REASON_PUBLIC,
            "token": "should-not-appear",
            "server_token": "nope",
        }
        ACL.emit_conn_log(event, path=self.log_path)
        deny = dict(event)
        deny["decision"] = ACL.DECISION_DENY
        deny["reason"] = ACL.REASON_SOURCE_NOT_ALLOWED
        ACL.emit_conn_log(deny, path=self.log_path)
        text = self.log_path.read_text(encoding="utf-8")
        self.assertIn('"decision":"ALLOW"', text)
        self.assertIn('"decision":"DENY"', text)
        self.assertNotIn("should-not-appear", text)
        self.assertNotIn("server_token", text)
        self.assertNotIn("nope", text)

    def test_plugin_authorize_path(self):
        lid, _ = ACL.create_access_list(self.state, "Plugin")
        ACL.add_source_entry(self.state, lid, "office", "192.0.2.0/24")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        proxy = ACL.expected_proxy_name("alpha-host", "machine-aaa", "ssh")
        result = ACL.authorize(
            self.state,
            self.registry,
            proxy_name=proxy,
            source_ip="192.0.2.55",
        )
        self.assertEqual(result["decision"], ACL.DECISION_ALLOW)
        self.assertEqual(result["service_id"], "ssh")
        self.assertEqual(result["client_id"], "machine-aaa")

    def test_unmapped_proxy_fail_closed(self):
        """Registered ALLOWLIST service must DENY when proxy_name mapping fails."""
        lid, _ = ACL.create_access_list(self.state, "Mapped")
        ACL.add_source_entry(self.state, lid, "net", "198.51.100.0/24")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        # Correct mapping still allows.
        good = ACL.expected_proxy_name("alpha-host", "machine-aaa", "ssh")
        allow = ACL.authorize(
            self.state,
            self.registry,
            proxy_name=good,
            source_ip="198.51.100.9",
        )
        self.assertEqual(allow["decision"], ACL.DECISION_ALLOW)
        # Drifted/unknown proxy_name must not PUBLIC-bypass ALLOWLIST.
        deny = ACL.authorize(
            self.state,
            self.registry,
            proxy_name="drifted-host-machine-ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(deny["decision"], ACL.DECISION_DENY)
        self.assertEqual(deny["reason"], ACL.REASON_UNMAPPED_PROXY)
        self.assertNotEqual(deny["decision"], ACL.DECISION_ALLOW)
        self.assertNotEqual(deny.get("reason"), ACL.REASON_PUBLIC)

    def test_last_usable_source_removal_rejected(self):
        lid, _ = ACL.create_access_list(self.state, "LastOne")
        ACL.add_source_entry(self.state, lid, "only", "203.0.113.10")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        with self.assertRaises(ACL.AccessError) as ctx:
            ACL.remove_source_entry(self.state, lid, "203.0.113.10")
        self.assertIn("empty ALLOWLIST", str(ctx.exception))
        self.assertIn("Use Disable", str(ctx.exception))
        # Previous entry preserved; binding stays ALLOWLIST (no PUBLIC fallback).
        entries = self.state["access_lists"][lid]["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["cidr"], "203.0.113.10/32")
        binding = ACL.get_service_binding(self.state, "machine-aaa", "ssh")
        self.assertEqual(binding["access_mode"], ACL.MODE_ALLOWLIST)

    def test_replace_source_atomic_preserves_on_failure(self):
        lid, _ = ACL.create_access_list(self.state, "Replace")
        ACL.add_source_entry(self.state, lid, "old", "198.51.100.1")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        with self.assertRaises(ACL.AccessError):
            ACL.replace_source_entry(self.state, lid, "198.51.100.1", "bad", "not-an-ip")
        entries = self.state["access_lists"][lid]["entries"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["name"], "old")
        self.assertEqual(entries[0]["cidr"], "198.51.100.1/32")
        replaced = ACL.replace_source_entry(
            self.state, lid, "198.51.100.1", "new", "198.51.100.2"
        )
        self.assertEqual(replaced["name"], "new")
        self.assertEqual(replaced["cidr"], "198.51.100.2/32")
        self.assertEqual(len(self.state["access_lists"][lid]["entries"]), 1)

    def test_expired_cleanup_allowed_while_allowlist_empty(self):
        """Expired-only cleanup succeeds; binding stays ALLOWLIST; auth stays DENY."""
        lid, _ = ACL.create_access_list(self.state, "TempOnly")
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0)
        ACL.add_source_entry(
            self.state,
            lid,
            "gone",
            "198.51.100.9",
            expires_at=past.isoformat().replace("+00:00", "Z"),
        )
        # Direct mutation: assign ALLOWLIST that already has only expired sources.
        self.state.setdefault("service_access", {}).setdefault("machine-aaa", {})["ssh"] = {
            "access_mode": ACL.MODE_ALLOWLIST,
            "access_list_id": lid,
        }
        removed = ACL.remove_expired_entries(self.state, lid)
        self.assertEqual(len(removed), 1)
        self.assertEqual(self.state["access_lists"][lid]["entries"], [])
        binding = ACL.get_service_binding(self.state, "machine-aaa", "ssh")
        self.assertEqual(binding["access_mode"], ACL.MODE_ALLOWLIST)
        deny = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(deny["decision"], ACL.DECISION_DENY)
        self.assertNotEqual(deny.get("reason"), ACL.REASON_PUBLIC)

    def test_save_load_roundtrip(self):
        ACL.save_access_state(self.state, path=self.access_path)
        loaded = ACL.load_access_state(path=self.access_path)
        self.assertEqual(loaded["schema_version"], ACL.ACCESS_SCHEMA_VERSION)
        self.assertEqual(loaded["access_lists"], {})


    def test_disabled_service_fail_closed_public_and_allowlist(self):
        """AUDIT-004: disabled registry services must DENY regardless of binding."""
        self.registry["clients"]["machine-aaa"]["services"]["ssh"]["enabled"] = False
        # PUBLIC binding path
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_SERVICE_DISABLED)

        # ALLOWLIST binding path
        lid, _ = ACL.create_access_list(self.state, "DeskNet")
        ACL.add_source_entry(self.state, lid, "desk", "198.51.100.0/24")
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        result = ACL.authorize(
            self.state,
            self.registry,
            client_id="machine-aaa",
            service_id="ssh",
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_SERVICE_DISABLED)

        # Stale proxy NewUserConn path via proxy_name
        proxy = ACL.expected_proxy_name("alpha-host", "machine-aaa", "ssh")
        result = ACL.authorize(
            self.state,
            self.registry,
            proxy_name=proxy,
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_DENY)
        self.assertEqual(result["reason"], ACL.REASON_SERVICE_DISABLED)

        # Re-enable restores PUBLIC allow
        self.registry["clients"]["machine-aaa"]["services"]["ssh"]["enabled"] = True
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_PUBLIC, None)
        result = ACL.authorize(
            self.state,
            self.registry,
            proxy_name=proxy,
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_ALLOW)
        self.assertEqual(result["reason"], ACL.REASON_PUBLIC)

        # Re-enable + matching ALLOWLIST
        ACL.set_service_binding(self.state, "machine-aaa", "ssh", ACL.MODE_ALLOWLIST, lid)
        result = ACL.authorize(
            self.state,
            self.registry,
            proxy_name=proxy,
            source_ip="198.51.100.9",
        )
        self.assertEqual(result["decision"], ACL.DECISION_ALLOW)

    def test_proxy_name_collision_fail_closed(self):
        """AUDIT-009: colliding derived proxy names must not last-write-wins."""
        # Same hostname + same first 8 machine-id chars + same service id
        self.registry["clients"]["machineaabb01"] = {
            "label": "one",
            "hostname": "same-host",
            "services": {"ssh": {"remote_port": 6011, "enabled": True}},
        }
        self.registry["clients"]["machineaabb02"] = {
            "label": "two",
            "hostname": "same-host",
            "services": {"ssh": {"remote_port": 6012, "enabled": True}},
        }
        # Prefixes: machineaabb01[:8]=machinea, machineaabb02[:8]=machinea — collision
        with self.assertRaises(ACL.AccessError) as ctx:
            ACL.build_proxy_map(self.registry)
        self.assertIn("collision", str(ctx.exception).lower())

        # Unique names remain usable
        ok_reg = {
            "schema_version": 2,
            "clients": {
                "aaaaaaaa0001": {
                    "hostname": "host-a",
                    "services": {"ssh": {"remote_port": 6001, "enabled": True}},
                },
                "bbbbbbbb0002": {
                    "hostname": "host-b",
                    "services": {"ssh": {"remote_port": 6002, "enabled": True}},
                },
            },
        }
        mapping = ACL.build_proxy_map(ok_reg)
        self.assertEqual(len(mapping), 2)




class PolicyCacheFailClosedTests(unittest.TestCase):
    """PolicyCache must fail closed when SQLite control plane is unavailable."""

    def test_installed_supervisor_requires_canonical_resources_and_denies_child_admission(self):
        from unittest import mock
        import drlink_mcp_tls as tls
        plane=mock.Mock()
        plane.root='/'
        allocator=mock.Mock()
        allocator.config_path='/etc/drlink/config.json'
        cache=mock.Mock()
        cache.config_path=Path('/etc/drlink/config.json')
        cls=self.plugin.PrivateWebRelaySupervisor
        observer=object.__new__(tls.NativeManagementSourceObserver)
        observer.root=Path('/')
        observer.installed_service='drlink-allocator.service'
        with mock.patch.object(tls,'_require_installed_source_service') as require:
            with self.assertRaisesRegex(ValueError,'canonical service-owned'):
                cls(plane,allocator,cache,workspace=self.root,frps_binary='/usr/local/bin/frps',
                    installed_observer=observer)
            with self.assertRaisesRegex(ValueError,'canonical service-owned'):
                cls(plane,allocator,cache,workspace='/run/drlink/allocator',
                    frps_binary='/usr/local/bin/frps')
            require.assert_not_called()
        supervisor=object.__new__(cls)
        supervisor._installed_observer=observer
        with self.assertRaisesRegex(ValueError,'installed relay qualification requires exact lifecycle owner'):
            supervisor.start({})

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        (self.root / "etc" / "drlink").mkdir(parents=True)
        (self.root / "var" / "lib" / "drlink").mkdir(parents=True)
        self.config_path = self.root / "etc" / "drlink" / "config.json"
        self.config_path.write_text(json.dumps({"deployment_mode": "direct"}) + "\n", encoding="utf-8")
        sys.path.insert(0, str(ROOT / "lib"))
        from drlink_control_plane import ControlPlane
        import drlink_runtime_policy as RP
        self.RP = RP
        self.plane = ControlPlane(str(self.root))
        self.mid = "machineaaamachineaaamachineaaa0001"
        self.plane.set_object_type("office", "network")
        self.plane.set_object_value("office", "198.51.100.0/24")
        self.plane.upsert_client(self.mid, label="alpha", hostname="alpha-host",
                                 addresses=[{"address": "10.0.0.5", "active": True}])
        self.plane.set_published_service(
            self.mid, "ssh", service_type="ssh", target_mode="self",
            target_host="127.0.0.1", target_port=22, enabled=True, public_port=6001,
        )
        self.plane.set_rule("remote", "allow-office")
        self.plane.set_rule_source("remote", "allow-office", "office")
        self.plane.set_rule_destination("remote", "allow-office", "alpha")
        self.plane.set_rule_service("remote", "allow-office", "tcp", 22)
        self.plane.set_rule_action("remote", "allow-office", "allow")
        self.plane.set_rule_enabled("remote", "allow-office", True)
        self.plane.close()
        plugin_path = ROOT / "server" / "frp-access-plugin.py"
        spec = importlib.util.spec_from_file_location("frp_access_plugin_test", str(plugin_path))
        self.plugin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.plugin)
        self.cache = self.plugin.PolicyCache(self.config_path)

    def tearDown(self):
        self.tmp.cleanup()

    def _authorize_via_cache(self, source_ip="198.51.100.9"):
        plane, load_error, _cfg = self.cache.snapshot()
        if load_error is not None or plane is None:
            return {
                "decision": self.RP.DECISION_DENY,
                "reason": self.RP.REASON_DB_UNAVAILABLE,
                "load_error": load_error,
            }
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        return self.RP.authorize_remote(plane, proxy_name=proxy, source_ip=source_ip)

    def test_policy_cache_healthy_allowlist(self):
        plane, load_error, _cfg = self.cache.snapshot()
        self.assertIsNone(load_error)
        self.assertIsNotNone(plane)
        result = self._authorize_via_cache()
        self.assertEqual(result["decision"], self.RP.DECISION_ALLOW)

    def test_missing_db_fail_closed(self):
        result = self._authorize_via_cache()
        self.assertEqual(result["decision"], self.RP.DECISION_ALLOW)
        db = self.root / "var" / "lib" / "drlink" / "drlink.db"
        db.unlink(missing_ok=True)
        for suffix in ("-wal", "-shm"):
            (self.root / "var" / "lib" / "drlink" / ("drlink.db" + suffix)).unlink(missing_ok=True)
        self.cache.reload(force=True)
        plane, load_error, _cfg = self.cache.snapshot()
        self.assertTrue(load_error or plane is None)
        denied = self._authorize_via_cache()
        self.assertEqual(denied["decision"], self.RP.DECISION_DENY)

    def test_isolated_relay_scope_restricts_registration_and_canonical_policy(self):
        from http.client import HTTPConnection
        from threading import Thread
        from drlink_control_plane import ControlPlane
        import drlink_v24 as v24
        with_plane=ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(with_plane,"remote","whitelist",oneshot=True)
            row=with_plane.conn.execute(
                "SELECT id,row_version FROM published_services WHERE client_id=? AND name='ssh'",(self.mid,)).fetchone()
            epoch=with_plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]
            scope={"publication_id":row["id"],"owner_id":self.mid,"generation":row["row_version"],
                "proxy_name":self.RP.expected_proxy_name("alpha-host",self.mid,"ssh"),
                "relay_port":6001,"server_epoch":epoch,"target_host":"127.0.0.1",
                "target_mode":"self","target_port":22}
        finally:
            with_plane.close()
        self.cache.reload(force=True)
        handler=self.plugin.make_handler(self.cache,"/access-auth",relay_fixture_binding=scope)
        server=self.plugin.ThreadingHTTPServer(("127.0.0.1",0),handler)
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        def call(op,content,body_op=None):
            conn=HTTPConnection("127.0.0.1",server.server_address[1],timeout=5)
            try:
                conn.request("POST","/access-auth?op="+op,
                    body=json.dumps({"op":body_op or op,"content":content}),
                    headers={"Content-Type":"application/json"})
                response=conn.getresponse()
                self.assertEqual(response.status,200)
                return json.loads(response.read())
            finally:
                conn.close()
        try:
            register={"proxy_name":scope["proxy_name"],"proxy_type":"tcp","remote_port":6001}
            self.assertFalse(call("NewProxy",register)["reject"])
            for delta in ({"remote_port":0},{"remote_port":6002},{"proxy_type":"udp"},
                          {"proxy_name":"other"},{"group":"shared"},{"group_key":"key"}):
                self.assertTrue(call("NewProxy",dict(register,**delta))["reject"])
            self.assertTrue(call("NewProxy",register,body_op="NewUserConn")["reject"])
            self.assertTrue(call("Login",register)["reject"])
            request={"proxy_name":scope["proxy_name"],"proxy_type":"tcp","remote_addr":"198.51.100.9:12345"}
            self.assertFalse(call("NewUserConn",request)["reject"])
            self.assertTrue(call("NewUserConn",dict(request,remote_addr="203.0.113.9:12345"))["reject"])
            self.assertTrue(call("NewUserConn",dict(request,proxy_name="other"))["reject"])
            # A stale binding cannot be made valid merely by supplying an
            # allowed source and a known proxy name.
            probe=ControlPlane(str(self.root))
            try:
                for delta in ({"generation":scope["generation"]+1},{"server_epoch":"old"},
                              {"publication_id":"other"},{"owner_id":"other"},{"target_port":2222},
                              {"relay_port":6002}):
                    verdict=self.RP.authorize_remote(probe,proxy_name=scope["proxy_name"],
                        source_ip="198.51.100.9",expected_fixture_binding=dict(scope,**delta))
                    self.assertEqual(verdict["decision"],self.RP.DECISION_DENY)
                    self.assertEqual(verdict["reason"],"RELAY_FIXTURE_BINDING_MISMATCH")
            finally:
                probe.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_private_relay_supervisor_retirement_order_and_quarantine(self):
        from unittest import mock
        from threading import Event,RLock
        import frp_frontend as frontend
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        fence=mock.Mock()
        process=mock.Mock()
        process.poll.side_effect=[None,0,0]
        lease={"lease_id":"lease","phase":"RESERVED","scope":{"digest":"scope"}}
        retired={**lease,"phase":"RETIRING"}
        supervisor._lanes={"lease":{"lease":lease,"fence":fence,"stopping":Event(),
            "process":process,"server":None,"thread":None,"directory":None,
            "peer":None,"inventory_password":"fixture"}}
        order=[]
        def retire(*args,**kwargs):
            self.assertTrue(supervisor._lanes["lease"]["stopping"].is_set())
            fence.retire.assert_called_once()
            order.append("retire")
            return retired
        process.terminate.side_effect=lambda:order.append("terminate")
        with mock.patch.object(frontend,"retire_web_relay_lease",side_effect=retire), \
             mock.patch.object(frontend,"release_retired_web_relay_lease") as release:
            self.assertEqual(supervisor.stop("lease")["state"],"RETIRING")
            self.assertEqual(order,["retire","terminate"])
            self.assertIn("lease",supervisor._lanes)
            self.assertIsNone(supervisor._lanes["lease"]["inventory_password"])
            release.assert_not_called()
            proof=lambda _:True
            release.return_value={"state":"RELEASED"}
            self.assertEqual(supervisor.release("lease",ingress_absence=proof)["state"],"RELEASED")
            release.assert_called_once_with(supervisor._plane,supervisor._allocator,retired,
                                            supervisor_absence=proof)
            self.assertNotIn("lease",supervisor._lanes)

    def test_private_relay_closed_callback_must_drain_before_material_removal(self):
        from unittest import mock
        from threading import Event,RLock
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._direct_ingress={}
        callback=mock.Mock()
        callback.closed_requests_drained.return_value=False
        material=mock.Mock(name="material")
        material.name=str(self.root/"absent-material")
        lease={"lease_id":"lease","phase":"RETIRING","scope":{"digest":"scope"}}
        lane={"lease":lease,"fence":mock.Mock(),"stopping":Event(),"process":None,
              "server":None,"thread":None,"closed_callback":callback,"directory":material,
              "peer":None,"inventory_password":"fixture"}
        supervisor._lanes={"lease":lane}
        with mock.patch.object(frontend,"retire_web_relay_lease",return_value=lease), \
             mock.patch.object(tls,"_read_web_resource_record",return_value=None), \
             mock.patch.object(frontend,"release_retired_web_relay_lease") as release:
            self.assertEqual(supervisor.stop("lease")["state"],"DRAINING")
            self.assertIs(lane["closed_callback"],callback)
            material.cleanup.assert_not_called()
            with self.assertRaisesRegex(ValueError,"teardown"):
                supervisor.release("lease",ingress_absence=lambda _:True)
            release.assert_not_called()
            callback.closed_requests_drained.return_value=True
            self.assertEqual(supervisor.stop("lease")["state"],"RETIRING")
            material.cleanup.assert_called_once()
            self.assertIsNone(lane["closed_callback"])

    def test_issued_relay_release_requires_current_negative_generation_receipt(self):
        from unittest import mock
        import hashlib
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        supervisor=mock.Mock()
        supervisor._allocator.registry_lock=mock.MagicMock()
        owner.supervisor=supervisor
        owner.blocked=False
        owner._web_stage=None
        owner.reviews=[]
        supervisor._web_resources=None
        supervisor._ingress=None
        supervisor._draining_ingress=None
        supervisor._direct_ingress={}
        lease={"lease_id":"lease","phase":"RETIRING",
               "runtime_claim":{"claim_id":"a"*32,"claimed_at":1},
               "material_receipt":{"control_review":{"lease_id":"lease"}}}
        retired={**lease,"retirement_receipt":{"claim_id":"fixture"}}
        supervisor._lanes={"lease":{"lease":lease}}
        owner.generation=mock.Mock()
        owner.generation.base=self.root
        raw=b"clean frontend"
        owner.sha256=hashlib.sha256(raw).hexdigest()
        owner.generation.path.read_bytes.return_value=raw
        workers=frozenset({(123,456)})
        owner.generation.verified_generation=(owner.sha256,workers)
        owner.generation.reload_pending=False
        owner.generation.verify_exact.return_value=True
        owner.generation._workers.return_value=workers
        owner.generation._source_boundary_current.return_value=True
        def persist(current):
            supervisor._lanes["lease"]["lease"]=retired
            return retired
        def release(lease_id,*,ingress_absence):
            self.assertEqual(lease_id,"lease")
            if not ingress_absence(retired):
                raise ValueError("receipt changed")
        supervisor.persist_local_retirement.side_effect=persist
        supervisor.release.side_effect=release
        with mock.patch.object(tls,"_read_web_resource_record",return_value=None), \
             mock.patch.object(tls,"_read_private_relay_frontend_journal",return_value=None), \
             mock.patch.object(frontend,"_web_relay_leases_locked",
                               return_value=({"lease":lease},set())) as ledger, \
             mock.patch.object(frontend,"release_retired_web_relay_lease") as cold_release:
            self.assertEqual(owner._release_retired_lanes(),1)
            supervisor.persist_local_retirement.assert_called_once_with(lease)
            # Only the receipted record is eligible after owner restart.
            supervisor._lanes={}
            self.assertEqual(owner._release_retired_lanes(),0)
            cold_release.assert_not_called()
            ledger.return_value=({"lease":retired},set())
            def release_cold(plane,allocator,record,*,supervisor_absence):
                if not supervisor_absence(record):
                    raise ValueError("receipt changed")
            cold_release.side_effect=release_cold
            self.assertEqual(owner._release_retired_lanes(),1)
            unclaimed={k:v for k,v in lease.items() if k!="runtime_claim"}
            ledger.return_value=({"lease":unclaimed},set())
            self.assertEqual(owner._release_retired_lanes(),1)
            self.assertEqual(cold_release.call_args.args[2],unclaimed)
            supervisor.persist_local_retirement.assert_called_once_with(lease)
            ledger.return_value=({"lease":retired},set())
            owner.generation._workers.return_value={(789,123)}
            self.assertEqual(owner._release_retired_lanes(),0)
            owner.generation.verify_exact.return_value=False
            with self.assertRaisesRegex(ValueError,"generation proof"):
                owner._release_retired_lanes()
            self.assertTrue(owner.blocked)

    def test_cold_reboot_relay_releases_only_with_fresh_exact_retirement(self):
        from unittest import mock
        import hashlib
        from types import SimpleNamespace
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        supervisor=mock.Mock()
        supervisor._allocator.registry_lock=mock.MagicMock()
        supervisor._lanes={};supervisor._direct_ingress={}
        supervisor._web_resources=None;supervisor._ingress=None;supervisor._draining_ingress=None
        owner.supervisor=supervisor;owner.blocked=False;owner._web_stage=None;owner.reviews=[]
        owner.generation=mock.Mock();owner.generation.base=Path("/")
        raw=b"clean";owner.sha256=hashlib.sha256(raw).hexdigest()
        workers=frozenset({(200,"20")})
        owner.generation.path.read_bytes.return_value=raw
        owner.generation.verified_generation=(owner.sha256,workers)
        owner.generation.reload_pending=False;owner.generation.verify_exact.return_value=True
        owner.generation._workers.return_value=workers
        owner.generation._source_boundary_current.return_value=True
        old={"host_digest":"a"*64,"boot_id":"11111111-1111-4111-8111-111111111111"}
        new={**old,"boot_id":"22222222-2222-4222-8222-222222222222"}
        lease={"lease_id":"lease","phase":"RETIRING","scope":{"server_epoch":"epoch"},
               "runtime_claim":{"claim_id":"a"*32,"claimed_at":1,"native_boot":old},
               "material_receipt":{"control_review":{"lease_id":"lease"}}}
        retired={**lease,"retirement_receipt":{"claim_id":"a"*32}}
        supervisor._plane.conn.execute.return_value.fetchone.return_value=("epoch",)
        def persist(plane,allocator,current,*,local_absence):
            self.assertEqual(current,lease)
            if not local_absence(current):
                raise ValueError("reboot absence changed")
            return retired
        def release(plane,allocator,current,*,supervisor_absence):
            self.assertEqual(current,retired)
            self.assertTrue(supervisor_absence(current))
        with mock.patch.object(tls,"_read_web_resource_record",return_value=None), \
             mock.patch.object(tls,"_read_private_relay_frontend_journal",return_value=None), \
             mock.patch.object(frontend,"_web_relay_leases_locked",return_value=({"lease":lease},set())), \
             mock.patch.object(frontend,"installed_relay_boot_identity",return_value=old) as identity, \
             mock.patch.object(self.plugin.os,"scandir") as scan, \
             mock.patch.object(frontend,"_web_relay_lease_ports",return_value=[18001]), \
             mock.patch.object(frontend,"_web_relay_port_unoccupied",return_value=True) as free, \
             mock.patch.object(frontend,"record_web_relay_runtime_retired",side_effect=persist) as record, \
             mock.patch.object(frontend,"release_retired_web_relay_lease",side_effect=release) as reclaim:
            scan.return_value.__enter__.return_value=[]
            self.assertEqual(owner._release_retired_lanes(),0)
            identity.return_value={**new,"host_digest":"b"*64}
            self.assertEqual(owner._release_retired_lanes(),0)
            identity.return_value=new
            supervisor._plane.conn.execute.return_value.fetchone.return_value=("restored",)
            self.assertEqual(owner._release_retired_lanes(),0)
            supervisor._plane.conn.execute.return_value.fetchone.return_value=("epoch",)
            scan.return_value.__enter__.return_value=[SimpleNamespace(name="relay-unknown")]
            self.assertEqual(owner._release_retired_lanes(),0)
            scan.return_value.__enter__.return_value=[]
            free.return_value=False
            self.assertEqual(owner._release_retired_lanes(),0)
            record.assert_not_called();reclaim.assert_not_called()
            free.return_value=True
            owner.generation._workers.return_value={(201,"21")}
            self.assertEqual(owner._release_retired_lanes(),0)
            record.assert_not_called()
            owner.generation._workers.return_value=workers
            self.assertEqual(owner._release_retired_lanes(),1)
            record.assert_called_once();reclaim.assert_called_once()
            supervisor.stop.assert_not_called()

    def test_private_relay_dispatch_withholds_material_until_child_ready(self):
        from unittest import mock
        from threading import RLock
        from pathlib import Path
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock()
        supervisor._plane.root="/isolated-fixture"
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._lanes={}
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        lease={"lease_id":"lease","scope":{"digest":"scope"}}
        issued={"lease":lease,"agent_response":{"token":"fixture-secret"},"server_material":{}}
        kwargs=dict(verifier=verifier,private_ports=range(18000,18010),transport_check=lambda:True)
        with mock.patch.object(frontend,"issue_authenticated_web_relay_material",return_value=issued) as issue, \
             mock.patch.object(frontend,"retire_web_relay_lease") as retire, \
             mock.patch.object(supervisor,"start",side_effect=ValueError("fixture-secret")) as start:
            code,reply=supervisor.handle_private_management("POST","/v1/web-relay/material",{},b"{}",**kwargs)
            self.assertEqual(code,409)
            self.assertNotIn("fixture-secret",str(reply))
            retire.assert_called_once()
            self.assertEqual(issue.call_args.kwargs["control_tls_name"],"127.0.0.1")
            self.assertTrue(issue.call_args.kwargs["isolated_control"])
        supervisor._lanes={"lease":{}}
        ready={"lease_id":"lease","scope_digest":"scope","state":"PRIVATE_READY","activation":"NOT_ACTIVE"}
        with mock.patch.object(frontend,"issue_authenticated_web_relay_material",return_value=issued) as issue, \
             mock.patch.object(supervisor,"start",return_value=ready), \
             mock.patch.object(supervisor,"_authority_current",return_value=True):
            code,reply=supervisor.handle_private_management("POST","/v1/web-relay/material",{},b"{}",**kwargs)
            self.assertEqual((code,reply),(200,issued["agent_response"]))
            code,reply=supervisor.handle_private_management("POST","/v1/web-relay/material",{},b"{}",
                **dict(kwargs,transport_check=lambda:False))
            self.assertEqual(code,403)
            issue.assert_called_once()

    @unittest.skipUnless(sys.platform=="linux","native Unix ingress scheduler")
    def test_shared_ingress_scheduler_capacity_and_retirement(self):
        import socket
        import threading
        import time
        from unittest import mock
        import frp_frontend as frontend
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        peer=mock.Mock(spec=frontend.NativeWebIngressFrontendPeer)
        peer.visitors=()
        peer.generation=mock.Mock(base=self.root.resolve())
        peer.current.return_value=True
        peer._route_listener_current.return_value=True
        path=str(self.root/"scheduler.sock")
        route={"publication_id":"pub","proxy_name":"proxy"}
        routes={"pub":{"lease_id":"lease","route":route,"mode":"HTTP"}}
        entered=threading.Event()
        released=threading.Event()
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, \
             socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client, \
             socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as excess:
            listener.bind(path)
            listener.listen(4)
            peer.listeners={"pub":(listener,path,(1,2,3,4))}
            peer.accept.side_effect=lambda l,r:(l.accept()[0],("fixture",))
            def relay(*args,**kwargs):
                conn,_=kwargs["accepted"]
                entered.set()
                try:
                    conn.recv(1)
                finally:
                    released.set()
            supervisor.relay_frontend_ingress=mock.Mock(side_effect=relay)
            scheduler=self.plugin.SharedRelayIngressScheduler(supervisor,peer,routes,capacity=1)
            scheduler.start()
            try:
                client.settimeout(5)
                excess.settimeout(5)
                client.connect(path)
                self.assertTrue(entered.wait(5))
                excess.connect(path)
                self.assertEqual(excess.recv(1),b"")
                self.assertEqual(supervisor.relay_frontend_ingress.call_count,1)
                self.assertTrue(scheduler.owns_lease("lease"))
                self.assertFalse(scheduler.reaped())
                scheduler.retire()
                self.assertTrue(released.wait(5))
                deadline=time.monotonic()+5
                while not scheduler.reaped() and time.monotonic()<deadline:
                    time.sleep(0.01)
                self.assertTrue(scheduler.reaped())
                self.assertFalse(scheduler.paths_absent())
                os.unlink(path)
                self.assertTrue(scheduler.paths_absent())
            finally:
                scheduler.retire()
                scheduler._thread.join(5)

    def test_admitted_connection_cannot_inherit_replacement_scheduler(self):
        from unittest import mock
        import frp_egress_runtime as runtime
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        scheduler=mock.Mock()
        scheduler.connection_current.return_value=True
        replacement=mock.Mock()
        replacement.connection_current.return_value=True
        supervisor._ingress=scheduler
        lane={"lease":{"lease_id":"lease"}}
        bindings=mock.Mock()
        bindings.wait_admission.return_value=True
        ingress,upstream,listener=mock.Mock(),mock.Mock(),mock.Mock()
        def relay(*args,**kwargs):
            authorize=kwargs["authorize_fn"]
            self.assertTrue(authorize())
            supervisor._ingress=replacement
            self.assertFalse(authorize())
            replacement.connection_current.assert_not_called()
            return "fixture"
        with mock.patch.object(supervisor,"_authority_current",return_value=True), \
                mock.patch.object(runtime,"relay_bidirectional",side_effect=relay):
            result=supervisor._relay_admitted_ingress(lane,bindings,("key",ingress,upstream),
                scheduler=scheduler,listener=listener,proxy_name="proxy")
            self.assertEqual(result["state"],"CLOSED")
            bindings.close_connection.assert_called_once_with("key",ingress,upstream)

    @unittest.skipUnless(sys.platform=="linux","native per-lease ingress ownership")
    def test_shared_scheduler_exact_connection_fence_preserves_other_lease(self):
        import socket
        import threading
        import time
        from unittest import mock
        import frp_frontend as frontend
        from contextlib import ExitStack
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        peer=mock.Mock(spec=frontend.NativeWebIngressFrontendPeer)
        peer.visitors=()
        peer.generation=mock.Mock(base=self.root.resolve())
        peer.current.return_value=True
        peer._route_listener_current.return_value=True
        routes={name:{"lease_id":"lease-"+name,"route":{"publication_id":name,
            "proxy_name":"proxy-"+name},"mode":"HTTP"} for name in ("a","b")}
        entered={name:threading.Event() for name in routes}
        closed={name:threading.Event() for name in routes}
        received={}
        with ExitStack() as stack:
            listeners={}
            clients={}
            for name in routes:
                path=str(self.root/("slot-"+name+".sock"))
                listener=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
                listener.bind(path)
                listener.listen(4)
                listeners[name]=(listener,path,(1,2,3,4))
                clients[name]=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
                clients[name].settimeout(5)
            peer.listeners=listeners
            peer.accept.side_effect=lambda l,r:(l.accept()[0],("fixture",))
            scheduler=self.plugin.SharedRelayIngressScheduler(supervisor,peer,routes,capacity=4)
            supervisor._ingress=scheduler
            def relay(lease_id,**kwargs):
                conn,_=kwargs["accepted"]
                name=lease_id[-1]
                received[name]=conn
                entered[name].set()
                try:
                    while conn.recv(1):
                        conn.sendall(b"y")
                finally:
                    closed[name].set()
            supervisor.relay_frontend_ingress=mock.Mock(side_effect=relay)
            scheduler.start()
            try:
                for name in routes:
                    clients[name].connect(listeners[name][1])
                    self.assertTrue(entered[name].wait(5))
                    self.assertTrue(scheduler.connection_current(received[name],"lease-"+name,
                        listeners[name][0],"proxy-"+name))
                self.assertFalse(scheduler.connection_current(received["a"],"lease-b",
                    listeners["b"][0],"proxy-b"))
                self.assertFalse(scheduler.connection_current(received["a"],"lease-a",
                    listeners["b"][0],"proxy-a"))
                self.assertTrue(scheduler.fence_lease("lease-a"))
                self.assertTrue(closed["a"].wait(5))
                deadline=time.monotonic()+5
                while not scheduler.lease_connections_drained("lease-a") and time.monotonic()<deadline:
                    time.sleep(.01)
                self.assertTrue(scheduler.lease_connections_drained("lease-a"))
                self.assertFalse(scheduler.lease_admission_current("lease-a"))
                self.assertTrue(scheduler.lease_admission_current("lease-b"))
                self.assertFalse(scheduler.connection_current(received["a"],"lease-a",
                    listeners["a"][0],"proxy-a"))
                self.assertTrue(scheduler.connection_current(received["b"],"lease-b",
                    listeners["b"][0],"proxy-b"))
                clients["b"].sendall(b"x")
                self.assertEqual(clients["b"].recv(1),b"y")
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as denied:
                    denied.settimeout(5)
                    denied.connect(listeners["a"][1])
                    self.assertEqual(denied.recv(1),b"")
                self.assertEqual(supervisor.relay_frontend_ingress.call_count,2)
                self.assertTrue(scheduler.current())
                self.assertTrue(scheduler.owns_lease("lease-a"))
                self.assertFalse(scheduler.paths_absent())
                self.assertFalse(scheduler.fence_lease("unknown"))
            finally:
                scheduler.retire()
                scheduler._thread.join(5)
            # The dispatch thread closes the worker pool asynchronously.
            # Its join alone is not a receipt for worker exit.
            deadline=time.monotonic()+5
            while not scheduler.reaped() and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertTrue(scheduler.reaped())
            self.assertTrue(closed["b"].is_set())

    @unittest.skipUnless(sys.platform=="linux","native mixed ingress scheduler")
    def test_mixed_ingress_scheduler_shares_capacity_and_accept_owner(self):
        import socket
        import threading
        import time
        from unittest import mock
        import frp_frontend as frontend
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        peer=mock.Mock(spec=frontend.NativeWebIngressFrontendPeer)
        peer.visitors=()
        peer.generation=mock.Mock(base=self.root.resolve())
        peer.current.return_value=True
        peer._route_listener_current.return_value=True
        route={"publication_id":"pub","proxy_name":"proxy"}
        routes={"pub":{"lease_id":"lease","route":route,"mode":"HTTP"}}
        path=str(self.root/"mixed-scheduler.sock")
        entered=threading.Event()
        released=threading.Event()
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as web, \
             socket.socket(socket.AF_INET,socket.SOCK_STREAM) as direct, \
             socket.socket(socket.AF_INET,socket.SOCK_STREAM) as client, \
             socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as excess:
            web.bind(path)
            web.listen(4)
            direct.bind(("127.0.0.1",0))
            direct.listen(4)
            # A local synthetic scheduler test, not nonloopback qualification.
            with mock.patch.object(frontend,"validate_isolated_web_destinations"):
                owner=frontend.NativeDirectIngressListener(direct,route)
            supervisor._direct_ingress={("lease","proxy"):owner}
            peer.listeners={"pub":(web,path,(1,2,3,4))}
            peer.accept.side_effect=lambda l,r:(l.accept()[0],("fixture",))
            def relay(*args,**kwargs):
                conn,receipt=kwargs["accepted"]
                self.assertTrue(owner.verify(conn,route,receipt,kwargs["scheduler"]))
                entered.set()
                try:
                    conn.recv(1)
                finally:
                    released.set()
            supervisor.relay_direct_ingress=mock.Mock(side_effect=relay)
            supervisor.relay_frontend_ingress=mock.Mock()
            scheduler=self.plugin.SharedRelayIngressScheduler(supervisor,peer,routes,capacity=1,
                direct=supervisor._direct_ingress)
            supervisor._ingress=scheduler
            with self.assertRaisesRegex(ValueError,"already scheduled"):
                owner.claim_scheduler(object())
            with self.assertRaisesRegex(ValueError,"accept owner"):
                owner.accept(route,object())
            scheduler.start()
            try:
                client.settimeout(5)
                excess.settimeout(5)
                client.connect(owner.endpoint)
                self.assertTrue(entered.wait(5))
                excess.connect(path)
                self.assertEqual(excess.recv(1),b"")
                supervisor.relay_frontend_ingress.assert_not_called()
                self.assertEqual(supervisor.relay_direct_ingress.call_count,1)
                self.assertTrue(scheduler.owns_lease("lease"))
                scheduler.retire()
                self.assertTrue(released.wait(5))
                deadline=time.monotonic()+5
                while not scheduler.reaped() and time.monotonic()<deadline:
                    time.sleep(.01)
                self.assertTrue(scheduler.reaped())
                self.assertFalse(scheduler.paths_absent())
                os.unlink(path)
                self.assertTrue(scheduler.paths_absent())
            finally:
                scheduler.retire()
                scheduler._thread.join(5)

    def test_installed_qualification_dispatch_requires_exact_owner_and_reuses_signed_path(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        import drlink_mgmt_sync as mgmt
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root='/')
        supervisor._plane.conn.execute.return_value=[]
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._lanes={}
        supervisor._installed_observer=mock.Mock()
        supervisor._qualification_http_port=None
        generation=object.__new__(tls.NativeInstalledRelayFrontendGeneration)
        generation.base=Path('/')
        generation.verify_routes=mock.Mock()
        generation.verify_routes.management_contract.source_observer.allocator=supervisor._installed_observer
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.generation=generation
        owner.blocked=False
        owner._web_stage=None
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        kwargs=dict(verifier=verifier,private_ports=[18000,18001,18002,18003],
                    transport_check=lambda:True,shared_frontend=owner)
        with mock.patch.object(tls,'_installed_control_transaction_owner'), \
                mock.patch.object(tls,'_read_web_resource_inventory',return_value={}), \
                mock.patch.object(frontend,'review_authenticated_web_relay_plan',
                    return_value={'state':'REVIEWED_INTENT','activation':'NOT_ACTIVE'}) as review:
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/review',{},b'{}',**kwargs)[0],403)
            review.assert_not_called()
            supervisor._qualification_http_port=18480
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/review',{},b'{}',**kwargs),
                             (200,{'state':'REVIEWED_INTENT','activation':'NOT_ACTIVE'}))
            self.assertIs(review.call_args.args[1],verifier)
            self.assertTrue(review.call_args.kwargs['available'])
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/review',{},b'{}',
                             **dict(kwargs,transport_check=lambda:False))[0],403)
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/review',{},b'{}',
                             **dict(kwargs,shared_frontend=None))[0],403)
            review.assert_called_once()

    @unittest.skipUnless(sys.platform=="linux","native generation successor staging")
    def test_shared_web_successor_stages_and_discards_without_displacing_active_scheduler(self):
        self._exercise_shared_web_successor(rollover=False)

    @unittest.skipUnless(sys.platform=="linux","native certificate successor staging")
    def test_shared_web_certificate_successor_retains_serving_lease_and_discard(self):
        self._exercise_shared_web_successor(rollover=False,certificate=True)

    @unittest.skipUnless(sys.platform=="linux","native generation successor drain")
    def test_shared_web_successor_drains_only_policy_admitted_connections(self):
        self._exercise_shared_web_successor(rollover=True)

    @unittest.skipUnless(sys.platform=="linux","native predecessor deadline")
    def test_shared_web_successor_drain_deadline_closes_old_connections(self):
        self._exercise_shared_web_successor(rollover=True,expire=True)

    @unittest.skipUnless(sys.platform=="linux","native control successor staging")
    def test_shared_web_control_successor_keeps_existing_scheduler_lease_binding(self):
        self._exercise_shared_web_successor(rollover=True,control_addition=True)

    @unittest.skipUnless(sys.platform=="linux","native retained worker generations")
    def test_shared_web_four_generations_keep_old_control_workers_owned(self):
        self._exercise_shared_web_successor(rollover=True,control_addition=True,multi=True)

    def test_shared_web_serving_promotion_stages_exact_candidate_without_switch(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True)

    def test_shared_web_serving_promotion_uncertain_intent_retains_resources(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            uncertain_intent=True)

    def test_shared_web_serving_promotion_switches_scheduler_after_commit(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            promotion_apply="success")

    def test_shared_web_serving_promotion_commit_failure_fences_both(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            promotion_apply="commit_failure")

    def test_shared_web_serving_promotion_proof_failure_never_commits(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            promotion_apply="proof_failure")

    def test_published_web_preparation_cancel_keeps_serving_scheduler(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            cancellation="published")

    def test_published_web_preparation_cancel_discards_exact_promotion_intent(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            cancellation="staged")

    def test_published_web_preparation_cancel_reclaims_detached_failed_stage(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            cancellation="preapply_failure")

    def test_published_web_preparation_cancel_requires_negative_proof(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
                                            cancellation="proof_failure")

    def test_promoted_web_predecessor_retires_after_exact_sni_and_worker_absence(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
            promotion_apply="success",promotion_retirement="success")

    def test_promoted_web_predecessor_retirement_proof_failure_quarantines_pair(self):
        self._exercise_shared_web_successor(rollover=False,control_addition=True,promotion=True,
            promotion_apply="success",promotion_retirement="proof_failure")

    def _exercise_shared_web_successor(self,*,rollover,expire=False,control_addition=False,multi=False,
                                       promotion=False,uncertain_intent=False,promotion_apply=None,
                                       cancellation=None,promotion_retirement=None,certificate=False):
        import base64
        import hashlib
        import pwd
        import socket
        import signal
        import threading
        from drlink_frpc_supervisor import process_start
        import frp_egress_runtime as runtime
        import time
        from copy import deepcopy
        from unittest import mock
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        root=self.root.resolve()
        directory=root/"sockets"
        workspace=root/"workspace"
        directory.mkdir(mode=0o700)
        workspace.mkdir(mode=0o700)
        cfg={"role":"server","isolated_source_socket_dir":str(directory),
             "isolated_source_worker":pwd.getpwuid(os.geteuid()).pw_name,
             "frp_control_public_port":443}
        path=root/"etc/drlink/frontend.conf"
        owner_id="a"*32
        lease_id="c"*32
        def control_review(lid,scope,port,link=None):
            r={"schema_version":1,"activation":"NOT_ACTIVE","deployment_mode":"single443",
               "lease_id":lid,"owner_id":owner_id,"server_epoch":"epoch","scope_digest":scope,
               "control_host":"control.example.com","control_port":443,
               "control_tls_name":"drlink-relay-"+lid+".control.example.com","private_port":port}
            if link is not None:
                r["replacement"]=link
            r["digest"]=frontend._web_ingress_digest(r)
            return r
        review=control_review(lease_id,"d"*64,18002)
        candidate_id="1"*32
        link={"predecessor_lease_id":lease_id,"predecessor_scope_digest":review["scope_digest"],
              "predecessor_attempt":{"attempt_id":"e"*32,"sequence":1},
              "attempt":{"attempt_id":"f"*32,"sequence":2}}
        extra=control_review(candidate_id,"2"*64,18003,link)
        prior=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\nprior"
        route=dict(id="pub",owner_id=owner_id,hostname="portal.example.com",proxy_name="proxy",
                   generation=1,selector_digest="b"*64,state="REVIEWED_INTENT",
                   blockers=[],application="http",public_scheme="http",tls_mode=None)
        if certificate:
            # Real offline-generated certificate material. Nginx/ledger proof
            # is mocked by this scheduler fixture, not claimed as live TLS.
            import runpy
            cls=runpy.run_path(str(ROOT/'tests/test-hsi-certificate-scope.py'))['ScopeTests']
            cls.setUpClass()
            materials=cls()
            first=tls._stage_remote_service_material(root,*materials.material((route['hostname'],)))
            route.update(public_scheme='https',tls_mode='server',certificate_revision=first['revision'],
                certificate={k:first[k] for k in ('scope_id','fingerprint_sha256','chain_sha256','not_after')})
        plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
                  server_epoch="epoch",topology={"idle_timeout_seconds":60},routes=[route])
        plan["digest"]=frontend._web_ingress_digest(plan)
        path.write_bytes(prior)
        binding=dict(owner_id=owner_id,generation=1,proxy_name="proxy",
                     selector_digest="b"*64,address="127.0.0.1",port=18001)
        bindings={"pub":binding}
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(root))
        supervisor._lock=threading.RLock()
        supervisor._workspace=workspace
        supervisor._direct_ingress={}
        supervisor._authority_current=mock.Mock(return_value=True)
        supervisor.shared_control_reviews=mock.Mock(return_value=[review])
        lease_route=dict(publication_id="pub",owner_id=owner_id,proxy_name="proxy",generation=1,
                         selector_digest="b"*64,relay_port=18001,server_epoch="epoch")
        lease={"lease_id":lease_id,"scope":{"plan_digest":plan["digest"],"owner_id":owner_id,
                "digest":review["scope_digest"],"routes":{"proxy":lease_route}},
                "material_receipt":{"control_review":review}}
        supervisor._lanes={lease_id:{"lease":lease,
            "source_bindings":mock.Mock(spec=frontend.NativeWebIngressSourceBindings)}}
        if control_addition:
            candidate={"lease_id":candidate_id,"replacement":link,
                "scope":{"owner_id":owner_id,"digest":extra["scope_digest"],"plan_digest":plan["digest"],
                         "routes":{"proxy":{**lease_route,"relay_port":18004}}},
                "material_receipt":{"control_review":extra}}
            supervisor._lanes[candidate_id]={"lease":candidate,"preparation_only":True}
            supervisor._authority_current.side_effect=lambda lane:not lane.get("preparation_only",False)
            supervisor._control_authority_current=mock.Mock(return_value=True)
            supervisor._verified_public_web_lease=mock.Mock(return_value=lease)
            supervisor.shared_control_reviews.side_effect=lambda **kw: (
                [review,extra] if kw.get("preparation_lease_id")==candidate_id else [review])
        if promotion:
            import contextlib
            lease.update(renew_until=100,runtime_claim={"claim_id":"8"*32})
            candidate.update(renew_until=100,runtime_claim={"claim_id":"9"*32})
            lease["scope"]["server_epoch"]="epoch"
            candidate["scope"]["server_epoch"]="epoch"
            if promotion_retirement:
                for item in (lease,candidate):
                    item.update(created_at=1,phase="RESERVED")
                    item["runtime_claim"]["claimed_at"]=21
                    item["material_receipt"].update(csr_sha256="a"*64,agent_certificate_sha256="b"*64,
                        server_certificate_sha256="c"*64,issued_at=20)
            supervisor._lanes[candidate_id]["source_bindings"]=mock.Mock(
                spec=frontend.NativeWebIngressSourceBindings)
            supervisor._allocator=mock.Mock()
            supervisor._allocator.registry_lock.side_effect=contextlib.nullcontext
        generation=object.__new__(tls.NativeRelayFrontendGeneration)
        generation.base=root
        generation.path=path
        generation._initialize_generation_state(mock.Mock(spec=tls.NativeRelayRouteProof),1)
        generation.verify_routes.management_contract=mock.Mock(source_address="10.0.0.1")
        old_worker=(os.getpid(),process_start(os.getpid()))
        next_worker=(os.getpid()+1000000,"20")
        cohort={old_worker}
        titles={old_worker:b"nginx: worker process",next_worker:b"nginx: worker process"}
        generation._workers=lambda:set(cohort)
        generation._master_current=lambda:True
        generation._worker_title=lambda worker:titles.get(worker)
        generation.verify_exact=mock.Mock(return_value=True)
        generation.reload_exact=mock.Mock()
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.generation=generation
        owner.reviews=[review,extra] if promotion else [review]
        owner.blocked=False
        owner._web_successor=None
        with mock.patch.object(frontend,"assert_pending_web_ingress_plan_current"), \
                mock.patch.object(frontend,"plan_pending_web_ingress",return_value=plan), \
                mock.patch.object(frontend,"web_relay_leased_ports",return_value={18001}), \
                mock.patch.object(frontend,"_web_relay_scope_ports",return_value=[18001]), \
                mock.patch("frp_server_config.load_config",return_value=cfg), \
                mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate",443)), \
                mock.patch.object(tls,"_validate_frontend_candidate"), \
                mock.patch.object(tls,"_assert_local_web_destinations"):
            active=frontend.NativeWebIngressResources(supervisor._plane,plan,workspace=workspace,
                relay_bindings=bindings,directory=directory,worker_uid=os.geteuid(),http_port=18480,
                prior_sha256=hashlib.sha256(prior).hexdigest())
            active.provision(supervisor._plane)
            web=active.review(supervisor._plane)
            raw,port=tls.render_reviewed_relay_generation(root,owner.reviews,web)
            digest=hashlib.sha256(raw).hexdigest()
            peer=active.prepare_peer(generation,digest)
            web_review=tls._web_frontend_review(web,owner.reviews)
            path.write_bytes(raw)
            snapshot=tls._read_web_resource_record(root)
            journal=dict(schema_version=3,previous=base64.b64encode(prior).decode(),
                candidate=base64.b64encode(raw).decode(),previous_sha256=active.prior_sha256,
                candidate_sha256=digest,previous_reviews=[review],current_reviews=owner.reviews,
                previous_web_review=None,current_web_review=web_review,retired_web_reviews=[],
                resource_record=snapshot,resource_phase="ACTIVE",termination_identity=[1,2] if certificate else None)
            tls._store_private_relay_frontend_journal(root,journal)
            generation.verified_generation=(digest,frozenset(generation._workers()))
            generation.verified_web_review=web_review
            generation.verified_web_peer=peer
            active.transfer(peer)
            owner.sha256=digest
            owner._web_stage={"resources":active,"peer":peer,"candidate_sha256":digest,
                              "prior_sha256":active.prior_sha256}
            supervisor._web_resources=active
            supervisor._ingress=None
            scheduler=self.plugin.SharedRelayIngressScheduler(supervisor,peer,{
                "pub":{"lease_id":lease_id,"route":lease_route,"mode":"HTTP"}},capacity=2)
            supervisor._ingress=scheduler
            if promotion:
                from copy import deepcopy
                # Actual detached Unix listeners/material receipts, with a
                # mocked durable ledger/native readiness observation.
                owner._verified_web_replacement_control=mock.Mock(return_value=candidate)
                owner.verified_web_replacement_ready=mock.Mock(return_value=candidate)
                def record_intent(plane,allocator,prior_lease,candidate_lease,**kw):
                    self.assertIs(prior_lease,lease)
                    self.assertIs(candidate_lease,candidate)
                    self.assertIsNone(owner._web_successor)
                    self.assertIs(kw["observe_ready"](),candidate)
                    self.assertEqual(kw["previous_web_review"],web_review)
                    self.assertEqual(kw["current_web_review"]["routes"][0]["lease_id"],candidate_id)
                    self.assertEqual(kw["current_web_review"]["routes"][0]["relay_port"],18004)
                    previous,current=tls._web_promotion_review_digests(
                        kw["previous_web_review"],kw["current_web_review"],lease,candidate)
                    self.assertEqual(kw["transaction_id"],kw["current_web_review"]["socket_generation"])
                    self.assertEqual(kw["prior_sha256"],digest)
                    return {**candidate,"promotion_intent":{"schema_version":1,
                        "transaction_id":kw["transaction_id"],"prior_sha256":kw["prior_sha256"],
                        "candidate_sha256":kw["candidate_sha256"],"previous_web_digest":previous,
                        "current_web_digest":current,"predecessor_claim_id":lease["runtime_claim"]["claim_id"],
                        "candidate_claim_id":candidate["runtime_claim"]["claim_id"],
                        "predecessor_material_digest":frontend._web_ingress_digest(lease["material_receipt"]),
                        "candidate_material_digest":frontend._web_ingress_digest(candidate["material_receipt"])}}
                scheduler.start()
                try:
                    inventory=tls._read_web_resource_inventory(root)
                    if cancellation:
                        if cancellation=="staged":
                            with mock.patch.object(frontend,"record_web_relay_promotion_intent",
                                                   side_effect=record_intent):
                                owner.stage_web_serving_promotion(candidate_id)
                            abandoned=owner._web_successor["resources"]
                            self.assertIn(abandoned.transaction_id,tls._read_web_resource_inventory(root))
                        else:
                            abandoned=None
                        lane=supervisor._lanes[candidate_id]
                        lane["lease"]={**lane["lease"],"phase":"RETIRING"}
                        records={lease_id:lease,candidate_id:lane["lease"]}
                        supervisor._control_authority_current.side_effect=lambda x:x is not lane
                        supervisor.shared_control_reviews.side_effect=lambda **kw:[review]
                        supervisor.stop=mock.Mock()
                        supervisor._local_retirement_complete=mock.Mock(return_value=True)
                        def stop(lid):
                            record=tls._read_private_relay_frontend_journal(root)
                            self.assertEqual(lid,candidate_id)
                            self.assertEqual(record["resource_phase"],"ACTIVE")
                            self.assertEqual(record["current_reviews"],[review])
                            self.assertEqual(record["current_web_review"]["routes"][0]["lease_id"],lease_id)
                            self.assertFalse(supervisor._ingress.owns_lease(lid))
                            return {"state":"RETIRING"}
                        supervisor.stop.side_effect=stop
                        def persist(retired):
                            lane["lease"]={**retired,"retirement_receipt":{"fixture":True}}
                            records[candidate_id]=lane["lease"]
                            return lane["lease"]
                        supervisor.persist_local_retirement=mock.Mock(side_effect=persist)
                        generation.pidfd=42
                        generation.reload_exact=tls.NativeRelayFrontendGeneration.reload_exact.__get__(generation)
                        generation.verify_exact=tls.NativeRelayFrontendGeneration.verify_exact.__get__(generation)
                        generation._source_boundary_current=mock.Mock(return_value=True)
                        generation.verify_routes.verify_removal_prior.return_value=True
                        starts={old_worker[0]:old_worker[1],next_worker[0]:next_worker[1]}
                        def prove(expected,deadline=None):
                            if generation.web_probe is None:
                                return True
                            self.assertEqual(expected["reviews"],[review])
                            self.assertEqual(expected["web_review"]["routes"][0]["lease_id"],lease_id)
                            self.assertTrue(scheduler.draining())
                            supervisor.stop.assert_not_called()
                            if cancellation=="proof_failure":
                                return False
                            generation.verified_web_peer=generation.web_probe.peer
                            generation.web_probe=None
                            return True
                        generation._verify_route_behavior=prove
                        def reload(*_):
                            titles[old_worker]=b"nginx: worker process is shutting down"
                            cohort.add(next_worker)
                        def release(plane,allocator,retired,*,supervisor_absence):
                            self.assertEqual(retired,lane["lease"])
                            self.assertTrue(supervisor_absence(retired))
                            self.assertTrue(all(p["reaped"] for p in tls._retained_web_snapshots(
                                tls._read_private_relay_frontend_journal(root))))
                            del records[candidate_id]
                            return {"state":"RELEASED"}
                        with mock.patch("drlink_frpc_supervisor.process_start",side_effect=lambda pid:starts.get(pid,"")), \
                             mock.patch.object(signal,"pidfd_send_signal",side_effect=reload,create=True), \
                             mock.patch.object(frontend,"_web_relay_leases_locked",side_effect=lambda *_:(records,set())), \
                             mock.patch.object(frontend,"release_retired_web_relay_lease",side_effect=release) as reclaim:
                            # A still-current preparation is not eligible for removal.
                            live={**lane["lease"],"phase":"RESERVED","created_at":0,"expires_at":2**40,"renew_until":2**40}
                            records[candidate_id]=live
                            lane["lease"]=live
                            with self.assertRaisesRegex(ValueError,"not durable"):
                                owner._cancelled_web_preparation(candidate_id)
                            lane["lease"]={**live,"phase":"RETIRING"}
                            records[candidate_id]=lane["lease"]
                            if cancellation=="proof_failure":
                                with self.assertRaisesRegex(tls.McpTlsError,"paired quarantine"):
                                    owner._reconcile_published_web_cancellation()
                                self.assertTrue(owner.blocked)
                                supervisor.stop.assert_not_called()
                                reclaim.assert_not_called()
                                owner._web_successor["resources"].close_untransferred()
                                return
                            if cancellation=="preapply_failure":
                                with mock.patch.object(owner,"apply_staged_web_successor",
                                                       side_effect=ValueError("fixture before apply")):
                                    self.assertEqual(owner.reconcile_lifecycle()["state"],"CANCELLATION_PENDING")
                                abandoned=owner._web_successor["resources"]
                                self.assertEqual(path.read_bytes(),raw)
                                self.assertTrue(scheduler.lease_admission_current(lease_id))
                                supervisor.stop.assert_not_called()
                            result=owner.reconcile_lifecycle()
                            replacement=supervisor._ingress
                            try:
                                self.assertEqual(result["state"],"CANCELLATION_DRAINING")
                                self.assertEqual(generation.verify_routes.verify_removal_prior.call_count,
                                                 3 if cancellation=="preapply_failure" else 2)
                                self.assertEqual(owner.reviews,[review])
                                self.assertTrue(replacement.lease_admission_current(lease_id))
                                self.assertFalse(replacement.owns_lease(candidate_id))
                                self.assertFalse(scheduler.lease_admission_current(lease_id))
                                supervisor.stop.assert_called()
                                reclaim.assert_not_called()
                                if abandoned is not None:
                                    self.assertNotIn(abandoned.transaction_id,tls._read_web_resource_inventory(root))
                                    self.assertFalse(any(Path(path).exists() for path in abandoned.socket_paths))
                                self.assertIn(candidate_id,supervisor._lanes)
                                scheduler._thread.join(5)
                                self.assertTrue(scheduler.reaped())
                                self.assertEqual(owner.reconcile_lifecycle()["state"],
                                                 "CANCELLATION_DRAINING")
                                reclaim.assert_not_called()
                                cohort.remove(old_worker)
                                starts[old_worker[0]]="reused"
                                self.assertEqual(owner.reconcile_lifecycle()["state"],"CANCELLED")
                                reclaim.assert_called_once()
                                self.assertNotIn(candidate_id,supervisor._lanes)
                                self.assertTrue(replacement.lease_admission_current(lease_id))
                                self.assertEqual(owner.recheck_web_ingress()["state"],"VERIFIED")
                            finally:
                                replacement.retire()
                                replacement._thread.join(5)
                            return
                    if uncertain_intent:
                        with mock.patch.object(frontend,"record_web_relay_promotion_intent",
                                side_effect=OSError("fixture commit result unavailable")), \
                                mock.patch.object(frontend,"_web_relay_leases_locked",
                                    side_effect=OSError("fixture ledger read unavailable")):
                            with self.assertRaisesRegex(OSError,"commit result unavailable"):
                                owner.stage_web_serving_promotion(candidate_id)
                        self.assertTrue(owner.blocked)
                        stage=owner._web_successor
                        self.assertEqual(stage["promotion_lease_id"],candidate_id)
                        self.assertIn(stage["resources"].transaction_id,tls._read_web_resource_inventory(root))
                        self.assertEqual(path.read_bytes(),raw)
                        with self.assertRaisesRegex(ValueError,"paired cancellation"):
                            owner.discard_staged_web_successor()
                        stage["resources"].close_untransferred()
                        return
                    with mock.patch.object(frontend,"record_web_relay_promotion_intent",
                            side_effect=ValueError("fixture readiness changed")), \
                            mock.patch.object(frontend,"_web_relay_leases_locked",
                                return_value=({lease_id:lease,candidate_id:candidate},set())):
                        with self.assertRaisesRegex(ValueError,"fixture readiness changed"):
                            owner.stage_web_serving_promotion(candidate_id)
                    self.assertFalse(owner.blocked)
                    self.assertIsNone(owner._web_successor)
                    self.assertEqual(tls._read_web_resource_inventory(root),inventory)
                    self.assertEqual(path.read_bytes(),raw)
                    self.assertIs(supervisor._ingress,scheduler)
                    self.assertTrue(scheduler.lease_admission_current(lease_id))
                    with mock.patch.object(frontend,"record_web_relay_promotion_intent",
                            side_effect=record_intent) as persist:
                        result=owner.stage_web_serving_promotion(candidate_id)
                    self.assertEqual(result["state"],"STAGED")
                    self.assertEqual(result["activation"],"NOT_ACTIVE")
                    persist.assert_called_once()
                    stage=owner._web_successor
                    self.assertEqual(stage["resources"].bindings["pub"]["port"],18004)
                    self.assertEqual(stage["promotion_intent"]["candidate_sha256"],result["config_sha256"])
                    self.assertEqual(stage["promotion_intent"]["current_web_digest"],result["review_digest"])
                    self.assertEqual(stage["resources"].transaction_id,stage["promotion_intent"]["transaction_id"])
                    self.assertEqual(path.read_bytes(),raw)
                    self.assertEqual(tls._read_private_relay_frontend_journal(root)["current_web_review"],web_review)
                    self.assertIs(supervisor._ingress,scheduler)
                    self.assertTrue(scheduler.lease_admission_current(lease_id))
                    self.assertFalse(scheduler.owns_lease(candidate_id))
                    self.assertTrue(supervisor._lanes[candidate_id]["preparation_only"])
                    with self.assertRaisesRegex(ValueError,"paired journal"):
                        owner.apply_staged_web_successor()
                    with self.assertRaisesRegex(ValueError,"paired cancellation"):
                        owner.discard_staged_web_successor()
                    self.assertEqual(path.read_bytes(),raw)
                    if promotion_apply is None:
                        stage["resources"].close_untransferred()
                        return
                    # The real transition and journal writer use synthetic
                    # Nginx worker observations; the ledger writer is tested
                    # separately against real SQLite + two native FRPS children.
                    generation.pidfd=42
                    generation.reload_exact=tls.NativeRelayFrontendGeneration.reload_exact.__get__(generation)
                    generation.verify_exact=tls.NativeRelayFrontendGeneration.verify_exact.__get__(generation)
                    generation._source_boundary_current=mock.Mock(return_value=True)
                    starts={old_worker[0]:old_worker[1],next_worker[0]:next_worker[1]}
                    owner._replacement_native_child_ready=mock.Mock(return_value=True)
                    def prove(expected,deadline=None):
                        if generation.web_probe is None:
                            return True
                        self.assertIs(generation.web_probe,stage["probe"])
                        applying=tls._read_private_relay_frontend_journal(root)
                        self.assertEqual(applying["resource_phase"],"APPLYING")
                        self.assertEqual(applying["promotion_intent"],stage["promotion_intent"])
                        self.assertTrue(scheduler.draining())
                        if promotion_apply=="proof_failure":
                            return False
                        generation.verified_web_peer=generation.web_probe.peer
                        generation.web_probe=None
                        return True
                    generation._verify_route_behavior=prove
                    def reload(*_):
                        titles[old_worker]=b"nginx: worker process is shutting down"
                        cohort.add(next_worker)
                    def commit(plane,allocator,old,new,**kw):
                        record=tls._read_private_relay_frontend_journal(root)
                        self.assertEqual(record["resource_phase"],"ACTIVE")
                        self.assertEqual(record["promotion_intent"],new["promotion_intent"])
                        self.assertTrue(scheduler.draining())
                        self.assertIs(supervisor._ingress,scheduler)
                        self.assertFalse(stage["resources"].transferred)
                        self.assertEqual(generation.verified_generation,
                            (stage["candidate_sha256"],frozenset({next_worker})))
                        if promotion_apply=="commit_failure":
                            raise OSError("fixture commit failed")
                        receipt={"fixture":True}
                        if promotion_retirement:
                            receipt=dict(schema_version=1,intent_digest=frontend._web_ingress_digest(
                                new["promotion_intent"]),boot_id=tls._native_boot_id(),workers=[list(next_worker)])
                        return {**new,"promotion_commit":receipt}
                    def authority(lane,**kw):
                        if lane is supervisor._lanes.get(lease_id):
                            return (not supervisor._lanes[candidate_id]["lease"].get("promotion_commit")
                                    or kw.get("draining",False))
                        return not lane.get("preparation_only",False)
                    supervisor._authority_current.side_effect=authority
                    supervisor._control_authority_current.side_effect=lambda lane:True
                    supervisor.shared_control_reviews.return_value=[review,extra]
                    with mock.patch("drlink_frpc_supervisor.process_start",side_effect=lambda pid:starts.get(pid,"")), \
                            mock.patch.object(signal,"pidfd_send_signal",side_effect=reload,create=True), \
                            mock.patch.object(frontend,"commit_web_relay_promotion",side_effect=commit) as persist:
                        if promotion_apply!="success":
                            with self.assertRaisesRegex(tls.McpTlsError,"paired quarantine"):
                                owner.apply_staged_web_serving_promotion()
                            self.assertTrue(owner.blocked)
                            self.assertFalse(scheduler.current())
                            self.assertIsNone(generation.verified_generation)
                            self.assertFalse(stage["resources"].transferred)
                            self.assertEqual(persist.call_count,1 if promotion_apply=="commit_failure" else 0)
                            self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],
                                "ACTIVE" if promotion_apply=="commit_failure" else "APPLYING")
                            stage["resources"].close_untransferred()
                            return
                        # Establish one actual Unix connection, pass the
                        # canonical post-policy pin, and keep it alive through
                        # the serving change. New callbacks use the new lane.
                        entered=threading.Event()
                        authorized=[]
                        def relay(lid,**kwargs):
                            conn,_=kwargs["accepted"]
                            bindings=mock.Mock()
                            bindings.wait_admission.return_value=True
                            return supervisor._relay_admitted_ingress(supervisor._lanes[lid],bindings,
                                ("key",conn,mock.Mock()),scheduler=kwargs["scheduler"],
                                listener=kwargs["listener"],proxy_name="proxy",
                                frontend_peer=kwargs["frontend_peer"])
                        def transport(ingress,upstream,*,authorize_fn,idle_timeout):
                            authorized.append(authorize_fn)
                            entered.set()
                            while authorize_fn():
                                data=ingress.recv(1)
                                if not data or not authorize_fn():
                                    break
                                ingress.sendall(b"y")
                            return "fixture"
                        supervisor.relay_frontend_ingress=mock.Mock(side_effect=relay)
                        with contextlib.ExitStack() as stack:
                            stack.enter_context(mock.patch.object(runtime,"relay_bidirectional",side_effect=transport))
                            client=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
                            client.settimeout(5)
                            client.connect(peer.listeners["pub"][1])
                            self.assertTrue(entered.wait(5))
                            self.assertTrue(authorized[0]())
                            client.sendall(b"x")
                            self.assertEqual(client.recv(1),b"y")
                            result=owner.apply_staged_web_serving_promotion()
                            replacement=supervisor._ingress
                            try:
                                self.assertTrue(authorized[0]())
                                self.assertFalse(supervisor._authority_current(supervisor._lanes[lease_id]))
                                client.sendall(b"x")
                                self.assertEqual(client.recv(1),b"y")
                            except BaseException:
                                replacement.retire()
                                replacement._thread.join(5)
                                raise
                        try:
                            persist.assert_called_once()
                            self.assertEqual(result["state"],"SCHEDULED")
                            self.assertIs(supervisor._draining_ingress,scheduler)
                            self.assertFalse(scheduler.lease_admission_current(lease_id))
                            self.assertTrue(replacement.lease_admission_current(candidate_id))
                            self.assertFalse(replacement.owns_lease(lease_id))
                            self.assertTrue(stage["resources"].transferred)
                            self.assertFalse(supervisor._lanes[candidate_id]["preparation_only"])
                            self.assertTrue(supervisor._lanes[lease_id]["draining_only"])
                            self.assertEqual(owner.recheck_web_ingress()["state"],"VERIFIED")
                            record=tls._read_private_relay_frontend_journal(root)
                            self.assertEqual(record["current_web_review"]["routes"][0]["lease_id"],candidate_id)
                            self.assertEqual(record["current_web_review"]["routes"][0]["relay_port"],18004)
                            if promotion_retirement:
                                # The old admitted stream closed above. The
                                # old worker remains until native child stop.
                                def await_reaped(item):
                                    # Dispatcher join alone does not join its
                                    # independently closing worker pool.
                                    item._thread.join(5)
                                    deadline=time.monotonic()+5
                                    while not item.reaped() and time.monotonic()<deadline:
                                        time.sleep(.01)
                                    self.assertTrue(item.reaped())
                                await_reaped(scheduler)
                                old_lane=supervisor._lanes[lease_id]
                                new_lane=supervisor._lanes[candidate_id]
                                records={lease_id:old_lane["lease"],candidate_id:new_lane["lease"]}
                                selected=frontend.web_relay_committed_control_projection(records,new_lane["lease"])
                                supervisor.shared_control_reviews.side_effect=lambda **kw: (
                                    [review,extra] if records.get(lease_id,{}).get("phase")=="RESERVED" else [extra])
                                supervisor._local_retirement_complete=mock.Mock(side_effect=lambda item:
                                    item==old_lane["lease"] and item["phase"]=="RETIRING")
                                def stop(lid):
                                    current=tls._read_private_relay_frontend_journal(root)
                                    self.assertEqual(lid,lease_id)
                                    self.assertEqual(current["resource_phase"],"ACTIVE")
                                    self.assertEqual(current["current_reviews"],[extra])
                                    self.assertEqual(current["current_web_review"]["routes"][0]["lease_id"],candidate_id)
                                    self.assertFalse(supervisor._ingress.owns_lease(lid))
                                    old_lane["lease"]={**old_lane["lease"],"phase":"RETIRING"}
                                    records[lid]=old_lane["lease"]
                                    return {"state":"RETIRING"}
                                supervisor.stop=mock.Mock(side_effect=stop)
                                def retire_receipt(item):
                                    receipt=dict(claim_id=item["runtime_claim"]["claim_id"],
                                        scope_digest=item["scope"]["digest"],
                                        material_digest=frontend._web_ingress_digest(item["material_receipt"]),
                                        direct_digest=frontend._web_ingress_digest({}),retired_at=30)
                                    old_lane["lease"]={**item,"retirement_receipt":receipt}
                                    records[lease_id]=old_lane["lease"]
                                    return old_lane["lease"]
                                supervisor.persist_local_retirement=mock.Mock(side_effect=retire_receipt)
                                third_worker=(next_worker[0]+1,"30")
                                def remove_reload(*_):
                                    self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"APPLYING")
                                    titles[next_worker]=b"nginx: worker process is shutting down"
                                    cohort.add(third_worker)
                                    titles[third_worker]=b"nginx: worker process"
                                    starts[third_worker[0]]=third_worker[1]
                                def remove_prove(expected,deadline=None):
                                    if generation.web_probe is not None:
                                        current=tls._read_private_relay_frontend_journal(root)
                                        self.assertEqual(current["committed_removal"]["selection"],selected)
                                        self.assertEqual(expected["reviews"],[extra])
                                        self.assertEqual(expected["web_review"]["routes"],record["current_web_review"]["routes"])
                                        self.assertTrue(replacement.draining())
                                        supervisor.stop.assert_not_called()
                                        if promotion_retirement=="proof_failure":
                                            return False
                                        generation.verified_web_peer=generation.web_probe.peer
                                        generation.web_probe=None
                                    return True
                                generation._verify_route_behavior=remove_prove
                                def prior_removal(expected,retiring,current,**kwargs):
                                    self.assertEqual(expected['reviews'],[review,extra])
                                    self.assertEqual(retiring,review)
                                    self.assertEqual(current,[extra])
                                    self.assertEqual(kwargs['committed_selection'],selected)
                                    self.assertEqual(kwargs['current_anchors'],[selected])
                                    return True
                                generation.verify_routes.verify_removal_prior.side_effect=prior_removal
                                def release(plane,allocator,retired,current,*,supervisor_absence):
                                    self.assertEqual(retired,old_lane["lease"])
                                    self.assertEqual(current,new_lane["lease"])
                                    self.assertTrue(supervisor_absence(retired,current))
                                    self.assertTrue(all(x["reaped"] for x in tls._retained_web_snapshots(
                                        tls._read_private_relay_frontend_journal(root))))
                                    anchor=dict(schema_version=1,predecessor_material=retired["material_receipt"],
                                        predecessor_retirement=retired["retirement_receipt"],
                                        commit_digest=frontend._web_ingress_digest(current["promotion_commit"]))
                                    anchor["digest"]=frontend._web_ingress_digest(anchor)
                                    updated={**current,"promotion_anchor":anchor}
                                    records[candidate_id]=updated
                                    del records[lease_id]
                                    return updated
                                with mock.patch.object(signal,"pidfd_send_signal",side_effect=remove_reload,create=True), \
                                        mock.patch.object(frontend,"_web_relay_leases_locked",
                                            side_effect=lambda *_:(records,set())), \
                                        mock.patch.object(frontend,"release_promoted_web_relay_predecessor",side_effect=release) as reclaim:
                                    if promotion_retirement=="proof_failure":
                                        with self.assertRaisesRegex(tls.McpTlsError,"paired quarantine"):
                                            owner._reconcile_promoted_web_predecessor()
                                        self.assertTrue(owner.blocked)
                                        supervisor.stop.assert_not_called()
                                        reclaim.assert_not_called()
                                        self.assertIn(lease_id,records)
                                        owner._web_successor["resources"].close_untransferred()
                                        return
                                    result=owner.reconcile_lifecycle()
                                    serving=supervisor._ingress
                                    try:
                                        self.assertEqual(result["state"],"PROMOTION_DRAINING")
                                        self.assertEqual(owner.reviews,[extra])
                                        self.assertTrue(serving.lease_admission_current(candidate_id))
                                        supervisor.stop.assert_called_once_with(lease_id)
                                        reclaim.assert_not_called()
                                        self.assertIn(lease_id,records)
                                        await_reaped(replacement)
                                        # Native control workers still own
                                        # their generation: ports stay held.
                                        self.assertEqual(owner.reconcile_lifecycle()["state"],"PROMOTION_DRAINING")
                                        reclaim.assert_not_called()
                                        cohort.difference_update({old_worker,next_worker})
                                        starts[old_worker[0]]="reused"
                                        starts[next_worker[0]]="reused"
                                        self.assertEqual(owner.reconcile_lifecycle()["state"],"PROMOTION_RETIRED")
                                        reclaim.assert_called_once()
                                        self.assertNotIn(lease_id,supervisor._lanes)
                                        self.assertEqual(frontend.web_relay_committed_control_projection(
                                            records,new_lane["lease"]),selected)
                                        self.assertIsNone(owner._published_preparation_id())
                                        self.assertEqual(owner.recheck_web_ingress()["state"],"VERIFIED")
                                        self.assertTrue(serving.lease_admission_current(candidate_id))
                                    finally:
                                        serving.retire()
                                        serving._thread.join(5)
                                return
                            # Journal tamper, including a removed intent, is
                            # rejected by the ordinary durable reader.
                            # Stop test traffic before modifying the on-disk
                            # journal to avoid a concurrent observer race.
                            replacement.retire()
                            replacement._thread.join(5)
                            scheduler.retire()
                            scheduler._thread.join(5)
                            disk={**record,"previous":base64.b64encode(record["previous"]).decode(),
                                "candidate":base64.b64encode(record["candidate"]).decode()}
                            without={k:v for k,v in disk.items() if k not in
                                     ("promotion_intent","promotion_controls")}
                            tls._store_private_relay_frontend_journal(root,without)
                            with self.assertRaises(ValueError):
                                tls._read_private_relay_frontend_journal(root)
                            for field in ("prior_sha256","current_web_digest","transaction_id"):
                                bad=deepcopy(disk)
                                bad["promotion_intent"][field]="0"*len(bad["promotion_intent"][field])
                                tls._store_private_relay_frontend_journal(root,bad)
                                with self.assertRaises(ValueError):
                                    tls._read_private_relay_frontend_journal(root)
                            tls._store_private_relay_frontend_journal(root,disk)
                            for observed in (record["previous"],record["candidate"]):
                                retired=tls._plan_installed_reboot_web_retirement(observed,b"clean",record,
                                    record["resource_record"])
                                tls._store_private_relay_frontend_journal(root,retired)
                                receipt=tls._read_private_relay_frontend_journal(root)
                                self.assertEqual(receipt["resource_phase"],"RETIRING")
                                self.assertEqual(receipt["promotion_intent"],record["promotion_intent"])
                            tls._store_private_relay_frontend_journal(root,disk)
                        finally:
                            replacement.retire()
                            replacement._thread.join(5)
                finally:
                    scheduler.retire()
                    scheduler._thread.join(5)
                return
            if rollover:
                # Exercise canonical post-admission path with controlled
                # callback decision and transport, not a mock of the drain.
                generation.pidfd=42
                generation.reload_exact=tls.NativeRelayFrontendGeneration.reload_exact.__get__(generation)
                generation.verify_exact=tls.NativeRelayFrontendGeneration.verify_exact.__get__(generation)
                generation._source_boundary_current=mock.Mock(return_value=True)
                entered=threading.Event()
                pending=threading.Event()
                allow_pending=threading.Event()
                connections=[]
                authorized_callbacks=[]
                lock=threading.Lock()
                def prove(expected,deadline=None):
                    probe=generation.web_probe
                    if probe is not None:
                        generation.verified_web_peer=probe.peer
                        generation.web_probe=None
                    return True
                generation._verify_route_behavior=prove
                reload_count=[0]
                def fixture_next_worker():
                    return (next_worker[0]+reload_count[0],str(20+reload_count[0]))
                def reload(fd,sig):
                    receipt=tls._read_private_relay_frontend_journal(root)["worker_predecessor"]
                    current={tuple(w) for w in receipt["workers"]}
                    for worker in current:
                        titles[worker]=b"nginx: worker process is shutting down"
                    new=fixture_next_worker()
                    reload_count[0]+=1
                    starts[new[0]]=new[1]
                    titles[new]=b"nginx: worker process"
                    cohort.add(new)
                def ingress_relay(*args,**kwargs):
                    conn,receipt=kwargs["accepted"]
                    with lock:
                        idx=len(connections)
                        connections.append(conn)
                    bindings=mock.Mock()
                    if idx==1:
                        def wait(*_):
                            pending.set()
                            allow_pending.wait(5)
                            return True
                        bindings.wait_admission.side_effect=wait
                    else:
                        bindings.wait_admission.return_value=True
                    return supervisor._relay_admitted_ingress(supervisor._lanes[lease_id],bindings,
                        ("key",conn,mock.Mock()),scheduler=kwargs["scheduler"],listener=kwargs["listener"],
                        proxy_name="proxy",frontend_peer=kwargs["frontend_peer"])
                def transport(ingress,upstream,*,authorize_fn,idle_timeout):
                    authorized_callbacks.append(authorize_fn)
                    entered.set()
                    while authorize_fn():
                        chunk=ingress.recv(1)
                        if not chunk:
                            break
                        if authorize_fn():
                            ingress.sendall(b"y")
                    return "fixture"
                supervisor.relay_frontend_ingress=mock.Mock(side_effect=ingress_relay)
                # Original accepted socket uses actual SO_PEERCRED. The
                # candidate's worker identity is simulated by the HUP fixture.
                starts={old_worker[0]:old_worker[1],next_worker[0]:next_worker[1]}
                with mock.patch("drlink_frpc_supervisor.process_start",side_effect=lambda pid:starts.get(pid,"")), \
                        mock.patch.object(signal,"pidfd_send_signal",side_effect=reload,create=True), \
                        mock.patch.object(runtime,"relay_bidirectional",side_effect=transport):
                    control_worker=(next_worker[0]+99,"5")
                    if multi:
                        # Simulate the exact original control-only cohort
                        # retained by the initial Web publication. Its FRP
                        # connection has no associated Web scheduler.
                        starts[control_worker[0]]=control_worker[1]
                        titles[control_worker]=b"nginx: worker process is shutting down"
                        cohort.add(control_worker)
                        now=time.monotonic_ns()
                        original_receipt=dict(boot_id=tls._native_boot_id(),
                            prior_sha256=active.prior_sha256,candidate_sha256=digest,
                            workers=[list(control_worker)],started_ns=now-10**9,
                            deadline_ns=now+59*10**9)
                        journal["worker_predecessor"]=original_receipt
                        tls._store_private_relay_frontend_journal(root,journal)
                        generation._worker_overlap=deepcopy(original_receipt)
                        generation.previous_workers={control_worker}
                        self.assertEqual(generation._admission_workers(),{old_worker})
                    scheduler.start()
                    replacement=None
                    try:
                        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as first, \
                                socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as unadmitted:
                            first.settimeout(5)
                            unadmitted.settimeout(5)
                            first.connect(peer.listeners["pub"][1])
                            self.assertTrue(entered.wait(5))
                            unadmitted.connect(peer.listeners["pub"][1])
                            self.assertTrue(pending.wait(5))
                            if control_addition:
                                owner.stage_web_control_successor(candidate_id)
                                self.assertEqual(owner._web_successor["control_reviews"],[review,extra])
                                self.assertEqual(owner._web_successor["resources"].bindings,bindings)
                                self.assertEqual(owner.reviews,[review])
                            else:
                                owner.stage_web_successor(http_port=18480)
                            successor=owner._web_successor["resources"]
                            new_peer=owner._web_successor["peer"]
                            # For new connections only, simulate the next
                            # worker's receipt rather than spawn another nginx.
                            new_peer.accept=lambda l,r:(l.accept()[0],(next_worker[0],new_peer.uid,next_worker[1]))
                            result=owner.apply_staged_web_successor()
                            replacement=supervisor._ingress
                            self.assertEqual(result["state"],"SCHEDULED")
                            self.assertIs(supervisor._draining_ingress,scheduler)
                            self.assertIsNot(replacement,scheduler)
                            self.assertTrue(scheduler.draining())
                            self.assertFalse(scheduler.lease_admission_current(lease_id))
                            self.assertTrue(replacement.lease_admission_current(lease_id))
                            if control_addition:
                                self.assertEqual(owner.reviews,[review,extra])
                                self.assertEqual(owner._current_web_control_reviews(),[review,extra])
                                self.assertEqual(generation.verified_web_review["routes"][0]["lease_id"],lease_id)
                                self.assertFalse(replacement.owns_lease(candidate_id))
                                self.assertFalse(replacement.lease_admission_current(candidate_id))
                            self.assertTrue(authorized_callbacks[0]())
                            self.assertFalse(scheduler.draining_connection_current(
                                connections[0],lease_id,peer.listeners["pub"][0],"wrong-proxy",peer))
                            self.assertFalse(scheduler.draining_connection_current(
                                connections[0],lease_id,peer.listeners["pub"][0],"proxy",new_peer))
                            self.assertFalse(scheduler.draining_connection_current(
                                connections[1],lease_id,peer.listeners["pub"][0],"proxy",peer))
                            self.assertFalse(scheduler.pin_admitted(connections[1],lease_id,
                                peer.listeners["pub"][0],"proxy",peer))
                            self.assertEqual(unadmitted.recv(1),b"")
                            # Both accepted FDs occupy the aggregate cap;
                            # a successor cannot exceed it.
                            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as full:
                                full.settimeout(5)
                                full.connect(new_peer.listeners["pub"][1])
                                self.assertEqual(full.recv(1),b"")
                            allow_pending.set()
                            deadline=time.monotonic()+5
                            while scheduler.active_count()!=1 and time.monotonic()<deadline:
                                time.sleep(.01)
                            self.assertEqual(scheduler.active_count(),1)
                            first.sendall(b"x")
                            self.assertEqual(first.recv(1),b"y")
                            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as new_client:
                                new_client.settimeout(5)
                                new_client.connect(new_peer.listeners["pub"][1])
                                new_client.sendall(b"x")
                                self.assertEqual(new_client.recv(1),b"y")
                                self.assertEqual(scheduler.active_count()+replacement.active_count(),2)
                                self.assertFalse(owner.reap_web_predecessor())
                                # The old pin cannot bypass live lease authority.
                                saved_effect=supervisor._authority_current.side_effect
                                supervisor._authority_current.side_effect=None
                                supervisor._authority_current.return_value=False
                                self.assertFalse(authorized_callbacks[0]())
                                supervisor._authority_current.return_value=True
                                supervisor._authority_current.side_effect=saved_effect
                                if expire:
                                    deadline_ns=scheduler._drain_receipt["deadline_ns"]
                                    with mock.patch.object(tls.time,"monotonic_ns",return_value=deadline_ns):
                                        self.assertFalse(authorized_callbacks[0]())
                                        self.assertEqual(first.recv(1),b"")
                                        self.assertTrue(replacement.current())
                                        new_client.sendall(b"x")
                                        self.assertEqual(new_client.recv(1),b"y")
                                        drain_end=time.monotonic()+5
                                        while not scheduler.reaped() and time.monotonic()<drain_end:
                                            time.sleep(.01)
                                        self.assertTrue(scheduler.reaped())
                                        self.assertFalse(owner.reap_web_predecessor())
                                        self.assertEqual(len(tls._read_web_resource_inventory(root)),2)
                                        # A new socket uses only the proven current cohort.
                                        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as fresh:
                                            fresh.settimeout(5)
                                            fresh.connect(new_peer.listeners["pub"][1])
                                            fresh.sendall(b"x")
                                            self.assertEqual(fresh.recv(1),b"y")
                                    return
                                else:
                                    # Exact lease fence interrupts the old socket.
                                    self.assertTrue(scheduler.fence_lease(lease_id))
                                    self.assertEqual(first.recv(1),b"")
                                self.assertFalse(authorized_callbacks[0]())
                                deadline=time.monotonic()+5
                                while not scheduler.reaped() and time.monotonic()<deadline:
                                    time.sleep(.01)
                                self.assertTrue(scheduler.reaped())
                                self.assertFalse(owner.reap_web_predecessor())
                                if multi:
                                    self.assertIsNone(supervisor._draining_ingress)
                                    self.assertEqual(len(owner._retained_web_stages),1)
                                    self.assertIn(old_worker,cohort)
                                    self.assertTrue(tls._read_private_relay_frontend_journal(root)[
                                        "web_predecessor"]["scheduler_drained"])
                                    new_client.close()
                                    deadline=time.monotonic()+5
                                    while replacement.active_count() and time.monotonic()<deadline:
                                        time.sleep(.01)
                                    self.assertEqual(replacement.active_count(),0)
                                    # A second and third HUP while every old
                                    # control worker remains alive. The actual
                                    # scheduler/Unix sockets are not mocked.
                                    for count in (3,4):
                                        prior_scheduler=replacement
                                        before=tls._read_web_resource_inventory(root)
                                        owner.stage_web_successor(http_port=18480)
                                        self.assertEqual(len(tls._read_web_resource_inventory(root)),count)
                                        if count==3:
                                            # Cancel unpublished stage without
                                            # discarding retained resources.
                                            self.assertTrue(owner.discard_staged_web_successor())
                                            self.assertEqual(tls._read_web_resource_inventory(root),before)
                                            owner.stage_web_successor(http_port=18480)
                                        new_peer=owner._web_successor["peer"]
                                        new_worker=fixture_next_worker()
                                        new_peer.accept=lambda l,r,w=new_worker,p=new_peer:(
                                            l.accept()[0],(w[0],p.uid,w[1]))
                                        owner.apply_staged_web_successor()
                                        replacement=supervisor._ingress
                                        self.assertEqual(generation._admission_workers(),{new_worker})
                                        self.assertEqual(len(cohort),count+1)
                                        history=tls._read_private_relay_frontend_journal(root)[
                                            "retained_predecessors"]
                                        self.assertEqual(len(history),count-1)
                                        self.assertIsNone(history[0]["web"])
                                        self.assertEqual(history[0]["worker"]["workers"],[list(control_worker)])
                                        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                                            client.settimeout(5)
                                            client.connect(new_peer.listeners["pub"][1])
                                            client.sendall(b"x")
                                            self.assertEqual(client.recv(1),b"y")
                                        deadline=time.monotonic()+5
                                        while not prior_scheduler.reaped() and time.monotonic()<deadline:
                                            time.sleep(.01)
                                        self.assertTrue(prior_scheduler.reaped())
                                        self.assertFalse(owner.reap_web_predecessor())
                                        self.assertIsNone(supervisor._draining_ingress)
                                        self.assertEqual(len(owner._retained_web_stages),count-1)
                                        self.assertEqual(len(tls._read_web_resource_inventory(root)),count)
                                    # Reject fifth resource generation before
                                    # creating material or signalling HUP.
                                    with self.assertRaisesRegex(ValueError,"predecessor proof unavailable"):
                                        owner.stage_web_successor(http_port=18480)
                                    self.assertEqual(len(tls._read_web_resource_inventory(root)),4)
                                    self.assertFalse(owner.blocked)
                                    # Keep the oldest alive while other old
                                    # workers disappear: no resource release.
                                    for worker in list(cohort-{control_worker,old_worker,new_worker}):
                                        cohort.remove(worker)
                                        starts[worker[0]]="reused"
                                    self.assertFalse(owner.reap_web_predecessor())
                                    self.assertEqual(len(tls._read_web_resource_inventory(root)),4)
                                    cohort.remove(old_worker)
                                    starts[old_worker[0]]="reused"
                                    # A remaining control-only cohort still
                                    # blocks conservative chain reclamation.
                                    self.assertFalse(owner.reap_web_predecessor())
                                    self.assertEqual(len(tls._read_web_resource_inventory(root)),4)
                                    cohort.remove(control_worker)
                                    starts[control_worker[0]]="reused"
                                    self.assertTrue(owner.reap_web_predecessor())
                                    self.assertEqual(len(tls._read_web_resource_inventory(root)),1)
                                    self.assertEqual(owner._retained_web_stages,[])
                                    # Once all exact old workers and resources
                                    # are gone, a new sequence can be staged
                                    # and discarded without inheriting history.
                                    owner.stage_web_successor(http_port=18480)
                                    self.assertTrue(owner.discard_staged_web_successor())
                                    self.assertEqual(len(tls._read_web_resource_inventory(root)),1)
                                    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                                        client.settimeout(5)
                                        client.connect(new_peer.listeners["pub"][1])
                                        client.sendall(b"x")
                                        self.assertEqual(client.recv(1),b"y")
                                    return
                                cohort.remove(old_worker)
                                starts[old_worker[0]]="reused"
                                self.assertTrue(owner.reap_web_predecessor())
                                self.assertIsNone(supervisor._draining_ingress)
                                self.assertTrue(scheduler.paths_absent())
                                self.assertEqual(len(tls._read_web_resource_inventory(root)),1)
                                self.assertIs(supervisor._web_resources,successor)
                                new_client.sendall(b"x")
                                self.assertEqual(new_client.recv(1),b"y")
                    finally:
                        allow_pending.set()
                        scheduler.retire()
                        scheduler._thread.join(5)
                        if replacement is not None:
                            replacement.retire()
                            replacement._thread.join(5)
                return
            entered=threading.Event()
            def relay(*args,**kwargs):
                connection,_=kwargs["accepted"]
                entered.set()
                while connection.recv(1):
                    connection.sendall(b"y")
            supervisor.relay_frontend_ingress=mock.Mock(side_effect=relay)
            # Exercise the real scheduler and Unix sockets; peer process
            # authentication is independently covered by native probe tests.
            peer.accept=lambda l,r:(l.accept()[0],("fixture",))
            scheduler.start()
            try:
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                    client.settimeout(5)
                    client.connect(peer.listeners["pub"][1])
                    self.assertTrue(entered.wait(5))
                    before=tls._read_private_relay_frontend_journal(root)
                    if certificate:
                        replacement=tls._stage_remote_service_material(root,*materials.material((route['hostname'],)))
                        detached=deepcopy(plan)
                        detached['routes'][0].update(certificate_revision=replacement['revision'],certificate={k:replacement[k]
                            for k in ('scope_id','fingerprint_sha256','chain_sha256','not_after')})
                        detached['digest']=frontend._web_ingress_digest({k:v for k,v in detached.items() if k!='digest'})
                        proof=dict(schema_version=1,state='NOT_ACTIVE',scope_id=first['scope_id'],base_revision=first['revision'],
                            candidate_revision=replacement['revision'],prior=plan,successor=detached,affected_publications=['pub'],config_digest='a'*64)
                        proof['digest']=frontend._web_ingress_digest(proof)
                        supervisor._plane.conn.in_transaction=False
                        # Use the separately tested detached review authority;
                        # the resource owner, PEM copies, socket and journal
                        # ownership below are the real implementation.
                        supervisor._allocator=mock.Mock()
                        lease_proof={'schema_version':1,'state':'NOT_ACTIVE','certificate_review_digest':proof['digest'],
                            'prior_plan_digest':plan['digest'],'successor_plan_digest':detached['digest'],
                            'lease_digests':{lease_id:frontend._web_ingress_digest(lease)},
                            'lease_identities':{lease_id:{k:review[k] for k in ('owner_id','scope_digest','server_epoch')}},
                            'binding_digest':frontend._web_ingress_digest(bindings)}
                        lease_proof['digest']=frontend._web_ingress_digest(lease_proof)
                        # A change after candidate material/listeners are created
                        # must compensate only the unpublished resources.
                        with mock.patch.object(tls,'review_retained_web_certificate_successor',return_value=proof), \
                                mock.patch.object(frontend,'review_web_certificate_lease_set',
                                    side_effect=[lease_proof,{'digest':'8'*64}]):
                            with self.assertRaisesRegex(ValueError,'lease cohort changed during staging'):
                                owner.stage_web_certificate_successor(scope=first['scope_id'],revision=first['revision'],
                                    candidate_revision=replacement['revision'])
                        self.assertIsNone(owner._web_successor)
                        self.assertFalse(owner.blocked)
                        self.assertEqual(tls._read_web_resource_inventory(root),{active.transaction_id:snapshot})
                        self.assertEqual(tls._read_private_relay_frontend_journal(root),before)
                        self.assertTrue(scheduler.current())
                        with mock.patch.object(tls,'review_retained_web_certificate_successor',return_value=proof), \
                                mock.patch.object(frontend,'review_web_certificate_lease_set',return_value=lease_proof) as lease_review:
                            result=owner.stage_web_certificate_successor(scope=first['scope_id'],revision=first['revision'],
                                candidate_revision=replacement['revision'])
                        self.assertEqual(lease_review.call_count,2)
                        self.assertEqual(owner._web_successor['certificate_lease_set'],lease_proof)
                        # Exercise the native stage owner/consent handoff. The
                        # enrolled signature and complete cohort checks are
                        # exercised against real leases in the authority test.
                        import drlink_mgmt_sync as mgmt
                        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
                        consent={'lease_id':lease_id,'digest':'7'*64}
                        def authorize(plane,v,headers,raw,*,review_current,owned_lease):
                            self.assertIs(v,verifier)
                            self.assertEqual(review_current(),{'lease_set':lease_proof,
                                'candidate_sha256':owner._web_successor['candidate_sha256']})
                            self.assertEqual(owned_lease(lease_id),lease)
                            return consent,{'state':'AUTHORIZED_NOT_ACTIVE'}
                        supervisor._verified_public_web_lease=mock.Mock(return_value=lease)
                        with mock.patch.object(frontend,'review_web_certificate_lease_set',return_value=lease_proof), \
                                mock.patch.object(frontend,'authorize_web_certificate_successor',side_effect=authorize), \
                                mock.patch.object(frontend,'assert_web_certificate_successor_consents',
                                    return_value={'state':'AUTHORIZED_NOT_ACTIVE'}) as all_consents:
                            self.assertEqual(owner.authorize_staged_web_certificate_successor(verifier,{},b'{}'),
                                {'state':'AUTHORIZED_NOT_ACTIVE'})
                            self.assertEqual(owner.review_staged_web_certificate_consents(),{'state':'AUTHORIZED_NOT_ACTIVE'})
                            self.assertEqual(all_consents.call_args.args[1],{lease_id:consent})
                        with mock.patch.object(frontend,'review_web_certificate_lease_set',return_value={'digest':'8'*64}):
                            with self.assertRaisesRegex(ValueError,'staged authority changed'):
                                owner.review_staged_web_certificate_consents()
                        self.assertTrue(scheduler.current())
                        self.assertEqual(tls._read_private_relay_frontend_journal(root),before)
                        resources=owner._web_successor['resources']
                        self.assertEqual(resources.plan,detached)
                        cert=Path(resources.cert_files[first['scope_id']]['certificate'])
                        self.assertEqual(tls.parse_cert_meta(tls._pem_first_cert(cert.read_bytes()))['fingerprint_sha256'],replacement['fingerprint_sha256'])
                        retained=tls._read_web_resource_record(root,resources.transaction_id)
                        self.assertEqual(retained['certificate_successor'],
                            {'review_digest':proof['digest'],'prior_plan_digest':plan['digest'],'lease_set_digest':lease_proof['digest']})
                        forged={k:v for k,v in retained.items() if k not in ('digest','certificate_successor')}
                        with self.assertRaises(ValueError):
                            tls._store_web_resource_record(root,forged,previous_digest=retained['digest'])
                        after=tls._web_frontend_review(resources._review_owned_resources(),owner.reviews)
                        self.assertFalse(tls._web_resource_review_matches(retained,after))
                        # Recovery journal is the exact same schema read by
                        # installed cold retirement, not a synthetic new store.
                        signed_consent={'protocol_version':5,'lease_id':lease_id,'server_epoch':review['server_epoch'],
                            'scope_digest':review['scope_digest'],'certificate_review_digest':proof['digest'],
                            'lease_set_digest':lease_proof['digest'],'successor_plan_digest':detached['digest'],
                            'candidate_sha256':retained['candidate_sha256'],'owner_id':owner_id,
                            'lease_digest':lease_proof['lease_digests'][lease_id],
                            'state':'AUTHORIZED_NOT_ACTIVE','activation':'NOT_ACTIVE'}
                        signed_consent['digest']=frontend._web_ingress_digest(signed_consent)
                        complete={lease_id:signed_consent}
                        intent=tls._web_certificate_transition_intent(proof,lease_proof,complete,
                            before['current_web_review'],after,retained,control_reviews=owner.reviews)
                        self.assertTrue(tls._web_resource_review_matches(retained,after,intent))
                        with self.assertRaisesRegex(ValueError,'every serving owner'):
                            tls._web_certificate_transition_intent(proof,lease_proof,{},before['current_web_review'],
                                after,retained,control_reviews=owner.reviews)
                        altered=deepcopy(after)
                        altered['routes'][0]['relay_port']+=1
                        with self.assertRaisesRegex(ValueError,'route authority'):
                            tls._web_certificate_transition_intent(proof,lease_proof,complete,before['current_web_review'],
                                altered,retained,control_reviews=owner.reviews)
                        candidate_raw,_=tls.render_reviewed_relay_generation(root,owner.reviews,resources._review_owned_resources())
                        boot=tls._native_boot_id()
                        started=time.monotonic_ns()
                        disk=dict(schema_version=3,previous=base64.b64encode(raw).decode(),
                            candidate=base64.b64encode(candidate_raw).decode(),previous_sha256=digest,
                            candidate_sha256=retained['candidate_sha256'],previous_reviews=owner.reviews,
                            current_reviews=owner.reviews,previous_web_review=before['current_web_review'],
                            current_web_review=after,retired_web_reviews=[],resource_record=retained,
                            resource_phase='APPLYING',termination_identity=None,certificate_transition=intent,
                            web_predecessor={'resource_record':snapshot,'review':before['current_web_review'],
                                'termination_identity':before['termination_identity'],'reaped':False},
                            worker_predecessor={'boot_id':boot,'prior_sha256':digest,
                                'candidate_sha256':retained['candidate_sha256'],'workers':[list(old_worker)],
                                'started_ns':started,'deadline_ns':started+60*10**9})
                        commit={'schema_version':1,'intent_digest':frontend._web_ingress_digest(intent),
                            'boot_id':boot,'workers':[list(next_worker)]}
                        try:
                            tls._store_private_relay_frontend_journal(root,disk)
                            applying=tls._read_private_relay_frontend_journal(root)
                            self.assertEqual(applying['certificate_transition'],intent)
                            tls._store_private_relay_frontend_journal(root,{**disk,'certificate_commit':commit})
                            with self.assertRaisesRegex(ValueError,'before native ACTIVE'):
                                tls._read_private_relay_frontend_journal(root)
                            no_intent={k:v for k,v in disk.items() if k!='certificate_transition'}
                            tls._store_private_relay_frontend_journal(root,no_intent)
                            with self.assertRaises(ValueError):
                                tls._read_private_relay_frontend_journal(root)
                            active_disk={**disk,'resource_phase':'ACTIVE','termination_identity':[3,4]}
                            tls._store_private_relay_frontend_journal(root,active_disk)
                            uncertain=tls._read_private_relay_frontend_journal(root)
                            with self.assertRaisesRegex(ValueError,'committed serving authority'):
                                tls._web_active_resource_inventory(uncertain)
                            invalid={**commit,'workers':[list(old_worker)]}
                            tls._store_private_relay_frontend_journal(root,{**active_disk,'certificate_commit':invalid})
                            with self.assertRaisesRegex(ValueError,'native cohort changed'):
                                tls._read_private_relay_frontend_journal(root)
                            tls._store_private_relay_frontend_journal(root,{**active_disk,'certificate_commit':commit})
                            committed=tls._read_private_relay_frontend_journal(root)
                            self.assertEqual(committed['certificate_commit'],commit)
                            for transition in (applying,uncertain,committed):
                                for observed in (transition['previous'],transition['candidate']):
                                    retiring=tls._plan_installed_reboot_web_retirement(observed,b'clean',transition,retained)
                                    tls._store_private_relay_frontend_journal(root,retiring)
                                    recovered=tls._read_private_relay_frontend_journal(root)
                                    self.assertEqual(recovered['resource_phase'],'RETIRING')
                                    self.assertEqual(recovered['certificate_transition'],intent)
                                    self.assertEqual(recovered.get('certificate_commit'),transition.get('certificate_commit'))
                        finally:
                            tls._store_private_relay_frontend_journal(root,tls._web_journal_disk(before))
                        self.assertEqual(tls._read_private_relay_frontend_journal(root),before)
                        self.assertTrue(scheduler.current())
                        with self.assertRaisesRegex(tls.McpTlsError,'separate authority commit'):
                            tls.transition_private_relay_frontend(root,expected_sha256=digest,
                                previous_reviews=owner.reviews,current_reviews=owner.reviews,review_current=lambda:owner.reviews,
                                reload_exact=generation.reload_exact,verify_exact=generation.verify_exact,
                                web_resources=resources,reviewed_web_ingress=resources._review_owned_resources())
                        self.assertEqual(tls._read_web_resource_record(root,resources.transaction_id),retained)
                        with self.assertRaisesRegex(ValueError,'separate authority commit'):
                            owner.apply_staged_web_successor()
                        with self.assertRaisesRegex(ValueError,'before authority commit'):
                            resources.transfer(resources.peer)
                        self.assertEqual(lease['scope']['plan_digest'],plan['digest'])
                    else:
                        result=owner.stage_web_successor(http_port=18480)
                    self.assertEqual(result["state"],"STAGED")
                    candidate=owner._web_successor["resources"]
                    self.assertNotEqual(candidate.candidate_sha256,digest)
                    self.assertIsNone(generation.web_probe)
                    self.assertIs(generation.verified_web_peer,peer)
                    self.assertIs(supervisor._ingress,scheduler)
                    self.assertIs(supervisor._web_resources,active)
                    self.assertEqual(len(tls._read_web_resource_inventory(root)),2)
                    self.assertEqual(tls._read_private_relay_frontend_journal(root),before)
                    self.assertEqual(path.read_bytes(),raw)
                    self.assertTrue(scheduler.current())
                    with self.assertRaisesRegex(ValueError,"staging unavailable"):
                        owner.stage_web_successor(http_port=18480)
                    with self.assertRaisesRegex(ValueError,"stage unavailable"):
                        owner.apply_staged_web_ingress()
                    client.sendall(b"x")
                    self.assertEqual(client.recv(1),b"y")
                    if certificate:
                        with mock.patch.object(frontend,'review_web_certificate_lease_set',return_value={'digest':'8'*64}):
                            self.assertEqual(owner.reconcile_staged_web_certificate_successor(),'STALE_DISCARDED')
                    else:
                        self.assertTrue(owner.discard_staged_web_successor())
                    self.assertFalse(candidate.material_dir.exists())
                    self.assertEqual(tls._read_web_resource_inventory(root),{active.transaction_id:snapshot})
                    self.assertTrue(scheduler.current())
                    self.assertFalse(owner.discard_staged_web_successor())
                    with self.assertRaisesRegex(ValueError,"changes active lease or listener scope"):
                        owner.stage_web_successor(http_port=18481)
                    # A failed detached-probe construction is compensated
                    # without stopping the active listener or its request.
                    with mock.patch.object(tls,"NativeWebRouteProof",side_effect=ValueError("fixture failure")):
                        with self.assertRaisesRegex(ValueError,"fixture failure"):
                            owner.stage_web_successor(http_port=18480)
                    self.assertIsNone(owner._web_successor)
                    self.assertFalse(owner.blocked)
                    self.assertEqual(tls._read_web_resource_inventory(root),{active.transaction_id:snapshot})
                    client.sendall(b"x")
                    self.assertEqual(client.recv(1),b"y")
                    generation.reload_exact.assert_not_called()
            finally:
                scheduler.retire()
                scheduler._thread.join(5)
            deadline=time.monotonic()+5
            while not scheduler.reaped() and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertTrue(scheduler.reaped())

    def test_installed_qualification_stage_waits_for_complete_reviewed_lane_set(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root='/')
        supervisor._allocator=mock.Mock()
        from contextlib import nullcontext
        supervisor._allocator.registry_lock.return_value=nullcontext()
        supervisor._qualification_http_port=18480
        supervisor._lock=RLock()
        supervisor._installed_qualification_owner=mock.Mock()
        supervisor._authority_current=mock.Mock(return_value=True)
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.contains=mock.Mock(return_value=True)
        owner.stage_web_ingress=mock.Mock()
        owner.apply_staged_web_ingress=mock.Mock(return_value={'state':'SCHEDULED','activation':'NOT_ACTIVE'})
        plan={'digest':'a'*64,'routes':[{'id':p,'owner_id':'owner-'+p,'state':'REVIEWED_INTENT','blockers':[]} for p in ('a','b')]}
        def lane(p):
            return {'lease':{'scope':{'plan_digest':plan['digest'],'routes':{'proxy':{'publication_id':p}}}}}
        supervisor._lanes={'a':lane('a')}
        with mock.patch.object(frontend,'plan_pending_web_ingress',return_value=plan), \
                mock.patch.object(frontend,'_web_relay_forbidden_ports',return_value=set()), \
                mock.patch('frp_infrastructure_ports.web_relay_port_pool',return_value={18000}), \
                mock.patch.object(frontend,'_web_relay_port_unoccupied',return_value=True):
            self.assertIsNone(owner._reconcile_installed_qualification_stage())
            owner.stage_web_ingress.assert_not_called()
            supervisor._lanes['b']=lane('b')
            self.assertEqual(owner._reconcile_installed_qualification_stage(),
                             {'state':'SCHEDULED','activation':'NOT_ACTIVE'})
            owner.stage_web_ingress.assert_called_once_with(http_port=18480)
            owner.apply_staged_web_ingress.assert_called_once_with()

    def test_certificate_reconciliation_discards_only_stale_unpublished_stage(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=mock.Mock(_lock=RLock())
        owner.generation=mock.Mock(base=self.root)
        owner._web_successor={'certificate_successor':{'digest':'a'*64},'certificate_consents':{}}
        owner._current_certificate_successor_authority=mock.Mock(return_value={'lease_set':{'lease_digests':{'b'*32:'c'*64}}})
        owner.discard_staged_web_successor=mock.Mock(return_value=True)
        owner.apply_staged_web_certificate_successor=mock.Mock()
        with mock.patch.object(frontend,'assert_web_certificate_successor_consents',return_value={'state':'AUTHORIZED_NOT_ACTIVE'}) as check:
            self.assertEqual(owner.reconcile_staged_web_certificate_successor(),'CONSENT_PENDING')
            check.assert_not_called()
            owner._web_successor['certificate_consents']={'b'*32:{}}
            self.assertEqual(owner.reconcile_staged_web_certificate_successor(),'AUTHORIZED_NOT_ACTIVE')
            check.assert_called_once()
            owner.discard_staged_web_successor.assert_not_called()
            owner.apply_staged_web_certificate_successor.assert_not_called()
            owner._current_certificate_successor_authority.side_effect=tls.McpTlsError('candidate changed',failure_class='CERT_SCOPE_CONFLICT')
            self.assertEqual(owner.reconcile_staged_web_certificate_successor(),'STALE_DISCARDED')
            owner.discard_staged_web_successor.assert_called_once()
            owner._current_certificate_successor_authority.side_effect=OSError('ownership unavailable')
            with self.assertRaises(OSError):
                owner.reconcile_staged_web_certificate_successor()
            owner.discard_staged_web_successor.assert_called_once()

    def test_live_certificate_selection_reconciliation_requires_explicit_operator_request(self):
        from unittest import mock
        from threading import RLock
        import drlink_mcp_tls as tls
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=mock.Mock(_lock=RLock(),_draining_ingress=None)
        owner.generation=mock.Mock(base=self.root)
        owner.blocked=False;owner._web_stage={};owner._web_predecessor=None;owner._web_successor=None
        owner._published_preparation_id=mock.Mock(return_value=None)
        owner.stage_web_certificate_successor=mock.Mock()
        owner.apply_staged_web_certificate_successor=mock.Mock(return_value={'state':'SCHEDULED'})
        owner.reconcile_staged_web_certificate_successor=mock.Mock(return_value='AUTHORIZED_NOT_ACTIVE')
        pending={'revision':'b'*64}
        item={'scope_id':'a'*64,'revision':'c'*64,'pending_replacement':pending}
        with mock.patch.object(tls,'remote_service_certificate_status',return_value=[item]), \
                mock.patch.object(tls,'_live_certificate_selection_current',return_value={}) as current:
            self.assertIsNone(owner.reconcile_live_certificate_selection())
            owner.stage_web_certificate_successor.assert_not_called()
            pending['live_selection']={'request_id':'d'*32}
            current.side_effect=ValueError('expired')
            self.assertIsNone(owner.reconcile_live_certificate_selection())
            owner.stage_web_certificate_successor.assert_not_called()
            current.side_effect=None
            self.assertEqual(owner.reconcile_live_certificate_selection(),'CONSENT_PENDING')
            owner.stage_web_certificate_successor.assert_called_once_with(scope=item['scope_id'],revision=item['revision'],candidate_revision=pending['revision'])
            owner._web_successor={'certificate_successor':{}}
            self.assertEqual(owner.reconcile_live_certificate_selection(),'AUTHORIZED_NOT_ACTIVE')
            owner.apply_staged_web_certificate_successor.assert_not_called()
            owner._web_successor['certificate_successor']['live_selection']=pending['live_selection']
            owner.reconcile_staged_web_certificate_successor.return_value='CONSENT_PENDING'
            self.assertEqual(owner.reconcile_live_certificate_selection(),'CONSENT_PENDING')
            owner.apply_staged_web_certificate_successor.assert_not_called()
            owner.reconcile_staged_web_certificate_successor.return_value='AUTHORIZED_NOT_ACTIVE'
            self.assertEqual(owner.reconcile_live_certificate_selection(),'SCHEDULED')
            owner.apply_staged_web_certificate_successor.assert_called_once()

    def test_installed_port_finalization_dispatch_requires_exact_consent_and_drain(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mcp_tls as tls
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        plane=mock.Mock(root="/")
        supervisor=mock.Mock(_lock=RLock(),_plane=plane,_qualification_http_port=80,
            _draining_ingress=None,_ingress=mock.Mock(),_lanes={"a":{},"b":{}})
        owner.supervisor=supervisor
        owner.generation=mock.Mock(base=Path("/"))
        owner.blocked=False
        owner.reviews=[]
        owner._web_stage={"active":True}
        owner._web_successor=None
        owner._web_predecessor=None
        owner._retained_web_stages=[]
        owner._port_finalization_consents=None
        review={"digest":"r","cohort":{"a":{},"b":{}}}
        owner._current_port_finalization_review=mock.Mock(return_value=review)
        def stage():
            owner._web_successor={"port_finalization_review":review}
        owner.stage_port_finalization_successor=mock.Mock(side_effect=stage)
        def apply():
            owner._web_successor=None
            owner._web_predecessor={"old":True}
            return {"state":"SCHEDULED","activation":"NOT_ACTIVE"}
        owner.apply_staged_port_finalization_successor=mock.Mock(side_effect=apply)
        owner.discard_staged_web_successor=mock.Mock(return_value=True)
        owner.retire_finalized_port_registry=mock.Mock(return_value={"state":"RELEASED","publication_id":"p"})
        with mock.patch.object(frontend,"_port_rollback_holds",return_value={}), \
             mock.patch.object(frontend,"_port_finalization_holds",return_value={}) as holds, \
             mock.patch.object(frontend,"_port_web_migrations",return_value={"p":{}}), \
             mock.patch.object(frontend,"_port_web_cutover",return_value={"state":"LEGACY_FENCED"}), \
             mock.patch.object(frontend,"_managed_relay_selected",return_value=True) as selected, \
             mock.patch("frp_server_config.load_config",return_value={}), \
             mock.patch.object(frontend,"assert_port_finalization_consents") as check:
            self.assertEqual(owner.reconcile_live_port_finalization(),"CONSENT_PENDING")
            owner.stage_port_finalization_successor.assert_not_called()
            owner._port_finalization_consents={"review_digest":"r","consents":{"a":{}}}
            self.assertEqual(owner.reconcile_live_port_finalization(),"CONSENT_PENDING")
            check.assert_not_called()
            owner._port_finalization_consents["consents"]["b"]={}
            selected.return_value=False
            self.assertIsNone(owner.reconcile_live_port_finalization())
            owner.stage_port_finalization_successor.assert_not_called()
            selected.return_value=True
            owner.generation.base=self.root
            self.assertIsNone(owner.reconcile_live_port_finalization())
            owner.generation.base=Path("/")
            self.assertEqual(owner.reconcile_live_port_finalization(),"DRAINING")
            owner.stage_port_finalization_successor.assert_called_once()
            owner.apply_staged_port_finalization_successor.assert_called_once()
            self.assertIsNone(owner._port_finalization_consents)
            holds.return_value={"p":{"state":"JOURNAL_CONFIRMED"}}
            self.assertEqual(owner.reconcile_live_port_finalization(),"QUARANTINE_PENDING")
            owner.retire_finalized_port_registry.assert_not_called()
            owner._web_predecessor=None
            owner.retire_finalized_port_registry.side_effect=ValueError("FRPS sockets remain")
            self.assertEqual(owner.reconcile_live_port_finalization(),"QUARANTINE_PENDING")
            self.assertFalse(owner.blocked)
            def release(sid):
                holds.return_value={}
                return {"state":"RELEASED","publication_id":sid}
            owner.retire_finalized_port_registry.side_effect=release
            self.assertEqual(owner.reconcile_live_port_finalization(),"RELEASED")
            self.assertEqual(owner.retire_finalized_port_registry.call_count,2)
            holds.return_value={"p":{"state":"PREPARED"}}
            self.assertEqual(owner.reconcile_live_port_finalization(),"QUARANTINE_PENDING")
            holds.return_value={"p":{"state":"COLD_CONFIRMED","cold_retirement":{}}}
            self.assertEqual(owner.reconcile_live_port_finalization(),"QUARANTINE_PENDING")
            owner._web_stage=None
            supervisor._ingress=None
            supervisor._lanes={}
            self.assertEqual(owner.reconcile_live_port_finalization(),"RELEASED")
            self.assertEqual(owner.retire_finalized_port_registry.call_count,3)

    def test_port_finalization_operational_pass_reaps_before_release_and_defers_competing_stage(self):
        from unittest import mock
        from threading import RLock
        import drlink_mcp_tls as tls
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        supervisor=mock.Mock(_lock=RLock(),_lanes={},_ingress=mock.Mock(),
            _draining_ingress=None,_qualification_http_port=80)
        owner.supervisor=supervisor
        owner.generation=mock.Mock(base=Path("/"))
        owner.blocked=False;owner.reviews=[]
        owner._web_stage={}
        owner._web_predecessor={"old":True};owner._retained_web_stages=[]
        owner._reconcile_promoted_web_predecessor=mock.Mock(return_value=None)
        owner._reconcile_published_web_cancellation=mock.Mock(return_value=None)
        owner.recheck_web_ingress=mock.Mock(return_value={"state":"VERIFIED","config_sha256":"old"})
        owner.reconcile_port_web_cutover=mock.Mock(return_value="LEGACY_FENCED")
        owner.reconcile_port_rollback_readiness=mock.Mock(return_value=None)
        owner._release_unpublished_web_replacements=mock.Mock()
        owner.reconcile_live_certificate_selection=mock.Mock()
        owner.reap_web_predecessor=mock.Mock()
        owner.reconcile_live_port_finalization=mock.Mock()
        events=[]
        def reap():
            events.append("reap")
            owner._web_predecessor=None
            return True
        def finalize():
            events.append("finalize")
            self.assertIsNone(owner._web_predecessor)
            owner.sha256="new"
            return "DRAINING"
        owner.reap_web_predecessor.side_effect=reap
        owner.reconcile_live_port_finalization.side_effect=finalize
        result=owner.reconcile_lifecycle()
        self.assertEqual(events,["reap","finalize"])
        self.assertEqual(result["config_sha256"],"new")
        self.assertEqual(result["predecessor"],"REAPED")
        self.assertEqual(result["port_finalization"],"DRAINING")
        owner.reconcile_live_certificate_selection.assert_not_called()
        # A cold unresolved hold runs before any new qualification stage.
        owner._web_stage=None
        supervisor._ingress=None
        owner._release_retired_lanes=mock.Mock(return_value=0)
        owner._retire_unissued_reservations=mock.Mock(return_value=0)
        owner._reconcile_installed_qualification_stage=mock.Mock()
        owner.reconcile_live_port_finalization.side_effect=None
        owner.reconcile_live_port_finalization.return_value="QUARANTINE_PENDING"
        with mock.patch.object(tls,"_read_web_resource_record",return_value=None):
            result=owner.reconcile_lifecycle()
        self.assertEqual(result["port_finalization"],"QUARANTINE_PENDING")
        owner._reconcile_installed_qualification_stage.assert_not_called()

    def test_port_finalization_pre_effect_discard_and_uncertain_commit_are_distinct(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=mock.Mock(_lock=RLock(),_plane=mock.Mock(root="/"),
            _qualification_http_port=80,_ingress=mock.Mock(),_draining_ingress=None)
        owner.generation=mock.Mock(base=Path("/"))
        owner.blocked=False
        owner._web_stage={"active":True}
        owner._web_predecessor=None
        owner._retained_web_stages=[]
        owner._web_successor={"port_finalization_review":{}}
        owner.discard_staged_web_successor=mock.Mock(return_value=True)
        owner.apply_staged_port_finalization_successor=mock.Mock(side_effect=ValueError("stale preflight"))
        with mock.patch.object(frontend,"_port_rollback_holds",return_value={}), \
             mock.patch.object(frontend,"_port_finalization_holds",return_value={}), \
             mock.patch.object(frontend,"_port_web_migrations",return_value={"p":{}}), \
             mock.patch.object(frontend,"_port_web_cutover",return_value={"state":"LEGACY_FENCED"}), \
             mock.patch.object(frontend,"_managed_relay_selected",return_value=True), \
             mock.patch("frp_server_config.load_config",return_value={}):
            self.assertEqual(owner.reconcile_live_port_finalization(),"FINALIZATION_DEFERRED")
            owner.discard_staged_web_successor.assert_called_once()
            self.assertFalse(owner.blocked)
            def uncertain():
                owner.blocked=True
                raise ValueError("uncertain native commit")
            owner.apply_staged_port_finalization_successor.side_effect=uncertain
            with self.assertRaisesRegex(ValueError,"uncertain native commit"):
                owner.reconcile_live_port_finalization()
            owner.discard_staged_web_successor.assert_called_once()

    def test_certificate_v5_dispatch_requires_installed_owner_and_never_applies_implicitly(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root='/')
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._installed_qualification_owner=mock.Mock()
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.blocked=False
        owner.authorize_staged_web_certificate_successor=mock.Mock(return_value={'state':'AUTHORIZED_NOT_ACTIVE'})
        owner.apply_staged_web_certificate_successor=mock.Mock()
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        kwargs=dict(verifier=verifier,private_ports=[],transport_check=lambda:True,shared_frontend=owner)
        raw=b'{"protocol_version":5}'
        with mock.patch.object(frontend,'observe_authenticated_web_certificate_successor',return_value={'activation':'NOT_ACTIVE'}) as observe:
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/status',{},raw,**kwargs),(200,{'activation':'NOT_ACTIVE'}))
            self.assertEqual(observe.call_args.kwargs['observe'],owner.observe_certificate_successor)
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/promote',{},raw,**kwargs),(200,{'state':'AUTHORIZED_NOT_ACTIVE'}))
            owner.authorize_staged_web_certificate_successor.assert_called_once_with(verifier,{},raw)
            owner.apply_staged_web_certificate_successor.assert_not_called()
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/promote',{},raw,**dict(kwargs,transport_check=lambda:False))[0],403)
            owner.blocked=True
            self.assertEqual(supervisor.handle_private_management('POST','/v1/web-relay/status',{},raw,**kwargs)[0],409)
            observe.assert_called_once()

    def test_signed_replacement_dispatch_requires_exact_current_owner(self):
        import json
        from unittest import mock
        from threading import RLock
        from contextlib import nullcontext
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        import frp_control_locks as locks
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root="/")
        supervisor._plane.conn.execute.return_value=[]
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._installed_qualification_owner=mock.Mock()
        prior={"lease_id":"a"*32,"scope":{"owner_id":"b"*32,"digest":"c"*64,
               "routes":{"proxy":{"publication_id":"pub"}}}}
        supervisor._lanes={prior["lease_id"]:{"lease":prior}}
        supervisor._ingress=mock.Mock(direct={})
        supervisor._verified_public_web_lease=mock.Mock(return_value=prior)
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.blocked=False
        owner._web_stage={"owned":True}
        owner.generation=mock.Mock(base=self.root.resolve())
        owner.contains=mock.Mock(return_value=True)
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        link={"predecessor_lease_id":prior["lease_id"],"predecessor_scope_digest":prior["scope"]["digest"]}
        def reserve(*args,**kwargs):
            proof=kwargs["owned_predecessor"]
            with self.assertRaises(ValueError):
                proof("d"*32,link)
            with self.assertRaises(ValueError):
                proof("b"*32,{**link,"predecessor_scope_digest":"0"*64})
            self.assertEqual(proof("b"*32,link),prior)
            return {},{"state":"NOT_ACTIVE"}
        with mock.patch.object(frontend,"plan_pending_web_ingress",return_value={}), \
                mock.patch.object(locks,"ExclusiveFileLock",return_value=nullcontext()), \
                mock.patch.object(frontend,"reserve_authenticated_web_relay_lease",side_effect=reserve) as call:
            kwargs=dict(verifier=verifier,private_ports=range(18000,18010),
                        transport_check=lambda:True,shared_frontend=owner)
            path="/v1/web-relay/session"
            body=json.dumps({"protocol_version":4}).encode()
            self.assertEqual(supervisor.handle_private_management("POST",path,{},body,**kwargs),
                             (200,{"state":"NOT_ACTIVE"}))
            supervisor._verified_public_web_lease.assert_called_once_with(
                supervisor._lanes[prior["lease_id"]],prior["scope"]["routes"]["proxy"])
            self.assertEqual(supervisor.handle_private_management("POST",path,{},b'{"protocol_version":3}',**kwargs)[0],409)
            with mock.patch.object(frontend,"_port_web_migrations",return_value={"p":{}}), \
                 mock.patch.object(frontend,"_port_web_cutover",return_value={"state":"LEGACY_FENCED"}):
                self.assertEqual(supervisor.handle_private_management("POST",path,{},body,**kwargs)[0],409)
            with mock.patch.object(frontend,"_port_finalization_holds",return_value={"p":{"state":"JOURNAL_CONFIRMED"}}):
                self.assertEqual(supervisor.handle_private_management("POST",path,{},body,**kwargs)[0],409)
                self.assertEqual(supervisor.handle_private_management("POST","/v1/web-relay/material",{},
                    b'{"protocol_version":2}',**kwargs)[0],409)
            owner.blocked=True
            self.assertEqual(supervisor.handle_private_management("POST",path,{},body,**kwargs)[0],409)
            call.assert_called_once()

    def test_replacement_material_requires_exact_published_control_and_serving_web(self):
        from unittest import mock
        from threading import RLock
        from copy import deepcopy
        import drlink_mcp_tls as tls
        owner_id="a"*32
        prior_id="b"*32
        candidate_id="c"*32
        digest="d"*64
        link={"predecessor_lease_id":prior_id,"predecessor_scope_digest":digest,
              "predecessor_attempt":{"attempt_id":"e"*32,"sequence":1},
              "attempt":{"attempt_id":"f"*32,"sequence":2}}
        route={"publication_id":"pub","relay_port":18001}
        prior={"lease_id":prior_id,"scope":{"owner_id":owner_id,"server_epoch":"epoch",
            "plan_digest":"4"*64,"digest":digest,"control_port":18002,"callback_port":18003,
            "inventory_port":18004,"routes":{"proxy":route}},"renew_until":100,
            "runtime_claim":{"claim":"old"},"expires_at":200,
            "material_receipt":{"control_review":{"lease_id":prior_id}}}
        candidate=deepcopy(prior)
        candidate.update(lease_id=candidate_id,replacement=link,runtime_claim={"claim":"new"})
        candidate["scope"].update(digest="1"*64,control_port=18006,callback_port=18007,
                                  inventory_port=18008,routes={"proxy":dict(route,relay_port=18005)})
        candidate["material_receipt"]["control_review"]={"lease_id":candidate_id,"replacement":link}
        response={"protocol_version":2,"replacement":link,"lease_id":candidate_id,
                  "owner_id":owner_id,"server_epoch":"epoch","scope_digest":"1"*64,
                  "expires_at":200,"token":"fixture-secret"}
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._lock=RLock()
        supervisor._installed_qualification_owner=mock.Mock()
        old_lane={"lease":prior}
        lane={"lease":candidate,"preparation_only":True,"fence":mock.Mock(),"peer":mock.Mock()}
        supervisor._lanes={prior_id:old_lane,candidate_id:lane}
        supervisor._authority_current=mock.Mock(side_effect=lambda x:x is old_lane)
        supervisor._control_authority_current=mock.Mock(return_value=True)
        supervisor._control_listener_current=mock.Mock(return_value=True)
        supervisor._verified_public_web_lease=mock.Mock(return_value=prior)
        supervisor._inventory=mock.Mock(return_value=[])
        supervisor.stop=mock.Mock()
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.blocked=False
        owner.sha256="2"*64
        owner.reviews=[prior["material_receipt"]["control_review"],candidate["material_receipt"]["control_review"]]
        supervisor.shared_control_reviews=mock.Mock(return_value=owner.reviews)
        raw=b"fixture frontend"
        path=self.root/"etc/drlink/frontend.conf"
        path.write_bytes(raw)
        peer=mock.Mock()
        review={"routes":[{"lease_id":prior_id}]}
        owner.generation=mock.Mock(base=self.root.resolve(),path=path,
                                    verified_web_peer=peer,verified_web_review=review)
        resources=mock.Mock(record_digest="3"*64,transferred=True)
        owner._web_stage={"peer":peer,"resources":resources}
        owner._web_successor=None
        owner.prepare_web_replacement=mock.Mock(return_value={"lease":candidate,"agent_response":response})
        owner.stage_web_control_successor=mock.Mock()
        owner.apply_staged_web_successor=mock.Mock(return_value={
            "state":"SCHEDULED","activation":"NOT_ACTIVE","config_sha256":owner.sha256})
        owner.recheck_web_ingress=mock.Mock(return_value={"config_sha256":owner.sha256})
        scheduler=mock.Mock(peer=peer,direct={})
        scheduler.owns_lease.side_effect=lambda lid:lid==prior_id
        scheduler.lease_admission_current.side_effect=lambda lid:lid==prior_id
        supervisor._ingress=scheduler
        record={"schema_version":3,"resource_phase":"ACTIVE","candidate":raw,
                "candidate_sha256":owner.sha256,"current_reviews":owner.reviews,
                "current_web_review":review,"resource_record":{"digest":resources.record_digest}}
        with mock.patch.object(tls,"_read_private_relay_frontend_journal",return_value=record):
            self.assertEqual(owner.publish_web_replacement_material(mock.Mock(),{},b"fixture"),response)
            self.assertEqual(owner.verified_web_replacement_ready(candidate),candidate)
            lane["fence"].online_control_current.return_value=False
            with self.assertRaisesRegex(ValueError,"readiness unconfirmed"):
                owner.verified_web_replacement_ready(candidate)
            lane["fence"].online_control_current.return_value=True
            lane["peer"].listening_ports_current.return_value=False
            with self.assertRaisesRegex(ValueError,"readiness unconfirmed"):
                owner.verified_web_replacement_ready(candidate)
            lane["peer"].listening_ports_current.return_value=True
            for field,bad in (("resource_phase","APPLYING"),("candidate_sha256","0"*64),
                              ("current_reviews",owner.reviews[:1]),("current_web_review",{})):
                saved=record[field]
                record[field]=bad
                with self.assertRaises(ValueError):
                    owner.publish_web_replacement_material(mock.Mock(),{},b"fixture")
                record[field]=saved
            scheduler.owns_lease.side_effect=lambda lid:True
            with self.assertRaises(ValueError):
                owner.publish_web_replacement_material(mock.Mock(),{},b"fixture")
            scheduler.owns_lease.side_effect=lambda lid:lid==prior_id
            owner.recheck_web_ingress.side_effect=ValueError("fixture-secret")
            with self.assertRaises(ValueError):
                owner.publish_web_replacement_material(mock.Mock(),{},b"fixture")
            owner.recheck_web_ingress.side_effect=None
            supervisor.stop.assert_not_called()
            # A failed *unpublished* stage is compensated locally without
            # stopping the still-serving child or publishing credentials.
            owner.reviews=owner.reviews[:1]
            owner.stage_web_control_successor.side_effect=ValueError("stage failed")
            with self.assertRaises(ValueError):
                owner.publish_web_replacement_material(mock.Mock(),{},b"fixture")
            supervisor.stop.assert_called_once_with(candidate_id)
            self.assertFalse(owner.blocked)

    def test_shared_relay_dispatch_withholds_credentials_on_frontend_failure(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock()
        supervisor._plane.root="/isolated-fixture"
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.blocked=False
        owner._web_stage=None
        owner.generation=mock.Mock(base=self.root.resolve())
        lease={"lease_id":"lease","scope":{"digest":"scope"}}
        issued={"lease":lease,"server_material":{},"agent_response":{"token":"fixture-secret"}}
        supervisor._lanes={"lease":{"lease":lease}}
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        ready={"lease_id":"lease","scope_digest":"scope","state":"PRIVATE_READY","activation":"NOT_ACTIVE"}
        def fail():
            owner.blocked=True
            raise ValueError("fixture-secret")
        with mock.patch.object(frontend,"issue_authenticated_web_relay_material",return_value=issued) as issue, \
             mock.patch.object(frontend,"retire_web_relay_lease",return_value=lease), \
             mock.patch.object(supervisor,"start",return_value=ready), \
             mock.patch.object(supervisor,"_authority_current",return_value=True), \
             mock.patch.object(owner,"refresh",side_effect=fail), \
             mock.patch.object(supervisor,"stop") as stop:
            kwargs=dict(verifier=verifier,private_ports=range(18000,18010),
                        transport_check=lambda:True,shared_frontend=owner)
            code,reply=supervisor.handle_private_management("POST","/v1/web-relay/material",{},b"{}",**kwargs)
            self.assertEqual(code,409)
            self.assertNotIn("fixture-secret",str(reply))
            self.assertTrue(issue.call_args.kwargs["shared_control"])
            stop.assert_called_once_with("lease")
            code,_=supervisor.handle_private_management("POST","/v1/web-relay/material",{},b"{}",**kwargs)
            self.assertEqual(code,409)
            issue.assert_called_once()

    def test_shared_relay_revoke_returns_durable_retirement_while_generation_drains(self):
        from unittest import mock
        from threading import RLock
        import frp_frontend as frontend
        import drlink_mgmt_sync as mgmt
        supervisor=object.__new__(self.plugin.PrivateWebRelaySupervisor)
        supervisor._plane=mock.Mock(root=str(self.root))
        supervisor._allocator=mock.Mock()
        supervisor._lock=RLock()
        supervisor._lanes={"lease":{}}
        owner=object.__new__(self.plugin.SharedRelayFrontendOwner)
        owner.supervisor=supervisor
        owner.blocked=False
        owner._web_stage={"owned":True}
        verifier=mgmt.AllocatorMgmtVerifier(supervisor._allocator)
        receipt={"lease_id":"lease","phase":"RETIRING","authority_current":False}
        with mock.patch.object(frontend,"authenticated_web_relay_lease_action",return_value=receipt), \
             mock.patch.object(owner,"reconcile_lifecycle",return_value={"state":"DRAINING"}) as reconcile, \
             mock.patch.object(owner,"refresh") as refresh, mock.patch.object(supervisor,"stop") as stop:
            code,reply=supervisor.handle_private_management("POST","/v1/web-relay/revoke",{},b"{}",
                verifier=verifier,private_ports=range(18000,18010),transport_check=lambda:True,
                shared_frontend=owner)
            self.assertEqual((code,reply),(200,receipt))
            reconcile.assert_called_once_with()
            refresh.assert_not_called()
            stop.assert_not_called()

    def test_healthz_503_when_policy_missing(self):
        from http.client import HTTPConnection
        from threading import Thread

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode())
            self.assertTrue(body.get("ok"))
            self.assertEqual(body.get("authority"), "sqlite")
            conn.close()

            db = self.root / "var" / "lib" / "drlink" / "drlink.db"
            db.unlink(missing_ok=True)
            self.cache.reload(force=True)
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 503)
            body = json.loads(resp.read().decode())
            self.assertFalse(body.get("ok"))
            conn.close()

            payload = {
                "op": "NewUserConn",
                "content": {
                    "proxy_name": self.RP.expected_proxy_name("alpha-host", self.mid, "ssh"),
                    "remote_addr": "198.51.100.9:12345",
                },
            }
            raw = json.dumps(payload).encode()
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request(
                "POST",
                "/access-auth?op=NewUserConn",
                body=raw,
                headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            out = json.loads(resp.read().decode())
            self.assertTrue(out.get("reject"))
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_concurrent_newuserconn_sqlite_isolation(self):
        """Parallel NewUserConn workers must not share one SQLite connection.

        The pre-fix plugin returned one cached ControlPlane from snapshot()
        and authorized after releasing the cache lock. Threaded workers then
        raised sqlite3.InterfaceError / IndexError and fail-closed rejects.
        """
        import io
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from threading import Thread

        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        allow_addr = "198.51.100.9:%s"
        deny_addr = "203.0.113.9:%s"

        def one(index):
            allowed = index % 2 == 0
            remote = (allow_addr if allowed else deny_addr) % (10000 + index)
            payload = {
                "op": "NewUserConn",
                "content": {"proxy_name": proxy, "remote_addr": remote},
            }
            raw = json.dumps(payload).encode()
            last = b"no response"
            for _attempt in range(2):
                conn = HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.request(
                        "POST",
                        "/access-auth?op=NewUserConn",
                        body=raw,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
                    )
                    resp = conn.getresponse()
                    body = resp.read()
                    return allowed, resp.status, body
                except Exception as exc:
                    last = repr(exc).encode()
                finally:
                    conn.close()
            return allowed, 0, last

        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                with ThreadPoolExecutor(max_workers=32) as pool:
                    results = list(pool.map(one, range(96)))
        finally:
            server.shutdown()
            server.server_close()

        log = stderr.getvalue()
        self.assertNotIn("InterfaceError", log)
        self.assertNotIn("bad parameter or other API misuse", log)
        self.assertNotIn("tuple index out of range", log)
        self.assertNotIn("NoneType", log)
        for allowed, status, body in results:
            self.assertEqual(status, 200, "%s\n%s" % (body, log))
            out = json.loads(body.decode())
            if allowed:
                self.assertFalse(out.get("reject"), out)
            else:
                self.assertTrue(out.get("reject"), out)
                reason = str(out.get("reject_reason") or "")
                self.assertNotIn("authorization unavailable", reason)
                self.assertNotIn("DB_UNAVAILABLE", reason)

    def test_production_access_server_busy_recovery_and_fd_bound(self):
        """The production server must reject overload, recover slots, and not leak FDs."""
        import io
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection

        self.assertIsNotNone(self.plugin.AccessServer)

        class FakePlane:
            def status(self):
                return {
                    "db_healthy": True,
                    "mismatch": False,
                    "clients": 1,
                    "services": 1,
                }

            def close(self):
                pass

        class BlockingCache:
            def __init__(self, expected):
                self.expected = expected
                self.gate = threading.Event()
                self.full = threading.Event()
                self.lock = threading.Lock()
                self.active = 0
                self.peak = 0

            def open_isolated(self):
                with self.lock:
                    self.active += 1
                    self.peak = max(self.peak, self.active)
                    if self.active == self.expected:
                        self.full.set()
                try:
                    if not self.gate.wait(5):
                        return None, "fixture timeout", {}
                    return FakePlane(), None, {}
                finally:
                    with self.lock:
                        self.active -= 1

        # Saturation semantics (503 fail-closed, slot recovery, FD bound) are
        # exercised at a small fixed bound. The production default is much larger
        # (F-008: connection bursts must not be rejected; see
        # test-access-plugin-burst-capacity.py), and saturating it here would
        # need ~1000 threads.
        saturation_bound = 32
        small_server_cls = type(
            "SmallAccessServer",
            (self.plugin.AccessServer,),
            {"max_concurrent": saturation_bound, "request_queue_size": saturation_bound * 2},
        )
        cache = BlockingCache(saturation_bound)
        handler = self.plugin.make_handler(cache, "/access-auth")
        server = small_server_cls(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def health():
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read().decode())
            finally:
                conn.close()

        fd_path = Path("/proc/self/fd")
        before_fds = len(list(fd_path.iterdir())) if fd_path.is_dir() else None
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                with ThreadPoolExecutor(max_workers=server.max_concurrent) as pool:
                    held = [pool.submit(health) for _ in range(server.max_concurrent)]
                    self.assertTrue(
                        cache.full.wait(3), "production handler slots did not fill"
                    )
                    busy_status, busy = health()
                    self.assertEqual(busy_status, 503)
                    self.assertTrue(busy.get("reject"), busy)
                    self.assertEqual(busy.get("reject_reason"), "server busy")
                    cache.gate.set()
                    self.assertEqual(
                        [f.result()[0] for f in held], [200] * server.max_concurrent
                    )
                recovered_status, recovered = health()
                self.assertEqual(recovered_status, 200)
                self.assertTrue(recovered.get("ok"), recovered)
        finally:
            cache.gate.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        after_fds = len(list(fd_path.iterdir())) if fd_path.is_dir() else None
        self.assertEqual(cache.peak, server.max_concurrent)
        if before_fds is not None and after_fds is not None:
            self.assertLessEqual(after_fds, before_fds + 1, (before_fds, after_fds))

    def test_native_callback_exact_framing_and_current_policy(self):
        import socket
        import threading
        from http.client import HTTPConnection
        from unittest import mock
        from drlink_mcp_runtime import open_native_listener_accept, open_native_framed_stream
        if open_native_listener_accept() is None or open_native_framed_stream() is None:
            self.skipTest("new native access transport unavailable")
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane
        mode_plane=ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane,"remote","whitelist",oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)
        cls=type("NativeAccessFixture",(self.plugin.AccessServer,),
                 {"max_concurrent":4,"request_timeout":.25})
        server=cls(("127.0.0.1",0),self.plugin.make_handler(self.cache,"/access-auth"))
        self.assertIsNotNone(server.native_accept)
        self.assertIsNotNone(server.native_framed_stream)
        self.assertEqual(server._ingress_pool.capacity,4)
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        thread.start()
        port=server.server_address[1]
        proxy=self.RP.expected_proxy_name("alpha-host",self.mid,"ssh")
        def callback(ip, body=None, headers=None):
            payload=json.dumps({"op":"NewUserConn","content":{"proxy_name":proxy,
                       "remote_addr":ip+":12345"}}).encode() if body is None else body
            c=HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                c.request("POST","/access-auth?op=NewUserConn",payload,headers or {})
                reply=c.getresponse()
                return reply.status,json.loads(reply.read())
            finally:
                c.close()
        try:
            # Real listener and canonical SQLite authority, not a mock verdict.
            with mock.patch.object(socket.socket,"accept",side_effect=AssertionError("Python accept forbidden")), \
                    mock.patch.object(server.native_framed_stream,"read",wraps=server.native_framed_stream.read) as read, \
                    mock.patch.object(server.native_framed_stream,"write",wraps=server.native_framed_stream.write) as write:
                self.assertEqual(callback("198.51.100.9"),(200,{"reject":False,"unchange":True}))
                self.assertTrue(callback("203.0.113.9")[1]["reject"])
                self.assertEqual(read.call_count,2)
                self.assertEqual(write.call_count,2)
                self.assertTrue(callback("198.51.100.9",b"{bad")[1]["reject"])
                # A complete valid JSON prefix with a longer declared length
                # must fail closed, never be evaluated as an allowed callback.
                valid=json.dumps({"op":"NewUserConn","content":{"proxy_name":proxy,
                            "remote_addr":"198.51.100.9:12345"}}).encode()
                self.assertTrue(callback("198.51.100.9",valid,
                                          {"Content-Length":str(len(valid)+1)})[1]["reject"])
                self.assertTrue(callback("198.51.100.9",valid,
                                          {"Transfer-Encoding":"chunked","Content-Length":str(len(valid))})[1]["reject"])
                # New committed policy must be observed on the next request.
                update=ControlPlane(str(self.root))
                try:
                    update.set_rule_enabled("remote","allow-office",False,confirm=True)
                finally:
                    update.close()
                self.assertTrue(callback("198.51.100.9")[1]["reject"])
                # Each real authorization, including the changed-policy
                # denial, retains its existing audit correlation. Malformed
                # framing never reaches authorization.
                log_path=self.plugin.ACL.conn_log_path(self.cache.cfg)
                self.assertTrue(log_path.is_relative_to(self.root))
                events=[json.loads(line) for line in log_path.read_text().splitlines()]
                self.assertEqual([e["decision"] for e in events],
                    [self.RP.DECISION_ALLOW,self.RP.DECISION_DENY,self.RP.DECISION_DENY])
                self.assertEqual([e["proxy_name"] for e in events],[proxy]*3)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_newuserconn_integrity_scan_count(self):
        """Quantify the current full integrity-scan cost per NewUserConn request."""
        import io
        import threading
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from unittest import mock

        import drlink_control_plane as control_plane
        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")
        server = self.plugin.AccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        raw = json.dumps({
            "op": "NewUserConn",
            "content": {"proxy_name": proxy, "remote_addr": "198.51.100.9:12345"},
        }).encode()
        original = control_plane.decision_integrity_check
        calls = []
        self.assertIsNone(
            self.cache._inner.plane,
            "production NewUserConn cache must not retain a long-lived SQLite connection",
        )
        force_integrity_failure = [False]

        def counted(conn):
            calls.append(id(conn))
            if force_integrity_failure[0]:
                raise RuntimeError("simulated integrity failure")
            return original(conn)

        try:
            with redirect_stderr(io.StringIO()):
                with mock.patch.object(control_plane, "decision_integrity_check", side_effect=counted):
                    for _ in range(6):
                        conn = HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request(
                                "POST",
                                "/access-auth?op=NewUserConn",
                                body=raw,
                                headers={
                                    "Content-Type": "application/json",
                                    "Content-Length": str(len(raw)),
                                },
                            )
                            resp = conn.getresponse()
                            body = json.loads(resp.read().decode())
                            self.assertEqual(resp.status, 200)
                            self.assertFalse(body.get("reject"), body)
                        finally:
                            conn.close()
                    successful_calls = len(calls)
                    force_integrity_failure[0] = True
                    conn = HTTPConnection("127.0.0.1", port, timeout=5)
                    try:
                        conn.request(
                            "POST",
                            "/access-auth?op=NewUserConn",
                            body=raw,
                            headers={
                                "Content-Type": "application/json",
                                "Content-Length": str(len(raw)),
                            },
                        )
                        resp = conn.getresponse()
                        denied = json.loads(resp.read().decode())
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(denied.get("reject"), denied)
                        self.assertEqual(denied.get("reject_reason"), self.RP.REASON_DB_UNAVAILABLE)
                    finally:
                        conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

        self.assertEqual(successful_calls, 6, "expected one integrity scan per successful request")
        self.assertEqual(len(calls), 7, "failed integrity scan must also fail closed per request")
        self.assertIsNone(
            self.cache._inner.plane,
            "request authorization must not recreate a long-lived cached SQLite connection",
        )

    def test_newuserconn_isolated_plane_readers_are_bounded_and_parallel(self):
        """Request-private read-only policy connections must not serialize NewUserConn."""
        import io
        import os
        import threading
        import time
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import redirect_stderr
        from http.client import HTTPConnection
        from unittest import mock

        import drlink_v24 as v24
        from drlink_control_plane import ControlPlane

        mode_plane = ControlPlane(str(self.root))
        try:
            v24.ensure_policy_mode(mode_plane, "remote", "whitelist", oneshot=True)
        finally:
            mode_plane.close()
        self.cache.reload(force=True)

        handler = self.plugin.make_handler(self.cache, "/access-auth")

        class SixteenSlotAccessServer(self.plugin.AccessServer):
            max_concurrent = 16

        server = SixteenSlotAccessServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = self.RP.expected_proxy_name("alpha-host", self.mid, "ssh")
        original = self.plugin.RP.authorize_remote
        lock = threading.Lock()
        active = 0
        peak = 0
        db_path = str(self.RP.db_path(str(self.root)))

        def db_fds():
            count = 0
            fd_root = Path("/proc/self/fd")
            if not fd_root.is_dir():
                return None
            for item in fd_root.iterdir():
                try:
                    if os.readlink(str(item)) == db_path:
                        count += 1
                except OSError:
                    pass
            return count

        def observed(*args, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(0.05)
                return original(*args, **kwargs)
            finally:
                with lock:
                    active -= 1

        def one(index):
            raw = json.dumps({
                "op": "NewUserConn",
                "content": {
                    "proxy_name": proxy,
                    "remote_addr": "198.51.100.9:%d" % (12000 + index),
                },
            }).encode()
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(
                    "POST",
                    "/access-auth?op=NewUserConn",
                    body=raw,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
                )
                resp = conn.getresponse()
                body = json.loads(resp.read().decode())
                return resp.status, body
            finally:
                conn.close()

        before_fds = db_fds()
        started = time.monotonic()
        try:
            with redirect_stderr(io.StringIO()):
                with mock.patch.object(self.plugin.RP, "authorize_remote", side_effect=observed):
                    with ThreadPoolExecutor(max_workers=16) as pool:
                        results = list(pool.map(one, range(16)))
            request_elapsed = time.monotonic() - started
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
        after_fds = db_fds()

        self.assertEqual(peak, self.plugin.ACCESS_DB_MAX_CONCURRENT, peak)
        # This measures implementation parallelism, not a product latency SLO.
        self.assertGreaterEqual(request_elapsed, 0.09, request_elapsed)
        self.assertLess(request_elapsed, 0.80, request_elapsed)
        if before_fds is not None and after_fds is not None:
            self.assertLessEqual(after_fds, before_fds + 1, (before_fds, after_fds))
        for status, body in results:
            self.assertEqual(status, 200, body)
            self.assertFalse(body.get("reject"), body)



class AccessTtlBoundsTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def test_max_ttl_is_accepted(self):
        exp = ACL.parse_ttl("%dd" % ACL.TTL_MAX_DAYS, now=self.now)
        self.assertEqual(exp, self.now + timedelta(days=ACL.TTL_MAX_DAYS))

    def test_ttl_above_max_is_rejected(self):
        for value in ("3651d", "87601h", "5256001m", "315360001s"):
            with self.assertRaises(ACL.AccessError) as ctx:
                ACL.parse_ttl(value, now=self.now)
            self.assertIn("3650d", str(ctx.exception))

    def test_giant_ttl_raises_access_error_not_overflow(self):
        for value in ("99999999999999d", "9" * 40 + "h", "9" * 6000 + "s"):
            with self.assertRaises(ACL.AccessError):
                ACL.parse_ttl(value, now=self.now)

    def test_ttl_near_datetime_limit_is_bounded(self):
        # A base close to datetime.max must still fail closed with AccessError.
        near_max = datetime(9999, 12, 30, tzinfo=timezone.utc)
        with self.assertRaises(ACL.AccessError):
            ACL.parse_ttl("30d", now=near_max)

    def test_ttl_zero_and_malformed_still_rejected(self):
        for value in ("0s", "-1d", "", "4x", "d", "1.5h"):
            with self.assertRaises(ACL.AccessError):
                ACL.parse_ttl(value, now=self.now)

    def test_add_source_rejects_oversized_ttl(self):
        state = ACL.empty_access_state()
        lid, _ = ACL.create_access_list(state, "Bounded")
        with self.assertRaises(ACL.AccessError):
            ACL.add_source_entry(state, lid, "forever", "198.51.100.7", ttl="99999999999999d")
        self.assertEqual(state["access_lists"][lid]["entries"], [])


class AccessDescriptionValidationTests(unittest.TestCase):
    def setUp(self):
        self.state = ACL.empty_access_state()

    def test_description_is_trimmed_and_kept(self):
        _lid, record = ACL.create_access_list(self.state, "Office", "  Corp ranges  ")
        self.assertEqual(record["description"], "Corp ranges")

    def test_description_max_length(self):
        ok = "a" * ACL.DESCRIPTION_MAX_LEN
        _lid, record = ACL.create_access_list(self.state, "Long", ok)
        self.assertEqual(len(record["description"]), ACL.DESCRIPTION_MAX_LEN)
        with self.assertRaises(ACL.AccessError):
            ACL.create_access_list(self.state, "TooLong", "a" * (ACL.DESCRIPTION_MAX_LEN + 1))

    def test_create_rejects_control_and_escape_sequences(self):
        bad = (
            "line\nbreak",
            "carriage\rreturn",
            "null\x00byte",
            "bell\x07",
            "tab\tstop",
            "ansi\x1b[31mred\x1b[0m",
            "c1\x9bcsi",
            "del\x7f",
        )
        for value in bad:
            with self.assertRaises(ACL.AccessError):
                ACL.create_access_list(self.state, "Bad", value)
        self.assertEqual(self.state["access_lists"], {})

    def test_update_rejects_control_characters_and_keeps_previous_value(self):
        lid, _ = ACL.create_access_list(self.state, "Office", "clean")
        with self.assertRaises(ACL.AccessError):
            ACL.update_access_list_info(self.state, lid, description="evil\x1b[2J")
        self.assertEqual(self.state["access_lists"][lid]["description"], "clean")
        self.assertEqual(self.state["access_lists"][lid]["name"], "Office")

    def test_rejected_description_does_not_apply_rename(self):
        lid, _ = ACL.create_access_list(self.state, "Office", "clean")
        with self.assertRaises(ACL.AccessError):
            ACL.update_access_list_info(
                self.state, lid, name="Renamed", description="bad\x1b[0m"
            )
        self.assertEqual(self.state["access_lists"][lid]["name"], "Office")

    def test_validate_access_state_rejects_hostile_description(self):
        lid, _ = ACL.create_access_list(self.state, "Office", "clean")
        ACL.validate_access_state(self.state)
        self.state["access_lists"][lid]["description"] = "spoof\r\nACCESS ALLOW"
        with self.assertRaises(ACL.AccessError):
            ACL.validate_access_state(self.state)

    def test_validate_access_state_rejects_oversized_description(self):
        lid, _ = ACL.create_access_list(self.state, "Office")
        self.state["access_lists"][lid]["description"] = "a" * (ACL.DESCRIPTION_MAX_LEN + 1)
        with self.assertRaises(ACL.AccessError):
            ACL.validate_access_state(self.state)

    def test_non_string_description_rejected(self):
        with self.assertRaises(ACL.AccessError):
            ACL.create_access_list(self.state, "Office", {"nested": "object"})


class AccessAuditFieldsTests(unittest.TestCase):
    def test_event_names_cover_documented_mutations(self):
        self.assertEqual(
            set(ACL.ACCESS_AUDIT_EVENTS),
            {
                "access.list.created",
                "access.list.updated",
                "access.list.deleted",
                "access.source.added",
                "access.source.updated",
                "access.source.removed",
                "access.service.assigned",
                "access.service.public",
            },
        )

    def test_unknown_event_is_rejected(self):
        with self.assertRaises(ACL.AccessError):
            ACL.access_audit_fields("access.list.exfiltrated", list_id="acl_1")

    def test_allowed_fields_pass_through(self):
        payload = ACL.access_audit_fields(
            ACL.AUDIT_SOURCE_ADDED,
            list_id="acl_abc",
            list_name="Office",
            entry_id="ace_def",
            entry_name="hq",
            cidr="203.0.113.0/24",
            details={"expires_at": "2026-01-01T00:00:00Z"},
        )
        self.assertEqual(
            payload,
            {
                "list_id": "acl_abc",
                "list_name": "Office",
                "entry_id": "ace_def",
                "entry_name": "hq",
                "cidr": "203.0.113.0/24",
                "details": {"expires_at": "2026-01-01T00:00:00Z"},
            },
        )

    def test_description_and_secret_fields_are_dropped(self):
        payload = ACL.access_audit_fields(
            ACL.AUDIT_LIST_CREATED,
            list_id="acl_abc",
            list_name="Office",
            description="bt1.deadbeef.0123456789abcdef",
            ticket="bt1.deadbeef.0123456789abcdef",
            server_token="s3cr3t",
            details={
                "description": "bt1.deadbeef.0123456789abcdef",
                "enrollment_code": "zt1.AAAAAAAAAAAAAAAAAA",
                "description_length": 12,
            },
        )
        self.assertEqual(
            payload,
            {
                "list_id": "acl_abc",
                "list_name": "Office",
                "details": {"description_length": 12},
            },
        )
        self.assertNotIn("bt1.", json.dumps(payload))

    def test_none_values_and_empty_details_are_omitted(self):
        payload = ACL.access_audit_fields(
            ACL.AUDIT_SERVICE_PUBLIC,
            client_id="machine-aaa",
            service_id="ssh",
            public_port=None,
            details={"previous_mode": None},
        )
        self.assertEqual(payload, {"client_id": "machine-aaa", "service_id": "ssh"})

    def test_audit_payload_survives_redaction_unchanged(self):
        audit_spec = importlib.util.spec_from_file_location(
            "frp_audit_for_access_test", str(ROOT / "lib" / "frp_audit.py")
        )
        audit_mod = importlib.util.module_from_spec(audit_spec)
        audit_spec.loader.exec_module(audit_mod)
        payload = ACL.access_audit_fields(
            ACL.AUDIT_SERVICE_ASSIGNED,
            client_id="machine-aaa",
            service_id="ssh",
            list_id="acl_abc",
            list_name="Office",
            public_port=6001,
            access_mode=ACL.MODE_ALLOWLIST,
            details={"previous_mode": ACL.MODE_PUBLIC},
        )
        self.assertEqual(audit_mod._redact(payload), payload)


if __name__ == "__main__":
    unittest.main()
