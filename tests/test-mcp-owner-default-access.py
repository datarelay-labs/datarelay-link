#!/usr/bin/env python3
"""Verified OAuth identities remain denied until a separate access rule is applied."""
from __future__ import annotations
import base64
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane
import product_fixtures  # noqa: E402,F401
import drlink_v24 as v24
import drlink_runtime_policy as rp

REDIRECT = "http://127.0.0.1/callback"
RESOURCE = "https://mcp.example.test/mcp"
ALL_CAPABILITIES = (
    ("list_hosts", None), ("get_host", None), ("get_system_info", None),
    ("list_processes", None), ("exec", "id -un"), ("read_file", "/tmp/foo"),
    ("write_file", "/tmp/foo"), ("delete_file", "/tmp/foo"),
    ("upload_file", "/tmp/foo"), ("download_file", "/tmp/foo"),
)


class OAuthAuthenticationSeparation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-mcp-owner-")
        self.addCleanup(self.tmp.cleanup)
        self.previous = {key: os.environ.get(key) for key in (
            "DRLINK_SKIP_ACTIVATION", "DRLINK_CONFIRM", "DRLINK_TEST_ROOT",
            "FRP_DEPLOY_TEST_ROOT",
        )}
        self.addCleanup(self.restore_env)
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_TEST_ROOT"] = self.tmp.name
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp.name
        p = Path(self.tmp.name, "etc/drlink")
        p.mkdir(parents=True)
        (p / "config.json").write_text('{"role":"server"}\n')
        self.plane = ControlPlane(self.tmp.name)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(
            "a" * 32, label="First Test Agent", hostname="agent-01",
            connected=True,
        )

    def restore_env(self):
        for key, value in self.previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def make_pending(self, label):
        reg = self.plane.register_oauth_client({
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "client_name": label,
        })
        verifier = "X" * 43
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()
        ).decode().rstrip("=")
        pending = self.plane.create_oauth_pending(
            client_id=reg["client_id"], redirect_uri=REDIRECT,
            code_challenge=challenge, resource=RESOURCE, state=label,
        )
        return reg["client_id"], verifier, pending["id"]

    def approve_and_exchange(self, identity, label):
        client_id, verifier, pending_id = self.make_pending(label)
        self.assertIsNone(self.plane.conn.execute(
            "SELECT value FROM system_meta WHERE key=?",
            (v24.MCP_OWNER_PRINCIPAL_META,),
        ).fetchone())
        approval = self.plane.approve_oauth_pending(
            pending_id, identity, retain_for_browser=True
        )
        self.assertEqual(
            self.plane.get_principal(identity)["credential_status"], "pending")
        self.assertEqual(
            self.plane.conn.execute(
                "SELECT COUNT(*) FROM ai_policy_rules"
            ).fetchone()[0], 0,
        )
        continuation = self.plane.complete_oauth_pending_browser(
            approval["completion_token"]
        )
        self.assertIsNone(self.plane.exchange_authorization_code(
            code=continuation["code"], verifier="wrong",
            redirect_uri=REDIRECT, resource=RESOURCE, client_id=client_id,
        ))
        self.assertIsNone(self.plane.conn.execute(
            "SELECT value FROM system_meta WHERE key=?",
            (v24.MCP_OWNER_PRINCIPAL_META,),
        ).fetchone())
        issued = self.plane.exchange_authorization_code(
            code=continuation["code"], verifier=verifier,
            redirect_uri=REDIRECT, resource=RESOURCE, client_id=client_id,
        )
        self.assertTrue(issued and issued["access_token"].startswith("drauth_"))
        self.assertEqual(
            self.plane.get_principal(identity)["credential_status"], "verified")
        return issued

    def check_caps(self, identity, host, expectation):
        for cap, operand in ALL_CAPABILITIES:
            with self.subTest(identity=identity, host=host, capability=cap):
                decision = v24.authorize_ai_capability_v24(
                    self.plane, identity=identity, destination=host,
                    capability=cap, operand=operand,
                )
                self.assertEqual(decision["action"], expectation, decision)

    def assert_no_implicit_policy(self):
        self.assertIsNone(v24.get_access_policy(self.plane, "ai")["mode"])
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0], 0)
        self.assertIsNone(self.plane.conn.execute(
            "SELECT value FROM system_meta WHERE key=?", (v24.MCP_OWNER_PRINCIPAL_META,)
        ).fetchone())

    def _shared_request(self, cid, label):
        import secrets
        verifier = secrets.token_urlsafe(48)
        return verifier, self.plane.create_oauth_pending(
            client_id=cid, redirect_uri=REDIRECT,
            code_challenge=self.plane._pkce_s256(verifier), resource=RESOURCE, state=label,
        )

    def _shared_exchange(self, cid, name, verifier, pending):
        self.assertTrue(pending["unbound"])
        from drlink_control_plane import ControlPlaneError
        with self.assertRaisesRegex(ControlPlaneError, "requires an AI Identity"):
            self.plane.approve_oauth_pending(pending["id"])
        self.plane.approve_oauth_pending(pending["id"], name)
        with self.assertRaisesRegex(ControlPlaneError, "different AI Identity"):
            self.plane.approve_oauth_pending(pending["id"], "not-the-approved-identity")
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        params = dict(code=code, verifier=verifier, redirect_uri=REDIRECT,
                      resource=RESOURCE, client_id=cid)
        for key, wrong in (("verifier", "Z" * 43), ("resource", RESOURCE + "/other"),
                           ("redirect_uri", REDIRECT + "/other"), ("client_id", "other")):
            self.assertIsNone(self.plane.exchange_authorization_code(**dict(params, **{key: wrong})))
        issued = self.plane.exchange_authorization_code(**params)
        self.assertIsNotNone(issued)
        self.assertIsNone(self.plane.exchange_authorization_code(**params))
        self.assertEqual(self.plane.authenticate_oauth_token(issued["access_token"], RESOURCE)["name"], name)
        return issued

    def test_shared_dynamic_app_independent_identity_lifecycle(self):
        for kind in ("dcr", "cimd"):
            with self.subTest(kind=kind):
                if kind == "dcr":
                    cid = self.plane.register_oauth_client({"redirect_uris": [REDIRECT]})["client_id"]
                else:
                    cid = "https://example.com/oauth/client.json"
                    self.plane.resolve_oauth_authorize_client(cid, REDIRECT, _cimd_doc={
                        "client_id": cid, "redirect_uris": [REDIRECT], "scope": "drlink.ai offline_access"})
                first, second = kind + "-first", kind + "-second"
                va, pa = self._shared_request(cid, first)
                a = self._shared_exchange(cid, first, va, pa)
                # Old releases stored this app-to-principal alias. Emulate an
                # upgrade without changing the pre-existing grant or token.
                self.assertIsNone(self.plane._lookup_oauth_client(cid))
                row = self.plane.get_principal(first)
                self.plane.conn.execute(
                    "INSERT OR REPLACE INTO ai_oauth_clients(client_id, principal_id, redirect_uris, scope, created_at) "
                    "VALUES (?, ?, ?, ?, ?)", (cid, row["id"], REDIRECT, "drlink.ai offline_access", row["created_at"]))
                vb, pb = self._shared_request(cid, second)
                vr, pr = self._shared_request(cid, first + "-reconnect")
                b = self._shared_exchange(cid, second, vb, pb)
                a2 = self._shared_exchange(cid, first, vr, pr)
                self.check_caps(first, "First Test Agent", "DENY")
                self.check_caps(second, "First Test Agent", "DENY")
                self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0], 0)
                v24.set_permission_object(self.plane, kind+"-read", permissions=["host-info"], oneshot=True)
                v24.set_ai_access_rule(self.plane, kind+"-rule", source=first,
                    destination="First Test Agent", permission=kind+"-read", enabled=True, oneshot=True)
                for token, expected in ((a2["access_token"], "ALLOW"), (b["access_token"], "DENY")):
                    identity = self.plane.authenticate_oauth_token(token, RESOURCE)["name"]
                    verdict = v24.authorize_ai_capability_v24(self.plane, identity=identity,
                        destination="First Test Agent", capability="get_system_info")
                    self.assertEqual(verdict["action"], expected)
                v24.unset_ai_access_rule(self.plane, kind+"-rule", confirm=True)
                self.assertEqual(self.plane.authenticate_oauth_token(a["access_token"], RESOURCE)["name"], first)
                self.assertEqual(self.plane.authenticate_oauth_token(b["access_token"], RESOURCE)["name"], second)
                b2 = self.plane.exchange_refresh_token(refresh_token=b["refresh_token"], client_id=cid, resource=RESOURCE)
                self.assertEqual(self.plane.authenticate_oauth_token(b2["access_token"], RESOURCE)["name"], second)
                self.assertIsNone(self.plane.exchange_refresh_token(refresh_token=b["refresh_token"], client_id=cid, resource=RESOURCE))
                self.assertEqual(self.plane.authenticate_oauth_token(a2["access_token"], RESOURCE)["name"], first)
                self.assertTrue(self.plane.revoke_oauth_credential(a2["access_token"]))
                self.assertIsNone(self.plane.authenticate_oauth_token(a2["access_token"], RESOURCE))
                self.assertIsNone(self.plane.exchange_refresh_token(refresh_token=a2["refresh_token"], client_id=cid, resource=RESOURCE))
                # The other installation of the same person signed in by itself: it goes on until the identity ends.
                self.assertEqual(self.plane.authenticate_oauth_token(a["access_token"], RESOURCE)["name"], first)
                self.assertEqual(self.plane.authenticate_oauth_token(b2["access_token"], RESOURCE)["name"], second)
                self.plane.unset_ai_principal(first, confirm=True)
                self.assertIsNone(self.plane.authenticate_oauth_token(a["access_token"], RESOURCE))
                self.assertIsNone(self.plane.exchange_refresh_token(refresh_token=a["refresh_token"], client_id=cid, resource=RESOURCE))
                self.assertEqual(self.plane.authenticate_oauth_token(b2["access_token"], RESOURCE)["name"], second)
                self.assertIsNotNone(self.plane._lookup_dcr_client(cid))
                v3, p3 = self._shared_request(cid, second + "-again")
                self._shared_exchange(cid, second, v3, p3)
                self.plane.unset_ai_principal(second, confirm=True)

    def test_existing_named_static_client_case_is_preserved(self):
        self.plane.set_ai_principal("Named-Client", enabled=True)
        self.plane.conn.execute(
            "INSERT INTO ai_oauth_clients(client_id, principal_id, redirect_uris, created_at) "
            "VALUES ('named-client', ?, ?, '2026-12-01T00:00:00Z')",
            (self.plane.get_principal("Named-Client")["id"], REDIRECT))
        self.plane.conn.execute(
            "UPDATE ai_principals SET auth_mode='oauth',credential_status='pending' WHERE name='Named-Client'")
        verifier, pending = self._shared_request("named-client", "static")
        self.assertFalse(pending["unbound"])
        self.assertEqual(pending["principal"], "Named-Client")
        self.assertFalse(self.plane.is_legacy_oauth_binding("named-client", "Named-Client"))
        self.plane.approve_oauth_pending(pending["id"], "Named-Client")
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        self.assertIsNotNone(self.plane.exchange_authorization_code(
            code=code, verifier=verifier, redirect_uri=REDIRECT,
            resource=RESOURCE, client_id="named-client"))

    def test_legacy_pending_is_not_reassigned_or_approved(self):
        from drlink_control_plane import ControlPlaneError
        cid = self.plane.register_oauth_client({"redirect_uris": [REDIRECT]})["client_id"]
        v, p = self._shared_request(cid, "old")
        self._shared_exchange(cid, "original", v, p)
        _, legacy = self._shared_request(cid, "stale")
        original = self.plane.get_principal("original")
        # Reproduce only the old persisted pending state, never modify live DB.
        self.plane.conn.execute("UPDATE ai_oauth_pending SET principal_id=? WHERE id=?",
                                (original["id"], legacy["id"]))
        with self.assertRaisesRegex(ControlPlaneError, "start a new OAuth request"):
            self.plane.approve_oauth_pending(legacy["id"], "original")
        with self.assertRaisesRegex(ControlPlaneError, "different AI Identity"):
            self.plane.approve_oauth_pending(legacy["id"], "someone-else")
        self.assertEqual(self.plane.complete_oauth_pending_browser(legacy["completion_token"])["status"], "pending")
        self.assertIsNone(self.plane.get_principal("someone-else"))
        v2, p2 = self._shared_request(cid, "fresh")
        self._shared_exchange(cid, "someone-else", v2, p2)

    def test_first_and_second_verified_identity_are_denied_without_rule(self):
        self.approve_and_exchange("chatgpt", "first")
        self.assert_no_implicit_policy()
        self.check_caps("chatgpt", "First Test Agent", "DENY")
        self.approve_and_exchange("claude", "second")
        self.assert_no_implicit_policy()
        self.check_caps("claude", "First Test Agent", "DENY")

    def test_new_enrollment_does_not_implicitly_authorize_verified_identity(self):
        self.approve_and_exchange("chatgpt", "first")
        rp.sync_enrolled_client(self.plane, client_id="b" * 32, hostname="agent-02",
                                label="Second Test Agent", services={})
        self.assert_no_implicit_policy()
        self.check_caps("chatgpt", "Second Test Agent", "DENY")

    def test_explicit_dynamic_scope_is_live_trusted_inventory_not_wildcard(self):
        self.approve_and_exchange("chatgpt", "first")
        self.approve_and_exchange("claude", "second")
        v24.set_permission_object(self.plane, "read-profile", permissions=["host-info", "file-read"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "dynamic", source="chatgpt",
                               destination=v24.TRUSTED_MANAGED_HOSTS_TARGET,
                               permission="read-profile", paths=["/tmp/**"], enabled=True, oneshot=True)
        def decision(identity, target, capability="get_system_info", operand=None):
            return v24.authorize_ai_capability_v24(self.plane, identity=identity,
                       destination=target, capability=capability, operand=operand)["action"]
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        self.assertEqual(decision("claude", "First Test Agent"), "DENY")
        self.assertEqual(decision("chatgpt", "First Test Agent", "read_file", "/tmp/foo"), "ALLOW")
        self.assertEqual(decision("chatgpt", "First Test Agent", "read_file", "/etc/foo"), "DENY")
        for target in ("server:self", "managed-hosts:trusted", "missing"):
            self.assertEqual(decision("chatgpt", target), "DENY")
        self.assertEqual(decision("chatgpt", "First Test Agent", "exec", "id"), "DENY")
        v24.set_network_object(self.plane, "arbitrary-ip", type="ip", value="192.0.2.1", oneshot=True)
        self.assertEqual(decision("chatgpt", "arbitrary-ip"), "DENY")
        rp.sync_enrolled_client(self.plane, client_id="b" * 32, hostname="agent-02",
                                label="Second Test Agent", services={})
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "ALLOW")
        self.assertEqual(decision("claude", "Second Test Agent"), "DENY")
        self.plane.conn.execute("UPDATE clients SET trust_status='revoked' WHERE id=?", ("b" * 32,))
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        self.plane.conn.execute("UPDATE clients SET trust_status='trusted' WHERE id=?", ("b" * 32,))
        self.plane.conn.execute("UPDATE clients SET status='retired' WHERE id=?", ("b" * 32,))
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        self.plane.conn.execute("UPDATE clients SET status='disconnected' WHERE id=?", ("b" * 32,))
        self.plane.conn.execute("UPDATE objects SET status='inactive' WHERE name='Second Test Agent'")
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        self.assertEqual(v24.test_ai_access_v24(self.plane, identity="chatgpt", destination="First Test Agent", permission="host-info")["result"], "ALLOW")
        from drlink_v24_bundle import export_configuration_v24, prepare_v24_plan
        doc = export_configuration_v24(self.plane)
        self.assertIn("managed-hosts:trusted", doc)
        plan = prepare_v24_plan(self.plane, doc)
        from drlink_v24_bundle import apply_v24_plan
        apply_v24_plan(self.plane, plan)
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        self.assertIsNone(self.plane.conn.execute("SELECT value FROM system_meta WHERE key=?", (v24.MCP_OWNER_PRINCIPAL_META,)).fetchone())

    def test_ai_access_wizard_only_offers_managed_host_destinations(self):
        from drlink_v24_wizard import ScriptedIO, set_wizard_io
        from drlink_control_cli import dispatch
        self.approve_and_exchange("chatgpt", "first")
        target, generated = v24.ensure_enrolled_destination_object(self.plane, "192.0.2.90")
        v24.set_network_object(self.plane, "ordinary-network", type="cidr", value="192.0.2.0/24", oneshot=True)
        v24.set_network_group(self.plane, "routed-only", members=[generated, "ordinary-network"], oneshot=True)
        v24.set_network_group(self.plane, "managed-network-group", members=["First Test Agent"], oneshot=True)
        before = self.plane.current_revision()
        self.addCleanup(set_wizard_io, None)
        scripted = ScriptedIO(["chatgpt", "Individual Managed Host", "0", "Network Group with Managed Hosts (existing policy object)"])
        set_wizard_io(scripted)
        self.assertEqual(dispatch(["set", "ai-access", "test-rule"], root=self.tmp, plane=self.plane), 0)
        output = "".join(scripted.out)
        self.assertIn("First Test Agent", output)
        self.assertIn("managed-network-group", output)
        self.assertIn("This DRLink Server (MCP Server)", output)
        self.assertIn("All Trusted Managed Hosts", output)
        self.assertNotIn(generated, output)
        self.assertNotIn("ordinary-network", output)
        self.assertNotIn("routed-only", output)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(self.plane._object_values(self.plane.get_object(generated)["id"]), [target])

    def test_dynamic_scope_requires_explicit_wizard_confirmation(self):
        from drlink_v24_wizard import ScriptedIO, set_wizard_io
        from drlink_control_cli import dispatch
        self.approve_and_exchange("chatgpt", "first")
        before = self.plane.current_revision()
        self.addCleanup(set_wizard_io, None)
        set_wizard_io(ScriptedIO(["chatgpt", "managed-hosts:trusted", "Read Only", "Permanent", "3"]))
        self.assertEqual(dispatch(["set", "ai-access", "dynamic"], root=self.tmp, plane=self.plane), 0)
        self.assertEqual(self.plane.current_revision(), before)
        self.assert_no_implicit_policy()
        scripted = ScriptedIO(["chatgpt", "managed-hosts:trusted", "Read Only", "Permanent", "1"])
        set_wizard_io(scripted)
        self.assertEqual(dispatch(["set", "ai-access", "dynamic"], root=self.tmp, plane=self.plane), 0)
        self.assertIn("Every current trusted Managed Host and each one enrolled later. Not this Server.", "".join(scripted.out))
        self.assertEqual(v24.evaluate_ai_access_v24(self.plane, identity="chatgpt", destination="First Test Agent", permission="host-info")["result"], "ALLOW")
        self.assertEqual(v24.evaluate_ai_access_v24(self.plane, identity="chatgpt", destination="server:self", permission="host-info")["result"], "DENY")

    def test_managed_host_group_uses_actual_registry_and_immutable_id(self):
        import json
        from drlink_v24_bundle import export_configuration_v24, prepare_v24_plan, apply_v24_plan
        self.approve_and_exchange("chatgpt", "first")
        self.approve_and_exchange("claude", "second")
        rp.sync_enrolled_client(self.plane, client_id="b" * 32, hostname="agent-02",
                                label="Second Test Agent", services={})
        root = Path(self.tmp.name)
        registry = root / "var/lib/drlink/runtime/client-inventory.json"
        registry.parent.mkdir(parents=True, exist_ok=True)
        (root / "etc/drlink/config.json").write_text(json.dumps({
            "role": "server", "registry_file": "/var/lib/drlink/runtime/client-inventory.json"}))
        gid = "grp_12345678"
        inventory = {"schema_version": 2, "groups": {gid: {"name": "developers"}},
                     "clients": {"a"*32: {"group_ids": [gid]}, "b"*32: {}}}
        def save():
            registry.write_text(json.dumps(inventory))
        save()
        v24.set_permission_object(self.plane, "group-read", permissions=["host-info", "file-read"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "group-rule", source="chatgpt",
            destination="managed-host-group:developers", permission="group-read",
            paths=["/tmp/**"], enabled=True, oneshot=True)
        def decision(identity, target, cap="get_system_info", operand=None):
            return v24.authorize_ai_capability_v24(self.plane, identity=identity,
                       destination=target, capability=cap, operand=operand)["action"]
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        self.assertEqual(decision("claude", "First Test Agent"), "DENY")
        self.assertEqual(decision("chatgpt", "server:self"), "DENY")
        self.assertEqual(decision("chatgpt", "managed-host-group:developers"), "DENY")
        self.assertEqual(decision("chatgpt", "First Test Agent", "read_file", "/etc/x"), "DENY")
        self.assertEqual(decision("chatgpt", "First Test Agent", "read_file", "/tmp/x"), "ALLOW")
        inventory["clients"]["b"*32]["group_ids"] = [gid]; save()
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "ALLOW")
        self.plane.conn.execute("UPDATE clients SET trust_status='revoked' WHERE id=?", ("b"*32,))
        self.assertEqual(decision("chatgpt", "Second Test Agent"), "DENY")
        inventory["groups"][gid]["name"] = "renamed"; save()
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        doc = export_configuration_v24(self.plane)
        self.assertIn("managed-host-group:" + gid, doc)
        apply_v24_plan(self.plane, prepare_v24_plan(self.plane, doc))
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        from drlink_v24_wizard import ScriptedIO, set_wizard_io
        from drlink_control_cli import dispatch
        self.addCleanup(set_wizard_io, None)
        before = self.plane.current_revision()
        set_wizard_io(ScriptedIO(["claude", "Managed Host Group", "renamed", "custom", "group-read", "3"]))
        self.assertEqual(dispatch(["set", "ai-access", "group-cancel"], root=self.tmp, plane=self.plane), 0)
        self.assertEqual(self.plane.current_revision(), before)
        scripted = ScriptedIO(["claude", "Managed Host Group", "renamed", "custom", "group-read",
                               "Permanent", "2", "File access", "2", "/tmp/**", "1"])
        set_wizard_io(scripted)
        self.assertEqual(dispatch(["set", "ai-access", "group-wizard"], root=self.tmp, plane=self.plane), 0)
        self.assertIn("Managed Host Group renamed", "".join(scripted.out))
        self.assertEqual(decision("claude", "First Test Agent"), "ALLOW")
        self.assertEqual(decision("claude", "Second Test Agent"), "DENY")
        inventory["clients"]["a"*32].pop("group_ids"); save()
        self.assertEqual(decision("chatgpt", "First Test Agent"), "DENY")
        inventory["clients"]["a"*32]["group_ids"] = [gid]; save()
        self.assertEqual(decision("chatgpt", "First Test Agent"), "ALLOW")
        registry.write_text("{broken")
        self.assertEqual(decision("chatgpt", "First Test Agent"), "DENY")
        inventory["groups"] = {"grp_87654321": {"name": "developers"}}
        inventory["clients"] = {"a"*32: {"group_ids": ["grp_87654321"]}, "b"*32: {}}
        save()
        self.assertEqual(decision("chatgpt", "First Test Agent"), "DENY")

    def test_fixed_destination_does_not_expand_after_enrollment(self):
        self.approve_and_exchange("chatgpt", "first")
        v24.set_permission_object(self.plane, "fixed-perm", permissions=["host-info"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "fixed", source="chatgpt",
                               destination="First Test Agent", permission="fixed-perm", enabled=True, oneshot=True)
        rp.sync_enrolled_client(self.plane, client_id="b" * 32, hostname="agent-02", label="Second Test Agent", services={})
        for target, expected in (("First Test Agent", "ALLOW"), ("Second Test Agent", "DENY")):
            result = v24.authorize_ai_capability_v24(self.plane, identity="chatgpt", destination=target, capability="get_system_info")
            self.assertEqual(result["action"], expected)

    def test_explicit_rule_and_existing_dynamic_group_are_preserved(self):
        self.approve_and_exchange("chatgpt", "first")
        v24.set_permission_object(self.plane, v24.MCP_OWNER_PERMISSION,
                                  permissions=list(v24.PERMISSIONS), oneshot=True)
        # Recreate the persisted pre-upgrade owner state in this disposable
        # fixture; production OAuth no longer creates any of these resources.
        host = self.plane.conn.execute(
            "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id=o.id WHERE e.client_id=?",
            ("a" * 32,),
        ).fetchone()["name"]
        v24.set_network_group(self.plane, v24.MCP_OWNER_HOST_GROUP, members=[host], oneshot=True)
        v24.set_ai_access_rule(self.plane, v24.MCP_OWNER_RULE, mode="whitelist",
                               source="chatgpt", destination=v24.MCP_OWNER_HOST_GROUP,
                               permission=v24.MCP_OWNER_PERMISSION, paths=["/**"], enabled=True, oneshot=True)
        self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                                (v24.MCP_OWNER_PRINCIPAL_META, self.plane.get_principal("chatgpt")["id"]))
        self.check_caps("chatgpt", "First Test Agent", "ALLOW")
        rp.sync_enrolled_client(self.plane, client_id="b" * 32, hostname="agent-02",
                                label="Second Test Agent", services={})
        self.check_caps("chatgpt", "Second Test Agent", "ALLOW")
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0], 1)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='revoked' WHERE name='chatgpt'")
        self.check_caps("chatgpt", "Second Test Agent", "DENY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
