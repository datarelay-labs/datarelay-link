#!/usr/bin/env python3
"""Several people share one MCP endpoint without sharing identity (#255)."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_db as DB  # noqa: E402
import drlink_mcp_accounts as MCP  # noqa: E402
import drlink_mcp_bridge as BRIDGE  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_ai_agent import AgentLoop  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ConfirmationRequired, ControlPlane  # noqa: E402

REDIRECT = "https://client.example/callback"
CIMD = "https://client.example/oauth/metadata.json"


def challenge(verifier):
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-mcp-accounts-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": self.tmp, "DRLINK_CONFIRM": "yes"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DRLINK_OAUTH_AUTO_APPROVE", None)
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        self.bridge = BRIDGE.MCPBridge(root=self.tmp, plane=self.plane, auto_agents=False)
        self.httpd = BRIDGE.ThreadingHTTPServer(("127.0.0.1", 0), BRIDGE.make_handler(self.bridge))
        self.bridge.listen_port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.bridge.listen_port
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()

        def stop():
            self.httpd.shutdown()
            self.httpd.server_close()
            thread.join(5)
            self.bridge.close()

        self.addCleanup(stop)
        self.resource = self.bridge.canonical_resource()
        self.count = 0

    def shared_client(self):
        """One client registration used by every person, as ChatGPT or Claude does."""
        return self.plane.register_oauth_client(
            {
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "client_name": "Shared MCP client",
            }
        )["client_id"]

    def request(self, client_id, **extra):
        self.count += 1
        verifier = ("v%03d" % self.count) + "x" * 45
        pending = self.plane.create_oauth_pending(
            client_id=client_id,
            redirect_uri=REDIRECT,
            code_challenge=challenge(verifier),
            resource=self.resource,
            state="s%d" % self.count,
            **extra,
        )
        return pending, verifier

    def post(self, path, fields):
        req = urllib.request.Request(
            self.base + path, data=urllib.parse.urlencode(fields).encode(), method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw) if raw else {}

    def exchange(self, client_id, code, verifier):
        return self.post(
            "/oauth/token",
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": REDIRECT,
                "resource": self.resource,
                "client_id": client_id,
            },
        )

    def refresh(self, client_id, token):
        return self.post(
            "/oauth/token",
            {"grant_type": "refresh_token", "refresh_token": token, "client_id": client_id},
        )

    def sign_in(self, client_id, identity):
        pending, verifier = self.request(client_id)
        self.plane.approve_oauth_pending(pending["id"], identity, actor="web:admin", interface="WEB")
        done = self.plane.complete_oauth_pending_browser(pending["completion_token"])
        status, tokens = self.exchange(client_id, done["code"], verifier)
        self.assertEqual(status, 200, tokens)
        return tokens

    def rpc(self, token, method, params=None):
        params = dict(params or {})
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": BRIDGE.MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": "Bearer %s" % token,
            "MCP-Protocol-Version": BRIDGE.MCP_PROTOCOL_VERSION,
            "Mcp-Method": method,
        }
        if params.get("name"):
            headers["Mcp-Name"] = params["name"]
        req = urllib.request.Request(
            self.base + "/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return exc.code, json.loads(raw) if raw else {}

    def works(self, token):
        return self.rpc(token, "tools/list")[0] == 200

    def tool(self, token, name, **arguments):
        status, body = self.rpc(token, "tools/call", {"name": name, "arguments": arguments})
        self.assertEqual(status, 200, body)
        result = body["result"]
        return not result.get("isError"), result["content"][0]["text"]

    def events(self, event_type):
        return [
            dict(row)
            for row in self.plane.conn.execute(
                "SELECT * FROM audit_events WHERE event_type = ? ORDER BY id", (event_type,)
            )
        ]

    def state(self, name):
        return next(row for row in MCP.list_accounts(self.plane) if row["name"] == name)


class SignInTests(Fixture):
    def test_shared_client_never_decides_whose_identity_is_used(self):
        for name in ("alice", "bob"):
            MCP.create_account(self.plane, name)
        document = {"redirect_uris": [REDIRECT], "client_name": "Shared web client"}
        with mock.patch.object(ControlPlane, "_fetch_cimd_document", return_value=document):
            for client_id in (self.shared_client(), CIMD):
                with self.subTest(client=client_id):
                    alice = self.sign_in(client_id, "alice")
                    # The second person is asked about again, not signed in as alice.
                    pending, _ = self.request(client_id)
                    self.assertTrue(pending["unbound"])
                    with self.assertRaisesRegex(ControlPlaneError, "requires an AI Principal"):
                        self.plane.approve_oauth_pending(pending["id"])
                    bob = self.sign_in(client_id, "bob")
                    for tokens, name in ((alice, "alice"), (bob, "bob")):
                        row = self.plane.authenticate_principal(
                            tokens["access_token"], resource=self.resource
                        )
                        self.assertEqual(row["name"], name)
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM ai_oauth_clients").fetchone()[0], 0
        )

    def test_claimed_account_names_are_ignored(self):
        MCP.create_account(self.plane, "alice")
        client_id = self.shared_client()
        query = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "redirect_uri": REDIRECT,
                "code_challenge": challenge("q" * 50),
                "resource": self.resource,
                "response_type": "code",
                "login_hint": "alice",
                "sub": "alice",
                "email": "alice@example.com",
            }
        )
        with mock.patch.object(BRIDGE, "request_source_ip", return_value="198.51.100.7"):
            with urllib.request.urlopen(self.base + "/oauth/authorize?" + query, timeout=10) as resp:
                self.assertNotIn("alice", resp.read().decode())
        (item,) = MCP.list_requests(self.plane)
        self.assertIsNone(item["identity"])
        self.assertNotIn("alice", json.dumps(item))
        self.assertEqual(item["client_name"], "Shared MCP client")
        self.assertEqual(item["redirect_host"], "client.example")
        # Nothing that lets a reader finish the sign-in is part of the view.
        self.assertNotIn("completion_token", item)

    def test_refresh_and_sign_out_touch_one_connection_only(self):
        MCP.create_account(self.plane, "alice")
        MCP.create_account(self.plane, "bob")
        client_id = self.shared_client()
        laptop = self.sign_in(client_id, "alice")
        phone = self.sign_in(client_id, "alice")
        bob = self.sign_in(client_id, "bob")
        status, renewed = self.refresh(client_id, laptop["refresh_token"])
        self.assertEqual(status, 200, renewed)
        self.assertFalse(self.works(laptop["access_token"]))
        self.assertTrue(self.works(renewed["access_token"]))
        self.assertTrue(self.works(phone["access_token"]))
        self.assertTrue(self.works(bob["access_token"]))
        self.assertEqual(self.refresh(client_id, laptop["refresh_token"])[0], 400)
        self.assertEqual(self.state("alice")["connections"], 2)

        self.post("/oauth/revoke", {"token": renewed["refresh_token"]})
        self.assertFalse(self.works(renewed["access_token"]))
        self.assertTrue(self.works(phone["access_token"]))
        self.assertTrue(self.works(bob["access_token"]))
        closed = self.events("ai.connection.closed")
        self.assertEqual([row["actor"] for row in closed], ["alice"])

    def test_admin_ends_one_connection_or_all_of_one_person(self):
        MCP.create_account(self.plane, "alice")
        MCP.create_account(self.plane, "bob")
        client_id = self.shared_client()
        first, second = self.sign_in(client_id, "alice"), self.sign_in(client_id, "alice")
        bob = self.sign_in(client_id, "bob")
        ident = self.plane.authenticate_principal(
            first["access_token"], resource=self.resource
        )["connection_id"]
        MCP.disconnect(self.plane, connection_id=ident)
        self.assertFalse(self.works(first["access_token"]))
        self.assertEqual(self.refresh(client_id, first["refresh_token"])[0], 400)
        self.assertTrue(self.works(second["access_token"]))
        with self.assertRaisesRegex(ControlPlaneError, "already closed"):
            MCP.disconnect(self.plane, connection_id=ident)
        with self.assertRaisesRegex(ControlPlaneError, "was not found"):
            MCP.disconnect(self.plane, connection_id="aic_missing")
        result = MCP.disconnect(self.plane, name="alice")
        self.assertEqual(result["closed"], 1)
        self.assertFalse(self.works(second["access_token"]))
        self.assertTrue(self.works(bob["access_token"]))
        states = {row["state"] for row in MCP.list_connections(self.plane, name="alice", include_closed=True)}
        self.assertEqual(states, {"closed"})

    def test_disable_expire_and_revoke_stop_access_and_leave_a_record(self):
        client_id = self.shared_client()
        for name in ("dora", "eve", "finn", "bob"):
            MCP.create_account(self.plane, name)
        tokens = {name: self.sign_in(client_id, name) for name in ("dora", "eve", "finn", "bob")}
        MCP.update_account(self.plane, "dora", enabled=False)
        self.plane.conn.execute(
            "UPDATE ai_principals SET access_expires_at = '2020-01-01T00:00:00Z' WHERE name = 'eve'"
        )
        self.plane.revoke_ai_credential("finn")
        for name in ("dora", "eve", "finn"):
            for _ in range(3):
                self.assertFalse(self.works(tokens[name]["access_token"]), name)
            self.assertEqual(self.refresh(client_id, tokens[name]["refresh_token"])[0], 400, name)
        self.assertTrue(self.works(tokens["bob"]["access_token"]))
        rejected = self.events("ai.connection.rejected")
        self.assertEqual(
            {(row["actor"], row["reason_code"]) for row in rejected},
            {
                ("dora", "identity disabled"),
                ("eve", "identity expired"),
                ("finn", "credential revoked"),
            },
        )
        # Repeats within a minute are one record, and unknown tokens are none.
        self.assertEqual(len(rejected), 3)
        self.assertFalse(self.works("drauth_never-issued"))
        self.assertEqual(len(self.events("ai.connection.rejected")), 3)
        # Turning an account back on does not revive its earlier sign-ins.
        MCP.update_account(self.plane, "dora", enabled=True, confirm=True)
        self.assertFalse(self.works(tokens["dora"]["access_token"]))
        self.assertTrue(self.works(self.sign_in(client_id, "dora")["access_token"]))

    def test_approval_stops_for_closed_accounts_and_late_changes(self):
        client_id = self.shared_client()
        MCP.create_account(self.plane, "alice")
        self.assertEqual(self.state("alice")["state"], "waiting for first sign-in")
        pending, verifier = self.request(client_id)
        self.plane.approve_oauth_pending(pending["id"], "alice")
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        MCP.update_account(self.plane, "alice", enabled=False)
        self.assertEqual(self.exchange(client_id, code, verifier)[0], 400)
        self.assertEqual(MCP.list_connections(self.plane, include_closed=True), [])
        pending, _ = self.request(client_id)
        with self.assertRaisesRegex(ControlPlaneError, "disabled"):
            self.plane.approve_oauth_pending(pending["id"], "alice")
        MCP.update_account(self.plane, "alice", enabled=True, confirm=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET access_expires_at = '2020-01-01T00:00:00Z' WHERE name = 'alice'"
        )
        with self.assertRaisesRegex(ControlPlaneError, "has expired"):
            self.plane.approve_oauth_pending(pending["id"], "alice")
        MCP.update_account(self.plane, "alice", expires_at="never", confirm=True)
        self.plane.revoke_ai_credential("alice")
        with self.assertRaisesRegex(ControlPlaneError, "revoked or not VERIFIED"):
            self.plane.approve_oauth_pending(pending["id"], "alice")

    def test_the_server_reports_the_product_version(self):
        version = dict(
            line.split("=", 1) for line in (ROOT / "VERSION").read_text().splitlines() if "=" in line
        )["PROJECT_VERSION"]
        self.assertEqual(BRIDGE.MCP_SERVER_VERSION, version)

    def test_code_is_single_use(self):
        MCP.create_account(self.plane, "alice")
        client_id = self.shared_client()
        pending, verifier = self.request(client_id)
        self.plane.approve_oauth_pending(pending["id"], "alice")
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        self.assertEqual(self.exchange(client_id, code, "w" * 50), (400, {"error": "invalid_grant"}))
        self.assertEqual(self.exchange(client_id, code, verifier)[0], 200)
        self.assertEqual(self.exchange(client_id, code, verifier)[0], 400)
        self.assertEqual(self.state("alice")["connections"], 1)

    def test_decisions_are_audited_without_secrets(self):
        MCP.create_account(self.plane, "alice")
        client_id = self.shared_client()
        tokens = self.sign_in(client_id, "alice")
        denied, _ = self.request(client_id)
        self.plane.deny_oauth_pending(denied["id"], actor="web:admin", interface="WEB")
        (approved,) = self.events("ai.sign_in.approved")
        self.assertEqual((approved["actor"], approved["interface"]), ("web:admin", "WEB"))
        self.assertEqual(
            json.loads(approved["source_meta_json"]), {"ai_identity": "alice", "client_id": client_id}
        )
        self.assertEqual(len(self.events("ai.sign_in.denied")), 1)
        (opened,) = self.events("ai.connection.opened")
        (row,) = MCP.list_connections(self.plane)
        self.assertEqual(opened["session_id"], row["id"])
        self.assertEqual((row["approved_by"], row["state"]), ("web:admin", "connected"))
        everything = json.dumps(
            [dict(item) for item in self.plane.conn.execute("SELECT * FROM audit_events")]
        ) + json.dumps([MCP.list_accounts(self.plane), MCP.list_connections(self.plane)])
        for secret in (tokens["access_token"], tokens["refresh_token"], "drc_"):
            self.assertNotIn(secret, everything)


class AccountTests(Fixture):
    def test_create_and_change_rules(self):
        MCP.create_account(self.plane, "alice", description="Support", expires_at="2099-01-01T09:00:00+09:00")
        row = self.state("alice")
        self.assertEqual(row["expires_at"], "2099-01-01T00:00:00Z")
        self.assertEqual((row["kind"], row["rules"]), ("mcp-account", []))
        with self.assertRaisesRegex(ControlPlaneError, "already exists"):
            MCP.create_account(self.plane, "ALICE")
        for bad in ("2020-01-01T00:00:00Z", "2099-01-01T00:00:00", "soon"):
            with self.subTest(expiry=bad), self.assertRaises(ControlPlaneError):
                MCP.update_account(self.plane, "alice", expires_at=bad)
        for bad in ("0", "3601", "x"):
            with self.subTest(timeout=bad), self.assertRaises(ControlPlaneError):
                MCP.update_account(self.plane, "alice", command_timeout=bad)
        with self.assertRaisesRegex(ControlPlaneError, "nothing to change"):
            MCP.update_account(self.plane, "alice")
        # Shortening is immediate; giving more time asks first.
        os.environ["DRLINK_CONFIRM"] = "no"
        MCP.update_account(self.plane, "alice", expires_at="2098-01-01T00:00:00Z")
        with self.assertRaises(ConfirmationRequired):
            MCP.update_account(self.plane, "alice", expires_at="never")
        MCP.update_account(self.plane, "alice", enabled=False)
        with self.assertRaises(ConfirmationRequired):
            MCP.update_account(self.plane, "alice", enabled=True)

    def test_delete_removes_every_trace_of_sign_in(self):
        MCP.create_account(self.plane, "alice")
        client_id = self.shared_client()
        tokens = self.sign_in(client_id, "alice")
        pending, _ = self.request(client_id)
        self.plane.approve_oauth_pending(pending["id"], "alice")
        self.plane.unset_ai_principal("alice", confirm=True)
        self.assertFalse(self.works(tokens["access_token"]))
        for table in ("ai_oauth_tokens", "ai_oauth_codes", "ai_oauth_connections", "ai_oauth_pending"):
            count = self.plane.conn.execute("SELECT COUNT(*) FROM %s" % table).fetchone()[0]
            self.assertEqual(count, 0, table)
        # A new account with the same name starts from nothing.
        MCP.create_account(self.plane, "alice")
        self.assertFalse(self.works(tokens["access_token"]))

    def test_accounts_are_denied_until_a_whitelist_rule_names_them(self):
        self.plane.upsert_client("client-a-aaaaaaaa", label="host-a")
        self.plane.set_ai_principal("legacy", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status = 'active'")
        MCP.create_account(self.plane, "alice")
        self.plane.conn.execute("UPDATE ai_principals SET credential_status = 'verified' WHERE name = 'alice'")

        def result(name):
            return v24.authorize_ai_capability_v24(
                self.plane, identity=name, destination="host-a", capability="exec", operand="id"
            )

        # A rule can be prepared before the first sign-in, and allows nothing yet.
        MCP.create_account(self.plane, "early")
        self.assertEqual(result("early")["auth"], "UNAUTHENTICATED")
        self.assertEqual(result("legacy")["action"], "ALLOW")
        decision = result("alice")
        self.assertEqual(decision["action"], "DENY")
        self.assertIn("WHITELIST rule", decision["reason"])
        v24.set_permission_object(self.plane, "shell", permissions=["command-exec"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane, "alice-shell", mode="whitelist", source="alice", destination="host-a",
            permission="shell", enabled=True, oneshot=True,
        )
        self.assertEqual(result("alice")["action"], "ALLOW")
        self.assertIsNone(result("alice")["exec_timeout"])
        MCP.update_account(self.plane, "alice", command_timeout=120)
        self.assertEqual(result("alice")["exec_timeout"], 120)
        MCP.update_account(self.plane, "alice", command_timeout="default")
        self.assertIsNone(result("alice")["exec_timeout"])


class IsolationTests(Fixture):
    """Host A read-only, Host B exec, Host A files, and nobody."""

    def setUp(self):
        super().setUp()
        self.logs = Path(self.tmp) / "var" / "log" / "app"
        self.logs.mkdir(parents=True)
        (self.logs / "app.log").write_text("log-ok\n")
        for ident, label in (("client-a-aaaaaaaa", "host-a"), ("client-b-bbbbbbbb", "host-b")):
            self.plane.upsert_client(ident, label=label)
        for name in ("alice", "bob", "carol", "dave"):
            MCP.create_account(self.plane, name)
        v24.set_permission_object(self.plane, "look", permissions=["host-info", "process-read"], oneshot=True)
        v24.set_permission_object(self.plane, "shell", permissions=["command-exec"], oneshot=True)
        v24.set_permission_object(self.plane, "files", permissions=["file-read"], oneshot=True)
        for rule, source, host, permission in (
            ("alice-look", "alice", "host-a", "look"),
            ("bob-shell", "bob", "host-b", "shell"),
            ("carol-files", "carol", "host-a", "files"),
        ):
            v24.set_ai_access_rule(
                self.plane, rule, mode="whitelist", source=source, destination=host,
                permission=permission, enabled=True, oneshot=True,
            )
        v24.set_ai_policy_path_scopes(self.plane, "carol-files", [str(self.logs) + "/**"])
        self.client = self.shared_client()
        self.tokens = {
            name: self.sign_in(self.client, name)["access_token"]
            for name in ("alice", "bob", "carol", "dave")
        }
        stops = []
        for client in self.plane.connected_clients():
            token = self.plane.issue_agent_credential(client["id"], rotate=True)
            stop = threading.Event()
            thread = threading.Thread(target=AgentLoop(self.base, token, stop_event=stop).run, daemon=True)
            thread.start()
            stops.append((stop, thread))

        def finish():
            for stop, _ in stops:
                stop.set()
            for _, thread in stops:
                thread.join(5)

        self.addCleanup(finish)
        self.path = str(self.logs / "app.log")

    ALLOWED = {
        ("alice", "get_host", "host-a"),
        ("bob", "exec", "host-b"),
        ("carol", "read_file", "host-a"),
    }

    def attempt(self, name, tool, host):
        arguments = {"endpoint": host}
        if tool == "exec":
            arguments["command"] = "echo ran-for-%s" % name
        if tool in ("read_file", "write_file"):
            arguments["path"] = self.path
        if tool == "write_file":
            arguments["content"] = "changed"
        return self.tool(self.tokens[name], tool, **arguments)

    def test_each_person_gets_only_their_own_grant(self):
        for name in self.tokens:
            for tool in ("get_host", "exec", "read_file", "write_file"):
                for host in ("host-a", "host-b"):
                    with self.subTest(who=name, tool=tool, host=host):
                        ok, text = self.attempt(name, tool, host)
                        self.assertEqual(ok, (name, tool, host) in self.ALLOWED, text)
        self.assertEqual((self.logs / "app.log").read_text(), "log-ok\n")
        visible = {}
        for name in self.tokens:
            _, text = self.tool(self.tokens[name], "list_hosts")
            visible[name] = {row["name"] for row in json.loads(text)}
        self.assertEqual(visible["alice"], {"host-a"})
        self.assertEqual(visible["dave"], set())

    def test_simultaneous_calls_keep_their_own_identity(self):
        failures = []
        gate = threading.Barrier(12)

        def run(name, tool, host, expected):
            gate.wait(20)
            for _ in range(6):
                try:
                    ok, text = self.attempt(name, tool, host)
                    if ok != expected or (tool == "exec" and ok and "ran-for-%s" % name not in text):
                        failures.append((name, tool, host, text[:200]))
                except Exception as exc:
                    failures.append((name, tool, host, repr(exc)))

        work = [
            ("alice", "get_host", "host-a", True),
            ("bob", "exec", "host-b", True),
            ("carol", "read_file", "host-a", True),
            ("dave", "exec", "host-b", False),
            ("alice", "exec", "host-b", False),
            ("bob", "exec", "host-a", False),
        ] * 2
        threads = [threading.Thread(target=run, args=item) for item in work]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(failures, [])
        connection = {
            row["identity"]: row["id"] for row in MCP.list_connections(self.plane)
        }
        rows = self.events("ai.tool")
        self.assertEqual(len(rows), 72)
        for row in rows:
            self.assertEqual(row["session_id"], connection[row["actor"]])
            self.assertEqual(json.loads(row["source_meta_json"])["client_id"], self.client)
            self.assertEqual(bool(row["reason_code"]), row["result"] == "DENY")

    def test_a_rule_change_or_revoke_applies_to_the_next_call(self):
        self.assertTrue(self.attempt("bob", "exec", "host-b")[0])
        v24.set_ai_access_rule(self.plane, "bob-shell", enabled=False, oneshot=True)
        self.assertFalse(self.attempt("bob", "exec", "host-b")[0])
        self.assertTrue(self.attempt("carol", "read_file", "host-a")[0])
        self.plane.revoke_ai_credential("carol")
        self.assertEqual(self.rpc(self.tokens["carol"], "tools/list")[0], 401)
        self.assertTrue(self.attempt("alice", "get_host", "host-a")[0])

    def test_one_busy_person_does_not_use_up_the_others_budget(self):
        with mock.patch.object(BRIDGE, "MCP_CALLS_PER_MINUTE", 5):
            seen = [self.rpc(self.tokens["alice"], "tools/list")[0] for _ in range(7)]
            self.assertEqual(seen, [200] * 5 + [429] * 2)
            # Everybody here comes from one address, as with a hosted client.
            for name in ("bob", "carol"):
                self.assertTrue(self.works(self.tokens[name]), name)
        # Calls without a sign-in still share the budget of their address.
        for _ in range(130):
            status = self.rpc("drauth_unknown", "tools/list")[0]
        self.assertEqual(status, 429)
        self.assertTrue(self.works(self.tokens["bob"]))

    def test_a_refused_request_does_not_garble_the_next_one(self):
        import http.client

        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}})
        headers = {"Authorization": "Bearer " + self.tokens["alice"], "Content-Type": "application/json"}
        self.assertTrue(self.works(self.tokens["alice"]))
        with mock.patch.object(BRIDGE, "MCP_CALLS_PER_MINUTE", 1):
            conn = http.client.HTTPConnection("127.0.0.1", self.bridge.listen_port, timeout=10)
            conn.request("POST", "/mcp", body=body, headers=headers)
            first = conn.getresponse()
            first.read()
            self.assertEqual((first.status, first.getheader("Retry-After")), (429, "60"))
            self.assertEqual(first.getheader("Connection"), "close")
            conn.request("GET", "/healthz")
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()

    def test_a_service_account_is_not_an_mcp_identity(self):
        from drlink_service_accounts import ServiceAccountStore

        with ServiceAccountStore(self.tmp) as store:
            created = store.create("alice-automation", ["management-read"])
        for value in created.values():
            if isinstance(value, str) and len(value) > 20:
                self.assertFalse(self.works(value))


class UpgradeTests(unittest.TestCase):
    def test_live_sign_ins_continue_and_shared_bindings_end(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": tmp}):
            with contextlib.closing(ControlPlane(tmp)) as plane:
                path = plane.conn.execute("PRAGMA database_list").fetchone()[2]
                resource = "https://mcp.example.com/mcp"
                now, later = DB.utc_now_iso(), "2099-01-01T00:00:00Z"
                for ident, name in (("p1", "alice"), ("p2", "bob")):
                    plane.conn.execute(
                        "INSERT INTO ai_principals(id, name, enabled, credential_status, auth_mode, "
                        "created_at, updated_at) VALUES (?, ?, 1, 'verified', 'oauth', ?, ?)",
                        (ident, name, now, now),
                    )
                plane.conn.execute(
                    "INSERT INTO ai_oauth_dcr_clients(client_id, created_at) VALUES ('drc_shared', ?)", (now,)
                )
                for client, who in (("drc_shared", "p1"), (CIMD, "p1"), ("bob", "p2")):
                    plane.conn.execute(
                        "INSERT INTO ai_oauth_clients(client_id, principal_id, redirect_uris, created_at) "
                        "VALUES (?, ?, ?, ?)", (client, who, REDIRECT, now),
                    )
                for token, who, client, kind, revoked in (
                    ("drauth_a", "p1", "drc_shared", "access", None),
                    ("drref_a", "p1", "drc_shared", "refresh", None),
                    ("drauth_b", "p2", "bob", "access", None),
                    ("drauth_old", "p2", "bob", "access", now),
                ):
                    plane.conn.execute(
                        "INSERT INTO ai_oauth_tokens(token_hash, principal_id, client_id, resource, "
                        "expires_at, revoked_at, created_at, kind) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (hashlib.sha256(token.encode()).hexdigest(), who, client, resource, later, revoked, now, kind),
                    )
            conn = sqlite3.connect(path)
            conn.execute("DROP TABLE ai_oauth_connections")
            conn.execute("DROP INDEX idx_ai_oauth_tokens_connection")
            for table, column in (
                ("ai_principals", "kind"), ("ai_principals", "access_expires_at"),
                ("ai_principals", "command_timeout_seconds"), ("ai_oauth_tokens", "connection_id"),
                ("ai_oauth_codes", "connection_id"), ("ai_oauth_codes", "approved_by"),
            ):
                conn.execute("ALTER TABLE %s DROP COLUMN %s" % (table, column))
            conn.execute("DELETE FROM schema_migrations WHERE version = 5")
            conn.execute("UPDATE system_meta SET value = '4' WHERE key = 'schema_version'")
            conn.commit()
            conn.close()
            for _ in range(2):
                with contextlib.closing(ControlPlane(tmp)) as plane:
                    self.assertEqual(DB.current_schema_version(plane.conn), DB.SCHEMA_VERSION)
                    rows = plane.conn.execute(
                        "SELECT principal_id, client_source FROM ai_oauth_connections ORDER BY principal_id"
                    ).fetchall()
                    self.assertEqual([tuple(row) for row in rows], [("p1", "before-upgrade"), ("p2", "before-upgrade")])
                    self.assertEqual(plane.authenticate_principal("drauth_a", resource=resource)["name"], "alice")
                    self.assertEqual(plane.authenticate_principal("drauth_b", resource=resource)["name"], "bob")
                    self.assertIsNone(plane.authenticate_principal("drauth_old", resource=resource))
                    left = [row[0] for row in plane.conn.execute("SELECT client_id FROM ai_oauth_clients")]
                    self.assertEqual(left, ["bob"])
                    self.assertEqual(plane.conn.execute("PRAGMA foreign_key_check").fetchall(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
