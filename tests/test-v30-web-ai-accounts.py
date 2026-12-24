#!/usr/bin/env python3
"""AI accounts in the Web API: the same Core, Admin only, no token readback."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_web_auth import WebAuthService  # noqa: E402
from drlink_web_service import WebApplication  # noqa: E402

REDIRECT = "https://client.example/callback"
RESOURCE = "https://mcp.example.com/mcp"
VERIFIER = "v" * 50


class WebAiAccounts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-web-ai-")
        self.addCleanup(tmp.cleanup)
        auth = WebAuthService(tmp.name)
        auth.create_first_admin(username="admin", password="ValidPass1")
        self.admin = auth.authenticate(username="admin", password="ValidPass1").principal
        self.others = []
        for name, role in (("operator", "Operator"), ("reader", "Read Only")):
            auth.create_operator_local(username=name, role=role, password="ValidPass2x")
            self.others.append(auth.authenticate(username=name, password="ValidPass2x").principal)
        auth.close()
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)
        self.client = self.plane.register_oauth_client(
            {"redirect_uris": [REDIRECT], "client_name": "Shared", "token_endpoint_auth_method": "none"}
        )["client_id"]
        self.app = WebApplication(tmp.name, static_root=str(ROOT / "web/dist"))
        self.addCleanup(self.app.close)

    def post(self, path, body, who=None):
        return self.app.write_api("/api/v1/ai-accounts" + path, body, who or self.admin)

    def view(self):
        return self.app.read_api("/api/v1/ai-accounts", {}, self.admin)

    def request(self):
        digest = hashlib.sha256(VERIFIER.encode()).digest()
        return self.plane.create_oauth_pending(
            client_id=self.client, redirect_uri=REDIRECT, resource=RESOURCE,
            code_challenge=base64.urlsafe_b64encode(digest).decode().rstrip("="),
        )

    def test_request_to_disconnect_without_readback(self):
        created = self.post("", {"name": "alice", "description": "Support"})
        self.assertEqual((created["name"], created["operation"]), ("alice", "create"))
        pending = self.request()
        (waiting,) = self.view()["requests"]
        self.assertIsNone(waiting["identity"])
        done = self.post("/approve", {"request_id": pending["id"], "id": created["id"]})
        self.assertEqual(done, {"request_id": pending["id"], "status": "approved", "name": "alice"})
        code = self.plane.complete_oauth_pending_browser(pending["completion_token"])["code"]
        tokens = self.plane.exchange_authorization_code(
            code=code, verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE, client_id=self.client
        )
        view = self.view()
        (row,) = view["connections"]
        self.assertEqual((row["identity"], row["state"]), ("alice", "connected"))
        self.assertEqual(row["approved_by"], "web:" + self.admin.operator_id)
        self.assertEqual(view["accounts"][0]["connections"], 1)
        text = json.dumps(view)
        for secret in (tokens["access_token"], tokens["refresh_token"], code, pending["completion_token"]):
            self.assertNotIn(secret, text)
        for name in ("credential_hash", "token_hash", "code_challenge"):
            self.assertNotIn(name, text)
        # The Activity log names the person and the client, not only their IDs.
        page = self.app.read_api("/api/v1/audit", {"category": ["SECURITY_LIFECYCLE"]}, self.admin)
        events = {item["event_type"]: item for item in page["items"]}
        self.assertEqual(events["ai.sign_in.approved"]["actor_name"], "admin")
        self.assertEqual(events["ai.connection.opened"]["resource_name"], "Shared")
        closed = self.post("/disconnect", {"connection_id": row["id"]})
        self.assertEqual((closed["name"], closed["operation"]), ("alice", "disconnect"))
        self.assertIsNone(self.plane.authenticate_principal(tokens["access_token"], resource=RESOURCE))

    def test_decisions_need_a_waiting_request_and_a_real_account(self):
        alice = self.post("", {"name": "alice"})
        pending = self.request()
        for body in ({"request_id": pending["id"]}, {"request_id": pending["id"], "id": "aipr_none"},
                     {"request_id": "oap_none", "id": alice["id"]}, {}):
            with self.subTest(body=body), self.assertRaises(ControlPlaneError):
                self.post("/approve", body)
        # The internal placeholder for unnamed requests is never an account.
        hidden = self.plane.conn.execute(
            "SELECT id FROM ai_principals WHERE name = '__oauth_unbound__'"
        ).fetchone()[0]
        with self.assertRaisesRegex(ControlPlaneError, "was not found"):
            self.post("/approve", {"request_id": pending["id"], "id": hidden})
        self.assertNotIn(hidden, json.dumps(self.view()))
        self.assertEqual(self.post("/deny", {"request_id": pending["id"]})["status"], "denied")
        with self.assertRaisesRegex(ControlPlaneError, "no longer waiting"):
            self.post("/approve", {"request_id": pending["id"], "id": alice["id"]})

    def test_limits_and_confirmation(self):
        alice = self.post("", {"name": "alice", "expires_at": "2099-01-01T00:00:00Z"})["id"]
        self.post("/update", {"id": alice, "command_timeout": 60})
        self.post("/update", {"id": alice, "enabled": False})
        with self.assertRaisesRegex(ControlPlaneError, "Confirm the change"):
            self.post("/update", {"id": alice, "enabled": True})
        self.post("/update", {"id": alice, "enabled": True, "confirm": True})
        (row,) = self.view()["accounts"]
        self.assertEqual((row["command_timeout_seconds"], row["expires_at"]), (60, "2099-01-01T00:00:00Z"))
        for body in ({"id": alice}, {"id": alice, "enabled": "yes"}, {"id": alice, "expires_at": "soon"},
                     {"id": "x", "enabled": False}):
            with self.subTest(body=body), self.assertRaises(ControlPlaneError):
                self.post("/update", body)
        with self.assertRaises(ControlPlaneError):
            self.post("/unknown", {"id": alice})

    def test_other_roles_cannot_read_or_decide(self):
        self.post("", {"name": "alice"})
        pending = self.request()
        for who in self.others:
            with self.subTest(role=who.role):
                with self.assertRaisesRegex(ControlPlaneError, "Admin role"):
                    self.app.read_api("/api/v1/ai-accounts", {}, who)
                for path in ("", "/approve", "/deny", "/update", "/disconnect"):
                    with self.assertRaisesRegex(ControlPlaneError, "Admin role"):
                        self.post(path, {"request_id": pending["id"]}, who)
        self.assertEqual(len(self.view()["requests"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
