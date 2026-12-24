#!/usr/bin/env python3
"""Proxy Users in the Web API: the same Core, Admin only, no password readback."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_proxy_users as PU
import drlink_v24 as v24
from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
from drlink_web_auth import WebAuthService
from drlink_web_service import WebApplication

SECRET = "correct horse battery"


class WebProxyUsers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-web-proxy-")
        self.addCleanup(self.tmp.cleanup)
        for name in ("KDF_ITERATIONS", "KDF_MIN_ITERATIONS"):
            patcher = mock.patch.object(PU, name, 1000)
            patcher.start()
            self.addCleanup(patcher.stop)
        auth = WebAuthService(self.tmp.name)
        auth.create_first_admin(username="admin", password="ValidPass1")
        self.admin = auth.authenticate(username="admin", password="ValidPass1").principal
        self.others = []
        for name, role in (("operator", "Operator"), ("reader", "Read Only")):
            auth.create_operator_local(username=name, role=role, password="ValidPass2x")
            self.others.append(auth.authenticate(username=name, password="ValidPass2x").principal)
        auth.close()
        plane = ControlPlane(self.tmp.name)
        try:
            v24.set_network_object(plane, "office", type="ip", value="10.0.0.5", oneshot=True)
            v24.set_network_object(plane, "site", type="ip", value="140.82.112.3", oneshot=True)
            v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
        finally:
            plane.close()
        self.app = WebApplication(self.tmp.name, static_root=str(ROOT / "web/dist"))
        self.addCleanup(self.app.close)

    def post(self, path, body, who=None):
        return self.app.write_api("/api/v1/proxy-users" + path, body, who or self.admin)

    def listing(self):
        return self.app.read_api("/api/v1/proxy-users", {}, self.admin)

    def test_lifecycle_has_receipts_and_no_readback(self):
        created = self.post("", {"name": "alice", "password": SECRET, "description": "CI"})
        self.assertEqual((created["name"], created["operation"]), ("alice", "create"))
        self.assertGreater(created["revision"], 0)
        answers = [created]
        for path, body, operation in (
            ("/password", {"password": "another long password"}, "password-change"),
            ("/status", {"status": "disabled"}, "disable"),
            ("/status", {"status": "active", "confirm": True}, "enable"),
            ("/status", {"status": "revoked", "confirm": True}, "revoke"),
            ("/delete", {}, "delete"),
        ):
            answers.append(self.listing())
            result = self.post(path, dict(body, id=created["id"]))
            self.assertEqual((result["id"], result["operation"]), (created["id"], operation))
            answers.append(result)
        self.assertEqual(self.listing()["items"], [])
        text = json.dumps(answers)
        for word in (SECRET, "another long password", "verifier", "pbkdf2"):
            self.assertNotIn(word, text)
        plane = ControlPlane(self.tmp.name)
        try:
            rows = plane.conn.execute(
                "SELECT actor,interface,action FROM audit_events WHERE entity_type='proxy-user'"
            ).fetchall()
        finally:
            plane.close()
        self.assertEqual(len(rows), 6)
        self.assertEqual({row["actor"] for row in rows}, {"web:" + self.admin.operator_id})
        self.assertEqual({row["interface"] for row in rows}, {"WEB"})

    def test_only_an_admin_can_read_or_change_users(self):
        created = self.post("", {"name": "alice", "password": SECRET})
        for who in self.others:
            with self.assertRaisesRegex(ControlPlaneError, "Admin role"):
                self.app.read_api("/api/v1/proxy-users", {}, who)
            for path, body in (
                ("", {"name": "bob", "password": SECRET}),
                ("/password", {"id": created["id"], "password": SECRET}),
                ("/status", {"id": created["id"], "status": "disabled"}),
                ("/delete", {"id": created["id"]}),
            ):
                with self.assertRaisesRegex(ControlPlaneError, "Admin role"):
                    self.post(path, body, who)
        self.assertEqual([u["name"] for u in self.listing()["items"]], ["alice"])

    def test_bad_requests_change_nothing(self):
        created = self.post("", {"name": "alice", "password": SECRET})
        for path, body in (
            ("", {"name": "bob"}),
            ("", {"name": "bob", "password": 12345678901234}),
            ("", {"name": ["bob"], "password": SECRET}),
            ("/password", {"id": "alice", "password": SECRET}),
            ("/password", {"id": "pxu_0000000000000000", "password": SECRET}),
            ("/status", {"id": created["id"], "status": "root"}),
            ("/status", {"id": created["id"], "status": "revoked"}),
            ("/nothing", {"id": created["id"]}),
        ):
            with self.assertRaises(ControlPlaneError):
                self.post(path, body)
        items = self.listing()["items"]
        self.assertEqual([(u["name"], u["status"]) for u in items], [("alice", "active")])

    def test_rule_change_plan_binds_users_and_lists_show_it(self):
        self.post("", {"name": "alice", "password": SECRET})

        def preview_change(kind, payload):
            return self.app.write_api(
                "/api/v1/guided/preview", {"change_type": kind, "payload": payload}, self.admin
            )

        def change(**payload):
            base = {"operation": "set", "name": "allow"}
            preview = preview_change("internet-access-rule", dict(base, **payload))
            return preview, self.app.write_api(
                "/api/v1/guided/apply",
                {"change_plan_id": preview["change_plan_id"], "confirmation": "APPLY"},
                self.admin,
            )

        change(
            mode="whitelist", source="office", destination="site", service="https",
            enabled=True, proxy_users=["alice"],
        )

        def rule():
            page = self.app.read_api("/api/v1/policies", {"plane": ["internet"]}, self.others[1])
            return page["items"][0]

        self.assertEqual((rule()["proxy_auth_required"], rule()["proxy_users"]), (True, ["alice"]))
        used = self.listing()["items"][0]["rules"]
        self.assertEqual(used, [{"name": "allow", "enabled": True}])
        # An edit that does not mention users keeps the requirement.
        change(enabled=True, source="office")
        self.assertTrue(rule()["proxy_auth_required"])
        preview, _applied = change(proxy_users="none")
        self.assertIn("no longer require", json.dumps(preview))
        self.assertEqual((rule()["proxy_auth_required"], rule()["proxy_users"]), (False, []))
        for bad in (None, [], "", ["ghost"], {"alice": 1}):
            with self.assertRaises(ControlPlaneError):
                change(proxy_users=bad)
        with self.assertRaises(ControlPlaneError):
            preview_change(
                "remote-access-rule",
                {"operation": "set", "name": "r", "proxy_users": ["alice"]},
            )


if __name__ == "__main__":
    unittest.main()
