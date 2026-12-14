#!/usr/bin/env python3
"""Packet 1: AI Access reference integrity / fail-open prevention.

Referenced Permission Object / Permission Group / AI Identity must not be
deleted while bound by v2.4 ai_policy_rules. Same-name recreate must not
silently reconnect dangling immutable IDs (rules keep the old ID).
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError
import drlink_control_cli as cli
import drlink_v24 as v24
from drlink_references import references_of
from drlink_v24_bundle import apply_v24_plan, prepare_v24_plan


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")


def _verify(plane: ControlPlane, name: str) -> None:
    plane.conn.execute(
        "UPDATE ai_principals SET credential_status = 'verified', enabled = 1 WHERE name = ?",
        (name,),
    )
    plane.conn.commit()


def _seed_whitelist_rule(plane: ControlPlane) -> None:
    plane.set_ai_principal("bot", enabled=True)
    _verify(plane, "bot")
    v24.set_network_object(plane, "ubuntu-prod", type="ip", value="198.51.100.10", oneshot=True)
    v24.set_permission_object(
        plane, "exec-only", permissions=["command-exec"], oneshot=True
    )
    v24.set_permission_object(
        plane, "read-only", permissions=["host-info", "process-read"], oneshot=True
    )
    v24.set_permission_group(plane, "ops", members=["exec-only"], oneshot=True)
    v24.set_ai_access_rule(
        plane,
        "allow-exec",
        mode="whitelist",
        source="bot",
        destination="ubuntu-prod",
        permission="exec-only",
        enabled=True,
        oneshot=True,
    )


class AiAccessReferenceIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ai-ref-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_CLASS_ROOT", "DRLINK_CONFIRM"):
            os.environ.pop(key, None)

    def _dispatch(self, args):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.dispatch(list(args), root=self.tmp, plane=self.plane)
        return rc, out.getvalue(), err.getvalue()

    def test_batched_capture_preserves_versions_deduplication_and_missing_rejection(self):
        from unittest import mock
        import drlink_references as refs
        _seed_whitelist_rule(self.plane)
        c = self.plane.conn
        keys = [
            ("access_policy","ai"),
            ("ai_identity",self.plane.get_principal("bot")["id"]),
            ("network_object",self.plane.get_object("ubuntu-prod")["id"]),
            ("permission_object",v24.get_permission_object(self.plane,"exec-only")["id"]),
            ("permission_group",v24.get_permission_group(self.plane,"ops")["id"]),
        ]
        expected = []
        for kind,key in keys:
            table,col = refs._TABLES[kind]
            version = c.execute("SELECT row_version FROM %s WHERE %s=?" % (table,col),(key,)).fetchone()[0]
            expected.append({"kind":kind,"id":key,"row_version":version})
        expected.sort(key=lambda x:(x["kind"],x["id"]))
        seen = []
        c.set_trace_callback(seen.append)
        try:
            self.assertEqual(refs.capture_references(c, keys+keys), expected)
            self.assertEqual(len(seen),1)
            seen.clear()
            with mock.patch.object(refs,"_CAPTURE_CHUNK",2):
                self.assertEqual(refs.capture_references(c, keys+keys), expected)
                self.assertEqual(len(seen),3)
        finally:
            c.set_trace_callback(None)
        for extra in (("unknown-kind","x"),("ai_identity",""),("ai_identity","missing-fixture")):
            with self.assertRaises(refs.StaleReference):
                refs.capture_references(c, keys+[extra])
        c.execute("UPDATE ai_principals SET row_version=0 WHERE id=?", (keys[1][1],))
        with self.assertRaises(refs.StaleReference):
            refs.capture_references(c,keys)

    def test_shared_reference_inventory_reports_typed_ai_dependencies(self):
        _seed_whitelist_rule(self.plane)
        principal = self.plane.get_principal("bot")
        permission = v24.get_permission_object(self.plane, "exec-only")
        identity_refs = references_of(self.plane.conn, "ai_identity", principal["id"])
        permission_refs = references_of(self.plane.conn, "permission_object", permission["id"])
        self.assertEqual([r["kind"] for r in identity_refs], ["ai_access_rule"])
        self.assertEqual([r["kind"] for r in permission_refs],
                         ["ai_access_rule", "permission_group"])
        self.assertTrue(all(r["id"] and r["row_version"] > 0 for r in identity_refs + permission_refs))

    def test_shared_inventory_reports_legacy_client_group_policy_dependencies(self):
        _seed_whitelist_rule(self.plane)
        self.plane.set_client_group("production")
        self.plane.set_ai_rule("legacy-group")
        self.plane.set_ai_rule_principal("legacy-group", "bot")
        self.plane.set_ai_rule_target("legacy-group", "client-group", "production")
        group = self.plane.conn.execute(
            "SELECT id FROM client_groups WHERE name='production'"
        ).fetchone()
        refs = references_of(self.plane.conn, "client_group", group["id"])
        self.assertEqual([r["kind"] for r in refs], ["legacy_ai_access_rule"])

    def test_shared_inventory_reports_nested_network_group_dependency(self):
        self.plane.set_object_group("child")
        self.plane.set_object_group("parent")
        self.plane.set_object_group_member("parent", "child")
        child = self.plane.conn.execute(
            "SELECT id FROM object_groups WHERE name='child'"
        ).fetchone()
        refs = references_of(self.plane.conn, "network_group", child["id"])
        self.assertEqual([item["kind"] for item in refs], ["network_group"])
        self.assertGreater(refs[0]["row_version"], 0)

    def test_permission_object_delete_while_directly_referenced_rejected(self):
        _seed_whitelist_rule(self.plane)
        before = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(before["result"], "ALLOW")
        rc, _out, err = self._dispatch(["unset", "permission-object", "exec-only"])
        self.assertNotEqual(rc, 0)
        self.assertIn("still referenced", err)
        self.assertIn("ai-access allow-exec", err)
        self.assertIsNotNone(v24.get_permission_object(self.plane, "exec-only"))
        after = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(after["result"], "ALLOW")

    def test_permission_group_delete_while_referenced_rejected(self):
        _seed_whitelist_rule(self.plane)
        v24.set_ai_access_rule(
            self.plane,
            "allow-ops",
            mode="whitelist",
            source="bot",
            destination="ubuntu-prod",
            permission="ops",
            enabled=True,
            oneshot=True,
        )
        before = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(before["result"], "ALLOW")
        rc, _out, err = self._dispatch(["unset", "permission-group", "ops"])
        self.assertNotEqual(rc, 0)
        self.assertIn("still referenced", err)
        self.assertIn("ai-access allow-ops", err)
        self.assertIsNotNone(v24.get_permission_group(self.plane, "ops"))
        after = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(after["result"], "ALLOW")

    def test_ai_identity_delete_while_referenced_rejected(self):
        _seed_whitelist_rule(self.plane)
        before = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(before["result"], "ALLOW")
        rc, _out, err = self._dispatch(["unset", "ai-identity", "bot"])
        self.assertNotEqual(rc, 0)
        self.assertIn("still referenced", err)
        self.assertIn("ai-access allow-exec", err)
        self.assertIsNotNone(self.plane.get_principal("bot"))
        after = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(after["result"], "ALLOW")

    def test_same_name_recreate_does_not_revive_dangling_rule(self):
        """Immutable-ID semantics: recreating the public name must not reconnect old rules."""
        _seed_whitelist_rule(self.plane)
        row = self.plane.conn.execute(
            "SELECT id, permission_ref_id FROM ai_policy_rules WHERE name = 'allow-exec'"
        ).fetchone()
        old_perm_id = row["permission_ref_id"]
        # Simulate a dangling immutable ID (pre-fix fail-open hole) without violating FK:
        # point the rule at a retired ID, then remove the live Permission Object.
        self.plane.conn.execute(
            "UPDATE ai_policy_rules SET permission_ref_id = ? WHERE id = ?",
            ("perm_retired_dangling", row["id"]),
        )
        self.plane.conn.execute(
            "DELETE FROM permission_group_members WHERE permission_object_id = ?", (old_perm_id,)
        )
        self.plane.conn.execute(
            "DELETE FROM permission_object_members WHERE permission_object_id = ?", (old_perm_id,)
        )
        self.plane.conn.execute("DELETE FROM permission_objects WHERE id = ?", (old_perm_id,))
        self.plane.conn.commit()
        dangling = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(dangling["result"], "DENY")  # WHITELIST dangling ref => fail closed
        v24.set_permission_object(
            self.plane, "exec-only", permissions=["command-exec"], oneshot=True
        )
        new_obj = v24.get_permission_object(self.plane, "exec-only")
        self.assertNotEqual(new_obj["id"], old_perm_id)
        self.assertNotEqual(new_obj["id"], "perm_retired_dangling")
        still = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(still["result"], "DENY")
        rule = self.plane.conn.execute(
            "SELECT permission_ref_id FROM ai_policy_rules WHERE name = 'allow-exec'"
        ).fetchone()
        self.assertEqual(rule["permission_ref_id"], "perm_retired_dangling")


    def test_bundle_referenced_permission_group_delete_rejected_atomically(self):
        _seed_whitelist_rule(self.plane)
        v24.set_ai_access_rule(
            self.plane,
            "allow-ops",
            mode="whitelist",
            source="bot",
            destination="ubuntu-prod",
            permission="ops",
            enabled=True,
            oneshot=True,
        )
        before = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(before["result"], "ALLOW")
        yaml_text = """configurationBundle:
  context: server
  permissionGroups:
    - name: ops
      state: absent
"""
        with self.assertRaises(ControlPlaneError) as ctx:
            prepare_v24_plan(self.plane, yaml_text)
        self.assertIn("still referenced", str(ctx.exception))
        self.assertIsNotNone(v24.get_permission_group(self.plane, "ops"))
        after = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(after["result"], "ALLOW")

    def test_bundle_referenced_permission_object_delete_rejected_atomically(self):
        _seed_whitelist_rule(self.plane)
        yaml_text = """configurationBundle:
  context: server
  permissionObjects:
    - name: exec-only
      state: absent
"""
        with self.assertRaises(ControlPlaneError) as ctx:
            prepare_v24_plan(self.plane, yaml_text)
        self.assertIn("still referenced", str(ctx.exception))
        self.assertIsNotNone(v24.get_permission_object(self.plane, "exec-only"))
        after = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(after["result"], "ALLOW")

    def test_whitelist_remains_fail_closed_when_permission_missing(self):
        self.plane.set_ai_principal("bot", enabled=True)
        _verify(self.plane, "bot")
        v24.set_network_object(self.plane, "ubuntu-prod", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_permission_object(
            self.plane, "read-only", permissions=["host-info"], oneshot=True
        )
        v24.set_ai_access_rule(
            self.plane,
            "allow-read",
            mode="whitelist",
            source="bot",
            destination="ubuntu-prod",
            permission="read-only",
            enabled=True,
            oneshot=True,
        )
        allow = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="host-info"
        )
        self.assertEqual(allow["result"], "ALLOW")
        deny = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(deny["result"], "DENY")
        # Deleting the referenced Permission Object must be rejected (no fail-open hole)
        with self.assertRaises(ControlPlaneError):
            v24.unset_permission_object(self.plane, "read-only")
        still = v24.evaluate_ai_access_v24(
            self.plane, identity="bot", destination="ubuntu-prod", permission="host-info"
        )
        self.assertEqual(still["result"], "ALLOW")

    def test_unreferenced_permission_object_delete_allowed(self):
        v24.set_permission_object(
            self.plane, "unused", permissions=["host-info"], oneshot=True
        )
        rc, out, err = self._dispatch(["unset", "permission-object", "unused"])
        self.assertEqual(rc, 0, err)
        self.assertIn("deleted", out.lower())
        self.assertIsNone(v24.get_permission_object(self.plane, "unused"))


if __name__ == "__main__":
    unittest.main()
