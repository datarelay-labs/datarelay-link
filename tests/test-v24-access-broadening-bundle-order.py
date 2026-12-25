#!/usr/bin/env python3
"""Packet 3: Access-broadening confirmation + Bundle dependency ordering.

Remote Access BLACKLIST broadening and restricted-plane WHITELIST narrowing
use explicit security-impact confirmation. Internet/AI BLACKLIST is rejected.
Bundle reports direct and indirect impact, and deletes Permission Group
before member Permission Object in one desired-state apply.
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

from drlink_control_plane import ConfirmationRequired, ControlPlane, ControlPlaneError
from drlink_configuration_bundle import _network_values_broaden
import drlink_control_cli as cli
import drlink_v24 as v24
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


class AccessBroadeningBundleOrder(unittest.TestCase):
    def test_malformed_network_values_are_conservatively_classified_as_broadening(self):
        self.assertTrue(_network_values_broaden(["not-a-network"], ["10.0.0.0/8"]))
        self.assertTrue(_network_values_broaden(["10.0.0.0/8"], ["not-a-network"]))
        self.assertFalse(_network_values_broaden(["10.0.0.0/8"], ["10.1.0.0/16"]))

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-p3-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM"):
            os.environ.pop(key, None)

    def _dispatch(self, args):
        out = io.StringIO()
        err = io.StringIO()
        original_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("")
            with redirect_stdout(out), redirect_stderr(err):
                rc = cli.dispatch(list(args), root=self.tmp, plane=self.plane)
        finally:
            sys.stdin = original_stdin
        return rc, out.getvalue(), err.getvalue()

    def _seed_remote_blacklist(self, rule="block-ssh"):
        v24.set_network_object(self.plane, "src", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "dst", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            rule,
            mode="blacklist",
            source="src",
            destination="dst",
            service="ssh",
            enabled=True,
            oneshot=True,
        )

    def _seed_internet_whitelist(self, rule="allow-https"):
        v24.set_network_object(self.plane, "lan", type="ip", value="10.10.10.20", oneshot=True)
        v24.set_network_object(self.plane, "web", type="fqdn", value="example.com", oneshot=True)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, oneshot=True)
        v24.set_access_rule(
            self.plane,
            "internet",
            rule,
            mode="whitelist",
            source="lan",
            destination="web",
            service="https",
            enabled=True,
            oneshot=True,
        )

    def _seed_ai_whitelist(self, rule="allow-exec"):
        self.plane.set_ai_principal("bot", enabled=True)
        _verify(self.plane, "bot")
        v24.set_network_object(self.plane, "ubuntu-prod", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_permission_object(
            self.plane, "exec-only", permissions=["command-exec"], oneshot=True
        )
        v24.set_ai_access_rule(
            self.plane,
            rule,
            mode="whitelist",
            source="bot",
            destination="ubuntu-prod",
            permission="exec-only",
            enabled=True,
            oneshot=True,
        )

    def test_last_blacklist_rule_delete_requires_confirm_remote(self):
        self._seed_remote_blacklist()
        os.environ.pop("DRLINK_CONFIRM", None)
        rev_before = self.plane.current_revision()
        with self.assertRaises(ConfirmationRequired) as ctx:
            v24.unset_access_rule(self.plane, "remote", "block-ssh")
        self.assertTrue(ctx.exception.impact.get("access_broadened"))
        self.assertEqual(self.plane.current_revision(), rev_before)
        row = self.plane._get_rule("remote", "block-ssh")
        self.assertIsNotNone(row)

    def test_last_blacklist_rule_disable_requires_confirm_remote(self):
        self._seed_remote_blacklist()
        os.environ.pop("DRLINK_CONFIRM", None)
        rev_before = self.plane.current_revision()
        with self.assertRaises(ConfirmationRequired) as ctx:
            v24.set_access_rule(
                self.plane, "remote", "block-ssh", enabled=False, oneshot=True
            )
        self.assertTrue(ctx.exception.impact.get("access_broadened"))
        self.assertEqual(self.plane.current_revision(), rev_before)
        self.assertTrue(bool(self.plane._get_rule("remote", "block-ssh")["enabled"]))

    def test_restricted_planes_reject_blacklist(self):
        self._seed_internet_whitelist()
        self._seed_ai_whitelist()
        with self.assertRaises(ControlPlaneError) as ctx_i:
            v24.ensure_policy_mode(self.plane, "internet", "blacklist", oneshot=False)
        self.assertIn("WHITELIST", str(ctx_i.exception))
        with self.assertRaises(ControlPlaneError) as ctx_a:
            v24.ensure_policy_mode(self.plane, "ai", "blacklist", oneshot=False)
        self.assertIn("WHITELIST", str(ctx_a.exception))

    def test_last_whitelist_rule_disable_ai_requires_confirm(self):
        self._seed_ai_whitelist()
        os.environ.pop("DRLINK_CONFIRM", None)
        with self.assertRaises(ConfirmationRequired) as ctx:
            v24.set_ai_access_rule(
                self.plane,
                "allow-exec",
                source="bot",
                destination="ubuntu-prod",
                permission="exec-only",
                enabled=False,
                oneshot=True,
            )
        self.assertTrue(ctx.exception.impact.get("access_narrowed"))
        self.assertFalse(ctx.exception.impact.get("access_broadened"))

    def test_cancelled_confirmation_leaves_revision_unchanged_cli(self):
        self._seed_remote_blacklist()
        os.environ.pop("DRLINK_CONFIRM", None)
        rev_before = self.plane.current_revision()
        # Non-TTY cancel path via ConfirmationRequired → _run prints Cancelled
        # Simulate by calling dispatch without confirm; ConfirmationRequired is
        # caught inside _run when raised through CLI, but API path raises.
        # Use empty stdin cancel via _run semantics: env unset + no confirm.
        rc, out, err = self._dispatch(["unset", "remote-access", "block-ssh"])
        # Without TTY, _confirm_from_stdin returns False → cancelled
        self.assertEqual(rc, 1)
        self.assertIn("Cancelled", out)
        self.assertEqual(self.plane.current_revision(), rev_before)
        self.assertIsNotNone(self.plane._get_rule("remote", "block-ssh"))

    def test_bundle_last_blacklist_rule_delete_reports_impact(self):
        self._seed_remote_blacklist()
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  remoteAccess:
    mode: blacklist
    enforcement: enabled
    rules:
      - name: block-ssh
        state: absent
""",
        )
        text = "\n".join(plan.security_impact)
        self.assertIn("broadens", text.lower())
        self.assertIn("last BLACKLIST", text)
        os.environ.pop("DRLINK_CONFIRM", None)
        with self.assertRaises(ConfirmationRequired):
            apply_v24_plan(self.plane, plan)
        self.assertIsNotNone(self.plane._get_rule("remote", "block-ssh"))

    def test_bundle_last_whitelist_rule_disable_reports_impact(self):
        self._seed_internet_whitelist()
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  internetAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-https
        source: lan
        destination: web
        service: https
        enabled: false
""",
        )
        text = "\n".join(plan.security_impact)
        self.assertIn("narrows", text.lower())
        self.assertIn("DENY ALL", text)

    def test_bundle_referenced_permission_delete_fails_during_prepare(self):
        self._seed_ai_whitelist()
        rev_before = self.plane.current_revision()
        with self.assertRaises(ControlPlaneError) as ctx:
            prepare_v24_plan(
                self.plane,
                """configurationBundle:
  context: server
  permissionObjects:
    - name: exec-only
      state: absent
""",
            )
        self.assertIn("still referenced", str(ctx.exception).lower())
        self.assertIn("allow-exec", str(ctx.exception))
        self.assertEqual(self.plane.current_revision(), rev_before)
        self.assertIsNotNone(v24.get_permission_object(self.plane, "exec-only"))
        self.assertIsNotNone(
            self.plane.conn.execute(
                "SELECT id FROM ai_policy_rules WHERE name='allow-exec'"
            ).fetchone()
        )

    def test_bundle_rule_and_permission_dependency_delete_ordered(self):
        self._seed_ai_whitelist()
        rev_before = self.plane.current_revision()
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  permissionObjects:
    - name: exec-only
      state: absent
  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-exec
        state: absent
""",
        )
        ops = [(c["op"], c["kind"], c["name"]) for c in plan.mutating_changes]
        self.assertIn(("DELETE", "ai-access-rule", "allow-exec"), ops)
        self.assertIn(("DELETE", "permission-object", "exec-only"), ops)
        result = apply_v24_plan(self.plane, plan, confirm=True)
        self.assertEqual(result["status"], "APPLIED")
        self.assertIsNone(v24.get_permission_object(self.plane, "exec-only"))
        self.assertIsNone(
            self.plane.conn.execute(
                "SELECT id FROM ai_policy_rules WHERE name='allow-exec'"
            ).fetchone()
        )
        self.assertGreater(self.plane.current_revision(), rev_before)

    def test_bundle_permission_group_and_member_object_delete_ordered(self):
        v24.set_permission_object(
            self.plane, "exec", permissions=["command-exec"], oneshot=True
        )
        v24.set_permission_group(self.plane, "ops", members=["exec"], oneshot=True)
        rev_before = self.plane.current_revision()
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  permissionObjects:
    - name: exec
      state: absent
  permissionGroups:
    - name: ops
      state: absent
""",
        )
        ops = [(c["op"], c["kind"], c["name"]) for c in plan.mutating_changes]
        self.assertIn(("DELETE", "permission-object", "exec"), ops)
        self.assertIn(("DELETE", "permission-group", "ops"), ops)
        result = apply_v24_plan(self.plane, plan, confirm=True)
        self.assertEqual(result["status"], "APPLIED")
        self.assertIsNone(v24.get_permission_object(self.plane, "exec"))
        self.assertIsNone(v24.get_permission_group(self.plane, "ops"))
        self.assertGreater(self.plane.current_revision(), rev_before)

    def test_second_blacklist_rule_delete_needs_confirmation(self):
        self._seed_remote_blacklist("block-a")
        v24.set_access_rule(
            self.plane,
            "remote",
            "block-b",
            source="src",
            destination="dst",
            service="ssh",
            enabled=True,
            oneshot=True,
        )
        os.environ.pop("DRLINK_CONFIRM", None)
        # What only the deleted rule blocked is allowed afterwards, also when another one stays.
        with self.assertRaises(ConfirmationRequired):
            v24.unset_access_rule(self.plane, "remote", "block-a")
        v24.unset_access_rule(self.plane, "remote", "block-a", confirm=True)
        self.assertIsNone(self.plane._get_rule("remote", "block-a"))
        self.assertIsNotNone(self.plane._get_rule("remote", "block-b"))


if __name__ == "__main__":
    unittest.main()
