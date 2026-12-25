#!/usr/bin/env python3
"""Upgrade migration of a verified legacy Native Server execution approval.

Disposable roots only. The migration may carry over exactly the approval the
operator already applied (managed drop-in plus its applied rollout receipt and
effective AI Access rules); it must never create, widen or overwrite one.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

DROPIN = "etc/systemd/system/drlink-mcp-bridge.service.d/zz-native-full-control.conf"
RECEIPT_DIR = "var/backups/drlink-native-mcp/20261001T000000-0123456789ab-abcdef12"


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                     "protected Server approval fixture requires Linux root")
class ExecutionApprovalMigrationTests(unittest.TestCase):
    def setUp(self):
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        self.dispatch = dispatch
        self.temp = tempfile.TemporaryDirectory(prefix="uei-migration-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / "work"
        self.work.mkdir()
        config = self.root / "etc/drlink/config.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"public_ip": "192.0.2.1", "unrelated": {"keep": True}}))
        config.chmod(0o600)
        self.config = config
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(self.plane.close)
        self.cli("set", "permission-object", "fixture-all", "permissions",
                 "host-info,process-read,file-read,file-write,file-upload,file-download,command-exec")
        for name in ("approved-id", "revoked-id", "disabled-id", "stranger-id"):
            self.plane.set_ai_principal(name, enabled=True)
            self.cli("set", "ai-identity", name, "rotate")
        for name in ("approved", "revoked", "disabled"):
            self.cli("set", "ai-access", name + "-rule", "source", name + "-id", "destination",
                     "server:self", "permission", "fixture-all", "paths", str(self.work) + "/**", "enabled")
        self.plane.set_ai_principal("revoked-id", enabled=False)
        self.cli("set", "ai-access", "disabled-rule", "disabled")
        self.write_profile()

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"}):
            result = self.dispatch(list(args), root=str(self.root))
        self.assertEqual(result, 0, out.getvalue() + err.getvalue())

    def write_profile(self, values=None, receipt="applied", receipt_hash=None):
        settings = {
            "SELF_ENABLED": "1", "LOCAL_EXEC_ENABLED": "1", "FULL_CONTROL_ENABLED": "1",
            "EXEC_USER": "root", "ALLOWED_ROOTS": str(self.work), "DEFAULT_CWD": str(self.work),
            "ADMIN_ENABLED": "1"}
        settings.update(values or {})
        text = "# Managed by operator-native-mcp-full-control.py; see rollout receipt.\n[Service]\n"
        text += "".join('Environment="DRLINK_MCP_SERVER_%s=%s"\n' % item for item in settings.items())
        text += 'Environment="DRLINK_MCP_OAUTH_OPERATOR_IDENTITY=approved-id"\n'
        path = self.root / DROPIN
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o644)
        digest = hashlib.sha256(text.encode()).hexdigest()
        if receipt:
            folder = self.root / RECEIPT_DIR
            folder.mkdir(parents=True, exist_ok=True)
            os.chmod(self.root / "var/backups/drlink-native-mcp", 0o700)
            folder.chmod(0o700)
            body = {"version": 1, "service": "drlink-mcp-bridge.service", "status": receipt,
                    "files": {DROPIN: {"before": None, "after": receipt_hash or digest}}}
            (folder / "receipt.json").write_text(json.dumps(body))
            (folder / "receipt.json").chmod(0o600)

    def rule_binding(self, name):
        row = self.plane.conn.execute("SELECT execution_json FROM ai_policy_rules WHERE name=?",
                                      (name,)).fetchone()
        return None if row["execution_json"] is None else json.loads(row["execution_json"])

    def decision(self, identity, profile):
        import drlink_v24 as v24
        return v24.resolve_ai_execution_grant(
            self.plane, identity=identity, destination=v24.SERVER_SELF_TARGET, capability="exec",
            local_accounts=["root"], operand=str(self.work), approved_profile=profile)["action"]

    def migrate(self, snapshot=None):
        from frp_server_config import migrate_legacy_server_execution_approval
        return migrate_legacy_server_execution_approval(self.root, snapshot=snapshot)

    def assert_nothing_created(self, result):
        from frp_server_config import load_server_execution_record
        self.assertEqual(result["status"], "REFUSED", result)
        self.assertIsNone(load_server_execution_record(self.root))
        self.assertNotIn("server_execution_identity", json.loads(self.config.read_text()))
        self.assertIsNone(self.rule_binding("approved-rule"))

    def test_verified_approval_is_carried_over_without_widening(self):
        from frp_server_config import load_server_execution_record
        before = self.decision("approved-id", None)
        self.assertEqual(before, "DENY")  # unbound legacy rule is not honoured by the new model
        result = self.migrate()
        self.assertEqual(result["status"], "MIGRATED", result)
        record = load_server_execution_record(self.root)
        profile = record["profile"]
        self.assertEqual(profile["default"], "root")
        self.assertEqual(sorted(profile["accounts"]), ["root"])
        account = profile["accounts"]["root"]
        self.assertEqual((account["roots"], account["cwd"], account["administrative"]),
                         ([str(self.work)], str(self.work), True))
        self.assertEqual(json.loads(self.config.read_text())["unrelated"], {"keep": True})
        self.assertEqual(self.decision("approved-id", profile), "ALLOW")
        # Revoked, disabled and never-approved identities stay denied.
        for identity in ("revoked-id", "disabled-id", "stranger-id"):
            self.assertEqual(self.decision(identity, profile), "DENY", identity)
        self.assertEqual(self.rule_binding("approved-rule"), {"accounts": ["root"], "default": "root"})
        for name in ("revoked-rule", "disabled-rule"):
            self.assertIsNone(self.rule_binding(name), name)

    def test_repeat_never_duplicates_or_overwrites(self):
        from frp_server_config import load_server_execution_record
        self.assertEqual(self.migrate()["status"], "MIGRATED")
        first = load_server_execution_record(self.root)
        raw = self.config.read_bytes()
        again = self.migrate()
        self.assertEqual(again["status"], "SKIPPED", again)
        self.assertEqual(load_server_execution_record(self.root), first)
        self.assertEqual(self.config.read_bytes(), raw)

    def test_owner_withdrawal_is_not_reapproved(self):
        from frp_server_config import load_server_execution_record, persist_server_execution_approval
        self.assertEqual(self.migrate()["status"], "MIGRATED")
        generation = load_server_execution_record(self.root)["generation"]
        withdrawn = persist_server_execution_approval(self.root, expected_generation=generation)
        again = self.migrate()
        self.assertEqual(again["status"], "SKIPPED", again)
        self.assertEqual(load_server_execution_record(self.root), withdrawn)
        self.assertIsNone(withdrawn["profile"])

    def test_missing_expired_or_changed_evidence_creates_nothing(self):
        (self.root / DROPIN).unlink()
        self.assert_nothing_created(self.migrate())
        self.write_profile(receipt="rolled_back")
        self.assert_nothing_created(self.migrate())
        self.write_profile(receipt_hash="0" * 64)
        self.assert_nothing_created(self.migrate())
        self.write_profile()
        (self.root / DROPIN).write_text((self.root / DROPIN).read_text() + "# edited after rollout\n")
        self.assert_nothing_created(self.migrate())
        self.write_profile()
        (self.root / RECEIPT_DIR / "receipt.json").unlink()
        self.assert_nothing_created(self.migrate())

    def test_conflicting_profile_creates_nothing(self):
        self.write_profile({"ADMIN_ENABLED": "0"})
        self.assert_nothing_created(self.migrate())
        self.write_profile({"EXEC_USER": "no-such-account-uei"})
        self.assert_nothing_created(self.migrate())

    def test_no_effective_grant_or_expired_grant_creates_nothing(self):
        self.plane.conn.execute("UPDATE ai_policy_rules SET expires_at='2000-01-01T00:00:00Z' WHERE name='approved-rule'")
        self.plane.conn.commit()
        self.assert_nothing_created(self.migrate())
        self.plane.conn.execute("UPDATE ai_policy_rules SET expires_at=NULL WHERE name='approved-rule'")
        self.plane.conn.commit()
        self.plane.set_ai_principal("approved-id", enabled=False)
        self.assert_nothing_created(self.migrate())

    def test_snapshot_rollback_is_scoped_to_the_migration_it_owns(self):
        import frp_install_txn as txn
        from frp_server_config import (ConfigError, load_server_execution_record,
                                       persist_server_execution_approval)
        snapshot = self.root / "snapshot"
        snapshot.mkdir(mode=0o700)
        txn.snapshot(self.root, snapshot)
        before = self.config.read_bytes()
        self.assertEqual(self.migrate(snapshot)["status"], "MIGRATED")
        migrated = load_server_execution_record(self.root)
        self.assertIsNotNone(migrated)
        txn.restore(self.root, snapshot)  # installer-owned rollback, no MCP involved
        self.assertEqual(self.config.read_bytes(), before)
        self.assertIsNone(load_server_execution_record(self.root))
        # A second upgrade starts clean: one new record, bindings not duplicated.
        self.assertEqual(self.migrate(snapshot)["status"], "MIGRATED")
        current = load_server_execution_record(self.root)
        self.assertNotEqual(current["generation"], migrated["generation"])
        # Once the owner changes the approval, the snapshot may not undo it.
        persist_server_execution_approval(self.root, expected_generation=current["generation"])
        with self.assertRaisesRegex(ConfigError, "UEI_SECURITY_FLOOR"):
            txn.restore(self.root, snapshot)
        self.assertIsNone(load_server_execution_record(self.root)["profile"])
        # A snapshot that did not migrate anything keeps the existing floor.
        other = self.root / "other"
        other.mkdir(mode=0o700)
        txn.snapshot(self.root, other)
        with self.assertRaisesRegex(ConfigError, "UEI_SECURITY_FLOOR"):
            txn.restore(self.root, other)

    def test_cli_reports_status_and_owner_action(self):
        from frp_server_config import _migration_cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(_migration_cli(["migrate-execution-approval", "--root", str(self.root)]), 0)
        self.assertIn("EXECUTION_APPROVAL_MIGRATION=MIGRATED", out.getvalue())
        (self.root / DROPIN).unlink()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _migration_cli(["migrate-execution-approval", "--root", str(self.root)])
        self.assertIn("EXECUTION_APPROVAL_MIGRATION=SKIPPED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
