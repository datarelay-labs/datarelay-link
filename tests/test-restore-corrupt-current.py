#!/usr/bin/env python3
"""F02: valid backup must restore even when live registry is corrupt."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load_restore():
    loader = SourceFileLoader("frp_restore_f02", str(ROOT / "tools" / "frp-restore"))
    spec = importlib.util.spec_from_loader("frp_restore_f02", loader)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def seed_valid_tree(root: Path, marker: str) -> None:
    for rel in (
        "etc/drlink/pki",
        "etc/frp",
        "var/lib/drlink",
        "var/lib/drlink/runtime",
        "var/lib/drlink/backups",
        "var/log/drlink",
        "usr/local/lib/drlink",
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)
    (root / "etc/drlink/config.json").write_text(
        json.dumps(
            {
                "public_ip": "192.0.2.10",
                "port_start": 6000,
                "port_end": 6098,
                "egress_listen_port": 6102,
                "allocator_listen_port": 6099,
                "registry_file": "/var/lib/drlink/registry.json",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "etc/drlink/version").write_text("PROJECT_VERSION=1.0.0\n", encoding="utf-8")
    for name in ("ca.key", "ca.crt", "server.key", "server.crt"):
        (root / "etc/drlink/pki" / name).write_text("%s-%s\n" % (marker, name), encoding="utf-8")
    (root / "etc/frp/frps.toml").write_text("bindPort = 443\n", encoding="utf-8")
    (root / "etc/frp/server_token").write_text("token-%s\n" % marker, encoding="utf-8")
    # Legacy registry may be empty/stale; F02 corrupts the *live* copy after backup.
    # DR membership comes from canonical runtime client-inventory projected below.
    (root / "var/lib/drlink/registry.json").write_text(
        json.dumps({"schema_version": 2, "clients": {}, "reserved": [], "marker": marker})
        + "\n",
        encoding="utf-8",
    )
    (root / "var/lib/drlink/access-control.json").write_text(
        json.dumps({"schema_version": 1, "access_lists": {}, "service_access": {}}) + "\n",
        encoding="utf-8",
    )
    (root / "var/lib/drlink/egress-control.json").write_text(
        json.dumps({"schema_version": 2, "egress_profiles": {}}) + "\n",
        encoding="utf-8",
    )
    (root / "var/lib/drlink/service-profiles.json").write_text(
        json.dumps({"schema_version": 1, "profiles": {}}) + "\n",
        encoding="utf-8",
    )
    for name in (
        "frp_control_locks.py",
        "frp_access_control.py",
        "frp_egress_control.py",
        "frp_service_profiles.py",
        "frp_infrastructure_ports.py",
        "frp_audit.py",
        "frp_state_paths.py",
        "drlink_control_db.py",
        "drlink_control_plane.py",
        "drlink_v24.py",
        "drlink_upgrade_reconcile.py",
    ):
        src = ROOT / "lib" / name
        if src.is_file():
            shutil.copy2(src, root / "usr/local/lib/drlink" / name)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    os.environ.setdefault("DRLINK_SKIP_ACTIVATION", "1")
    sys.path.insert(0, str(ROOT / "lib"))
    from drlink_control_plane import ControlPlane
    import product_fixtures  # noqa: E402,F401
    import drlink_upgrade_reconcile as UR
    import drlink_v24 as v24

    client_id = "client-" + marker
    plane = ControlPlane(str(root))
    try:
        v24.ensure_v2_schema(plane.conn)
        plane.conn.execute(
            "INSERT OR REPLACE INTO clients(id, label, hostname, created_at, updated_at) "
            "VALUES (?, ?, 'host', datetime('now'), datetime('now'))",
            (client_id, marker),
        )
        plane.conn.commit()
        # Canonical forensic membership for same-version DR (not the legacy registry).
        UR.project_client_inventory_from_control_plane(plane, root=str(root))
    finally:
        plane.close()


class CorruptCurrentRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "tree"
        self.root.mkdir()
        self.env = os.environ.copy()
        self.env["FRP_DEPLOY_TEST_ROOT"] = str(self.root)
        self.env["FRP_RESTORE_READY_TIMEOUT"] = "0.1"
        self.env["FRP_RESTORE_READY_INTERVAL"] = "0.05"
        self.mod = load_restore()
        self.handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        seed_valid_tree(self.root, "good")
        # Install tools into test root path resolution via FRP_DEPLOY_TEST_ROOT.
        tools = self.root / "usr/local/sbin"
        tools.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "tools" / "frp-backup", tools / "frp-backup")
        shutil.copy2(ROOT / "tools" / "frp-restore", tools / "frp-restore")
        # make_snapshot invokes sibling frp-backup next to frp-restore source.
        self.backup_tool = ROOT / "tools" / "frp-backup"
        self.restore_tool = ROOT / "tools" / "frp-restore"

    def tearDown(self):
        self.tmp.cleanup()

    def _make_valid_backup(self) -> Path:
        # Re-project inventory from the seeded DB so the archive carries
        # canonical forensic membership even when legacy registry clients={}.
        sys.path.insert(0, str(ROOT / "lib"))
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        import drlink_upgrade_reconcile as UR

        plane = ControlPlane(str(self.root))
        try:
            inv = UR.project_client_inventory_from_control_plane(plane, root=str(self.root))
            state = json.loads(inv.read_text(encoding="utf-8"))
            self.assertIn(
                "client-good",
                state.get("clients") or {},
                "canonical inventory must include seeded SQLite client before backup",
            )
        finally:
            plane.close()

        archive = Path(self.tmp.name) / "valid.tar.gz"
        proc = subprocess.run(
            [sys.executable, str(self.backup_tool), str(archive)],
            env=self.env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(archive.is_file())
        return archive

    def _client_label(self) -> str:
        sys.path.insert(0, str(ROOT / "lib"))
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        plane = ControlPlane(str(self.root))
        try:
            row = plane.conn.execute(
                "SELECT label FROM clients WHERE id LIKE 'client-%' ORDER BY id LIMIT 1"
            ).fetchone()
            return str(row[0]) if row else ""
        finally:
            plane.close()

    def test_valid_backup_valid_current(self):
        archive = self._make_valid_backup()
        # Mutate live DB after backup.
        sys.path.insert(0, str(ROOT / "lib"))
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        plane = ControlPlane(str(self.root))
        try:
            plane.conn.execute("UPDATE clients SET label='mutated'")
            plane.conn.commit()
        finally:
            plane.close()
        (self.root / "var/lib/drlink/registry.json").write_text(
            json.dumps({"schema_version": 2, "clients": {}, "reserved": [], "marker": "mutated"})
            + "\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(self.restore_tool), str(archive)],
            env=self.env,
            capture_output=True,
            text=True,
        )
        combined = proc.stdout + proc.stderr
        self.assertNotIn("staged registry failed invariant", combined)
        if proc.returncode == 0:
            self.assertEqual(self._client_label(), "good")
            self.assertFalse((self.root / "var/lib/drlink/registry.json").exists())

    def test_supported_restore_invalidates_pre_restore_bundle_revision(self):
        """The public DR path must not rewind the optimistic concurrency token."""
        archive = self._make_valid_backup()
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401

        plane = ControlPlane(str(self.root))
        try:
            plane.upsert_client("b" * 32, label="after-backup", hostname="after-backup")
            prior_authority_revision = plane.current_revision()
        finally:
            plane.close()
        proc = subprocess.run(
            [sys.executable, str(self.restore_tool), str(archive)],
            env=self.env, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        plane = ControlPlane(str(self.root))
        try:
            self.assertGreater(plane.current_revision(), prior_authority_revision)
            self.assertIsNone(plane.get_client("b" * 32))
        finally:
            plane.close()

    @unittest.skipUnless(os.geteuid()==0 and sys.platform.startswith("linux"),
                         "protected UEI restore requires local root")
    def test_uei_reviewed_restore_and_rollback_never_restore_execution_authority(self):
        from frp_server_config import persist_server_execution_approval,load_server_execution_record
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        from drlink_control_db import ControlPlaneError,has_uei_execution_state,uei_recovery_epoch
        import drlink_v24 as v24
        original=persist_server_execution_approval(self.root,expected_generation=None)
        plane=ControlPlane(str(self.root))
        try:
            plane.set_ai_principal("restore-bot",enabled=True)
            plane.rotate_ai_credential("restore-bot")
            principal=plane.get_principal("restore-bot")
            v24.set_permission_object(plane,"restore-ops",permissions=["command-exec"],oneshot=True)
            v24.set_ai_access_rule(plane,"restore-rule",source="restore-bot",destination="server:self",
                permission="restore-ops",paths=["/tmp/**"],execution={"mode":"host-default"},enabled=True,oneshot=True,confirm=True)
            with plane.batch():
                job=plane.enqueue_ai_job(principal_id=principal["id"],endpoint_object_id="fixture",
                    client_id="client-good",capability="exec",arguments={"command":"true"},patterns=["/tmp/**"],timeout=30)
            previous_revision=plane.current_revision()
        finally:plane.close()
        archive=self._make_valid_backup()
        import hashlib
        digest=hashlib.sha256(archive.read_bytes()).hexdigest()
        def invoke(*args,env=None):
            return subprocess.run([sys.executable,str(self.restore_tool),*args,str(archive)],
                env=env or self.env,capture_output=True,text=True,timeout=45)
        before=load_server_execution_record(self.root)
        blocked=invoke("--yes")
        self.assertNotEqual(blocked.returncode,0)
        self.assertIn("UEI_SECURITY_FLOOR",blocked.stderr)
        active=invoke("--yes","--withdraw-execution")
        self.assertNotEqual(active.returncode,0)
        self.assertIn("terminal or expired",active.stderr)
        self.assertEqual(load_server_execution_record(self.root),before)
        self.assertFalse((self.root/"var/lib/drlink/server-update-pending.json").exists())
        plane=ControlPlane(str(self.root))
        try:
            with plane.batch():
                plane.conn.execute("UPDATE ai_jobs SET status='expired' WHERE id=?",(job,))
                plane.conn.execute("UPDATE clients SET label='changed-after-backup' WHERE id='client-good'")
            plane.upsert_client("b"*32,label="new-client",hostname="new-client")
        finally:plane.close()
        sentinel=self.root/"var/lib/drlink/server-jobs/retained-receipt"
        sentinel.parent.mkdir();sentinel.write_bytes(b"durable-live-receipt")
        valid=invoke("--validate","--withdraw-execution")
        self.assertEqual(valid.returncode,0,valid.stdout+valid.stderr)
        self.assertEqual(load_server_execution_record(self.root),before)
        success=invoke("--yes","--withdraw-execution")
        self.assertEqual(success.returncode,0,success.stdout+success.stderr)
        def inspect(expected_label,prior_generation):
            record=load_server_execution_record(self.root)
            self.assertIsNone(record["profile"])
            self.assertNotEqual(record["generation"],prior_generation)
            plane=ControlPlane(str(self.root))
            try:
                self.assertTrue(has_uei_execution_state(plane.conn))
                self.assertEqual(uei_recovery_epoch(plane.conn),record["generation"])
                self.assertEqual(plane.get_client("client-good")["label"],expected_label)
                self.assertFalse(plane.get_principal("restore-bot")["enabled"])
                self.assertIsNone(plane.get_principal("restore-bot")["credential_hash"])
                self.assertEqual(plane.conn.execute("SELECT enabled FROM ai_policy_rules WHERE name='restore-rule'").fetchone()[0],0)
                self.assertFalse(plane.conn.execute("SELECT 1 FROM ai_jobs WHERE status IN ('queued','running')").fetchone())
                self.assertEqual(plane.conn.execute("SELECT uei_lease_revoked FROM ai_jobs WHERE id=?",(job,)).fetchone()[0],1)
                with self.assertRaisesRegex(ControlPlaneError,"Compatible account-bound"):
                    plane.assert_legacy_ai_claim_allowed("client-good")
                self.assertGreater(plane.current_revision(),previous_revision)
            finally:plane.close()
            self.assertEqual(sentinel.read_bytes(),b"durable-live-receipt")
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),digest)
            self.assertFalse((self.root/"var/lib/drlink/server-update-pending.json").exists())
            return record["generation"]
        generation=inspect("good",original["generation"])
        plane=ControlPlane(str(self.root))
        try:
            with plane.batch():
                plane.conn.execute("UPDATE clients SET label='before-failed-restore' WHERE id='client-good'")
        finally:plane.close()
        # Failure after data cutover: rollback restores network data but must
        # never restore pre-recovery AI approval or credentials.
        env=dict(self.env,FRP_RESTORE_HOOK_RESTART_FAIL="1")
        failed=invoke("--yes","--withdraw-execution",env=env)
        self.assertNotEqual(failed.returncode,0)
        self.assertIn("previous state was restored",failed.stderr)
        inspect("before-failed-restore",generation)

    def invoke(self, archive, *args):
        """The whole command in this process. Without root only the ownership of the approval file is taken as given."""
        import frp_server_config as config

        def read(root):
            path = Path(root) / "etc/drlink/config.json"
            info = path.stat()
            return path, json.loads(path.read_text()), (info.st_dev, info.st_ino, info.st_size,
                                                        info.st_mtime_ns, info.st_ctime_ns)

        out, err = io.StringIO(), io.StringIO()
        reader = contextlib.nullcontext() if os.geteuid() == 0 else \
            mock.patch.object(config, "_read_server_execution_config", read)
        with mock.patch.dict(os.environ, self.env), reader, \
                mock.patch.object(sys, "argv", ["frp-restore", *args, str(archive)]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.mod.main()
        return subprocess.CompletedProcess(args, code, out.getvalue(), err.getvalue())

    def test_a_lost_or_damaged_database_is_restored_without_execution_authority(self):
        archive = self._make_valid_backup()
        db = self.root / "var/lib/drlink/drlink.db"
        for damage in ("partly", "missing", "damaged"):
            with self.subTest(damage=damage):
                if damage == "partly":
                    # It opens and the first job can be read; another table cannot.
                    with contextlib.closing(sqlite3.connect(str(db))) as conn:
                        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                        size = conn.execute("PRAGMA page_size").fetchone()[0]
                        page = conn.execute("SELECT rootpage FROM sqlite_master WHERE name='clients'").fetchone()[0]
                    with open(db, "r+b") as fh:
                        fh.seek((page - 1) * size)
                        fh.write(b"\xff" * size)
                else:
                    for path in db.parent.glob("drlink.db*"):
                        path.unlink()
                if damage == "damaged":
                    db.write_bytes(b"not a database" * 100)
                refused = self.invoke(archive, "--yes")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("withdraw-execution", refused.stderr)
                done = self.invoke(archive, "--yes", "--withdraw-execution")
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(self._client_label(), "good")
                self.assertFalse((self.root / "var/lib/drlink/server-update-pending.json").exists())

    def test_an_interrupted_withdrawal_is_completed_by_the_same_command(self):
        archive = self._make_valid_backup()
        marker = self.root / "var/lib/drlink/server-update-pending.json"
        marker.write_text(json.dumps({"operation": "restore", "phase": "commit", "execution_recovery_epoch": "b" * 64}))
        self.assertNotEqual(self.invoke(archive, "--yes").returncode, 0)
        done = self.invoke(archive, "--yes", "--withdraw-execution")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(marker.exists())

    def test_a_restore_that_changed_nothing_leaves_nothing_to_recover(self):
        archive = self._make_valid_backup()
        with mock.patch.dict(os.environ, self.env), \
                mock.patch.object(self.mod, "assert_execution_restore_floor", return_value=True), \
                mock.patch.object(self.mod, "_stop_recovery_mcp", side_effect=self.mod.RestoreError("not stopped")), \
                mock.patch.object(sys, "argv", ["frp-restore", "--yes", "--withdraw-execution", str(archive)]):
            self.assertNotEqual(self.mod.main(), 0)
        self.assertFalse((self.root / "var/lib/drlink/server-update-pending.json").exists())
        self.assertEqual(self.invoke(archive, "--yes").returncode, 0)

    def test_an_interrupted_restore_returns_to_the_earlier_state(self):
        archive = self._make_valid_backup()
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        plane = ControlPlane(str(self.root))
        with plane.batch():
            plane.conn.execute("UPDATE clients SET label='later' WHERE id='client-good'")
        plane.close()
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=number), mock.patch.dict(os.environ, self.env), \
                    mock.patch.object(self.mod, "restart_services", side_effect=[lambda *_a, **_k: None]) as restart, \
                    mock.patch.object(self.mod.os, "dup2"), \
                    mock.patch.object(sys, "argv", ["frp-restore", "--yes", str(archive)]):
                interrupted = []

                def stop_once(*_args, **_kwargs):
                    if not interrupted:
                        interrupted.append(self._client_label())
                        os.kill(os.getpid(), number)
                        time.sleep(1)

                restart.side_effect = stop_once
                self.assertNotEqual(self.mod.main(), 0)
                self.assertEqual(interrupted, ["good"], "the files had been changed")
                self.assertEqual(self._client_label(), "later")
                self.assertFalse((self.root / "var/lib/drlink/server-update-pending.json").exists())
                self.assertEqual(signal.getsignal(number), self.handlers[number])

    def test_valid_backup_corrupted_registry(self):
        archive = self._make_valid_backup()
        # F02 condition: only the *live* legacy registry is corrupt. The valid
        # backup already carries canonical runtime client-inventory membership.
        (self.root / "var/lib/drlink/registry.json").write_text("{not-json", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(self.restore_tool), str(archive)],
            env=self.env,
            capture_output=True,
            text=True,
        )
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, combined)
        self.assertNotIn("staged registry failed invariant", combined)
        self.assertNotRegex(combined, r"staged registry failed")
        # Candidate DB applied; legacy registry purged.
        self.assertEqual(self._client_label(), "good")
        self.assertFalse((self.root / "var/lib/drlink/registry.json").exists())
        snaps = list((self.root / "var/lib/drlink/backups").glob("pre-restore-*.tar.gz"))
        self.assertTrue(snaps, "expected pre-restore snapshot")

    def test_restore_refuses_active_tls_issuance_before_snapshot(self):
        from frp_control_locks import acquire_tls_issuance_lock
        archive = self._make_valid_backup()
        before = self._client_label()
        snapshot_dir = self.root / "var/lib/drlink/backups"
        snapshots = list(snapshot_dir.glob("pre-restore-*"))
        with acquire_tls_issuance_lock(self.root):
            result = subprocess.run(
                [sys.executable, str(self.restore_tool), str(archive)],
                env=self.env, capture_output=True, text=True, timeout=15,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("TLS issuance", result.stderr)
        self.assertEqual(self._client_label(), before)
        self.assertEqual(list(snapshot_dir.glob("pre-restore-*")), snapshots)

    def test_valid_backup_missing_registry(self):
        archive = self._make_valid_backup()
        (self.root / "var/lib/drlink/registry.json").unlink(missing_ok=True)
        proc = subprocess.run(
            [sys.executable, str(self.restore_tool), str(archive)],
            env=self.env,
            capture_output=True,
            text=True,
        )
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, combined)
        self.assertNotIn("staged registry failed invariant", combined)
        self.assertEqual(self._client_label(), "good")

    def test_invalid_backup_rejected(self):
        bad = Path(self.tmp.name) / "bad.tar.gz"
        bad.write_text("not a tar\n", encoding="utf-8")
        before = self._client_label()
        proc = subprocess.run(
            [sys.executable, str(self.restore_tool), str(bad)],
            env=self.env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(self._client_label(), before)

    def test_classify_rollback_raw_corrupt(self):
        archive = self._make_valid_backup()
        # Corrupt live DB so raw pre-restore snapshot cannot pass semantic validation.
        (self.root / "var/lib/drlink/drlink.db").write_bytes(b"not-a-sqlite-db")
        snap = Path(self.tmp.name) / "snap.tar.gz"
        env = dict(self.env)
        env["FRP_BACKUP_RAW_SNAPSHOT"] = "1"
        env["FRP_BACKUP_ALREADY_LOCKED"] = "1"
        proc = subprocess.run(
            [sys.executable, str(self.backup_tool), str(snap)],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        kind, temp, extracted = self.mod.classify_rollback_snapshot(snap)
        self.assertEqual(kind, "RAW_CORRUPT")
        self.assertIsNone(temp)
        self.assertIsNone(extracted)
        del archive


if __name__ == "__main__":
    unittest.main()
