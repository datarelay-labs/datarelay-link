#!/usr/bin/env python3
"""Server execution approval record: load rules, restore authority, floor, config write guard.

The record lives in etc/drlink/config.json as ``server_execution_identity`` and is
{machine_id, generation, profile}. ``profile`` None is an explicit, durable withdrawal.
Nothing here touches real systemd or a real /etc; every case uses a temporary root.
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))
os.environ["FRP_SERVER_TEST_ROOT"] = "/nonexistent-test-root"

import drlink_control_db  # noqa: E402
import frp_install_txn  # noqa: E402
import frp_server_config as cfg  # noqa: E402

MACHINE_ID = Path("/etc/machine-id").read_text().strip()
GEN1, GEN2 = "1" * 64, "2" * 64
LIB = "usr/local/lib/drlink"
CONTROL_DB = LIB + "/drlink_control_db.py"


def _fake_read(root):
    path = Path(root or "/") / "etc/drlink/config.json"
    try:
        config = json.loads(path.read_text())
    except ValueError as exc:
        raise cfg.UnreadableLiveConfig("config.json is not valid JSON") from exc
    st = path.stat()
    return path, config, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def active_profile(generation, work):
    entry = {"identity": {"name": "developer", "uid": 1000, "gid": 1000, "home": "/home/developer",
                          "groups": [1000], "shell": "/bin/sh", "source": "a" * 64},
             "administrative": False, "roots": [str(work)], "cwd": str(work)}
    return {"version": 1, "generation": generation, "default": "developer",
            "accounts": {"developer": entry}}


def record(generation, profile=None, machine=MACHINE_ID):
    return {"machine_id": machine, "generation": generation, "profile": profile}


def write(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, mode)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="frp-approval."))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        self.work = self.tmp / "work"
        self.work.mkdir()
        patcher = mock.patch.object(cfg, "_read_server_execution_config", _fake_read)
        patcher.start()
        self.addCleanup(patcher.stop)

    def live(self, rec, **extra):
        config = {"public_host": "h.example"}
        config.update(extra)
        if rec is not None:
            config["server_execution_identity"] = rec
        write(self.root / "etc/drlink/config.json", json.dumps(config, sort_keys=True) + "\n")

    def snapshot(self, rec, floor=drlink_control_db.UEI_SECURITY_FLOOR, with_config=True):
        dest = self.tmp / "snap"
        shutil.rmtree(dest, ignore_errors=True)
        files = dest / "files"
        files.mkdir(parents=True)
        if with_config:
            config = {"public_host": "h.example"}
            if rec is not None:
                config["server_execution_identity"] = rec
            write(files / "etc/drlink/config.json", json.dumps(config, sort_keys=True) + "\n")
        if floor is not None:
            text = (ROOT / "lib/drlink_control_db.py").read_text().replace(
                "UEI_SECURITY_FLOOR = %d" % drlink_control_db.UEI_SECURITY_FLOOR,
                "UEI_SECURITY_FLOOR = %d" % floor, 1)
            write(files / CONTROL_DB, text)
        meta = {"present": [{"path": "etc/drlink/config.json", "mode": 0o644}] if with_config else []}
        return dest, meta


class RecordLoadTests(Base):
    def test_missing_record_is_legacy_none(self):
        self.live(None)
        self.assertIsNone(cfg.load_server_execution_record(self.root))
        self.assertFalse(cfg.server_execution_floor_required(self.root))

    def test_withdrawn_record_is_a_durable_denial_not_legacy(self):
        self.live(record(GEN1))
        loaded = cfg.load_server_execution_record(self.root)
        self.assertEqual(loaded, record(GEN1))
        self.assertIsNone(loaded["profile"])
        self.assertTrue(cfg.server_execution_floor_required(self.root))

    def test_active_record_must_carry_a_profile_of_the_same_generation(self):
        self.live(record(GEN1, active_profile(GEN2, self.work)))
        with self.assertRaises(cfg.ConfigError):
            cfg.load_server_execution_record(self.root)
        self.live(record(GEN1, active_profile(GEN1, self.work)))
        self.assertEqual(cfg.load_server_execution_record(self.root)["generation"], GEN1)

    def test_record_for_another_machine_is_invalid(self):
        self.live(record(GEN1, machine="f" * 32))
        with self.assertRaises(cfg.ConfigError):
            cfg.load_server_execution_record(self.root)

    def test_unknown_field_or_malformed_generation_is_invalid(self):
        bad = record(GEN1)
        bad["extra"] = True
        self.live(bad)
        with self.assertRaises(cfg.ConfigError):
            cfg.load_server_execution_record(self.root)
        self.live(record("short"))
        with self.assertRaises(cfg.ConfigError):
            cfg.load_server_execution_record(self.root)

    def test_invalid_record_never_reads_as_legacy_none(self):
        self.live(record("short"))
        with self.assertRaises(cfg.ConfigError):
            cfg.server_execution_floor_required(self.root)


class RealReaderTests(unittest.TestCase):
    def test_world_writable_config_is_refused(self):
        tmp = Path(tempfile.mkdtemp(prefix="frp-approval-real."))
        self.addCleanup(shutil.rmtree, tmp, True)
        write(tmp / "etc/drlink/config.json", "{}\n", 0o666)
        with self.assertRaises(cfg.ConfigError):
            cfg._read_server_execution_config(tmp)


class PayloadFloorTests(Base):
    def payload(self, floor):
        payload = self.tmp / "payload"
        shutil.rmtree(payload, ignore_errors=True)
        text = (ROOT / "lib/drlink_control_db.py").read_text().replace(
            "UEI_SECURITY_FLOOR = %d" % drlink_control_db.UEI_SECURITY_FLOOR,
            "UEI_SECURITY_FLOOR = %d" % floor, 1)
        write(payload / CONTROL_DB, text)
        return payload

    def test_floor_constant_is_read_without_importing_the_payload(self):
        payload = self.payload(drlink_control_db.UEI_SECURITY_FLOOR)
        self.assertEqual(drlink_control_db.payload_floor_constant(payload / CONTROL_DB),
                         drlink_control_db.UEI_SECURITY_FLOOR)
        self.assertEqual(drlink_control_db.payload_floor_constant(payload / "missing.py"), 0)

    def test_lower_floor_is_refused_once_an_approval_record_is_retained(self):
        self.live(record(GEN1))
        with self.assertRaises(cfg.ConfigError) as ctx:
            cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
        self.assertIn("UEI_SECURITY_FLOOR", str(ctx.exception))
        cfg.assert_server_execution_payload_compatible(
            self.root, self.payload(drlink_control_db.UEI_SECURITY_FLOOR))

    def test_floor_is_not_enforced_before_any_approval_exists(self):
        self.live(None)
        cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))


class RestoreAuthorityTests(Base):
    def check(self, snap_rec, **kw):
        dest, meta = self.snapshot(snap_rec, **kw)
        return frp_install_txn.assert_restore_authority(self.root, dest, meta)

    def test_no_approval_anywhere_is_allowed(self):
        self.live(None)
        self.check(None)

    def test_same_generation_withdrawn_is_allowed(self):
        self.live(record(GEN1))
        self.check(record(GEN1))

    def test_same_generation_active_is_allowed(self):
        rec = record(GEN1, active_profile(GEN1, self.work))
        self.live(rec)
        self.check(rec)

    def test_snapshot_from_another_generation_is_refused(self):
        self.live(record(GEN2))
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check(record(GEN1))
        self.assertIn("approval generation", str(ctx.exception))

    def test_withdrawn_approval_is_not_restored_from_an_active_snapshot(self):
        self.live(record(GEN2))
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check(record(GEN1, active_profile(GEN1, self.work)))
        self.assertIn("approval generation", str(ctx.exception))

    def test_snapshot_without_a_record_cannot_erase_a_retained_one(self):
        self.live(record(GEN1))
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check(None)
        self.assertIn("UEI_SECURITY_FLOOR", str(ctx.exception))

    def test_restore_cannot_create_an_approval_that_does_not_exist_live(self):
        self.live(None)
        with self.assertRaises(cfg.ConfigError):
            self.check(record(GEN1, active_profile(GEN1, self.work)))

    def test_software_below_the_floor_is_refused(self):
        self.live(record(GEN1))
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check(record(GEN1), floor=1)
        self.assertIn("UEI_SECURITY_FLOOR", str(ctx.exception))

    def test_snapshot_without_control_software_is_below_the_floor(self):
        self.live(record(GEN1))
        with self.assertRaises(cfg.ConfigError):
            self.check(record(GEN1), floor=None)

    def test_unreadable_live_record_fails_closed(self):
        self.live(record("short"))
        with self.assertRaises(cfg.ConfigError):
            self.check(record(GEN1))

    def test_restore_applies_nothing_when_refused(self):
        self.live(record(GEN2))
        write(self.root / "etc/drlink/marker", "live\n")
        dest, meta = self.snapshot(record(GEN1))
        write(dest / "files/etc/drlink/marker", "snapshot\n")
        meta["present"].append({"path": "etc/drlink/marker", "mode": 0o644})
        (dest / "metadata.json").write_text(json.dumps(meta))
        with self.assertRaises(cfg.ConfigError):
            frp_install_txn.restore(self.root, dest)
        self.assertEqual((self.root / "etc/drlink/marker").read_text(), "live\n")

    def test_restore_applies_when_authority_checks_pass(self):
        self.live(record(GEN1))
        write(self.root / "etc/drlink/marker", "live\n")
        dest, meta = self.snapshot(record(GEN1))
        write(dest / "files/etc/drlink/marker", "snapshot\n")
        meta["present"].append({"path": "etc/drlink/marker", "mode": 0o644})
        (dest / "metadata.json").write_text(json.dumps(meta))
        frp_install_txn.restore(self.root, dest)
        self.assertEqual((self.root / "etc/drlink/marker").read_text(), "snapshot\n")


class CorruptLiveConfigTests(Base):
    """A destroyed live config.json is the very case restore exists to repair.

    The live approval state is then unknown, so a restore may bring back only
    what cannot widen anything: no record, or a withdrawal. It may never bring
    back an active approval over a state it cannot read.
    """

    def corrupt(self):
        write(self.root / "etc/drlink/config.json", "{ not json")

    def check(self, snap_rec):
        dest, meta = self.snapshot(snap_rec, floor=None)
        return frp_install_txn.assert_restore_authority(self.root, dest, meta)

    def test_snapshot_without_a_record_may_repair_a_corrupt_config(self):
        self.corrupt()
        self.check(None)

    def test_snapshot_with_a_withdrawal_may_repair_a_corrupt_config(self):
        self.corrupt()
        self.check(record(GEN1))

    def test_snapshot_with_an_active_approval_is_refused_over_a_corrupt_config(self):
        self.corrupt()
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check(record(GEN1, active_profile(GEN1, self.work)))
        self.assertIn("cannot be read", str(ctx.exception))

    def test_other_read_failures_still_refuse_every_restore(self):
        self.live(record("short"))  # parses, but the record is malformed
        with self.assertRaises(cfg.ConfigError):
            self.check(None)

    def test_a_corrupt_config_does_not_make_the_record_loader_return_none(self):
        self.corrupt()
        with self.assertRaises(cfg.UnreadableLiveConfig):
            cfg.load_server_execution_record(self.root)


class CorruptSnapshotConfigTests(Base):
    """A snapshot taken of an already damaged config.json carries no readable record."""

    def check(self):
        dest, meta = self.snapshot(None, floor=None)
        write(dest / "files/etc/drlink/config.json", "{ not json")
        return frp_install_txn.assert_restore_authority(self.root, dest, meta)

    def test_unreadable_snapshot_config_may_restore_where_no_approval_is_retained(self):
        self.live(None)
        self.check()

    def test_unreadable_snapshot_config_may_not_erase_a_retained_approval_record(self):
        self.live(record(GEN1))
        with self.assertRaises(cfg.ConfigError) as ctx:
            self.check()
        self.assertIn("UEI_SECURITY_FLOOR", str(ctx.exception))


class ConfigWriteGuardTests(Base):
    def path(self):
        return self.root / "etc/drlink/config.json"

    def test_ordinary_write_may_not_change_the_approval_record(self):
        self.live(record(GEN1))
        before = self.path().read_bytes()
        changed = json.loads(before)
        changed["server_execution_identity"] = record(GEN2)
        with self.assertRaises(cfg.ConfigError):
            cfg.atomic_write_config(self.path(), changed)
        self.assertEqual(self.path().read_bytes(), before)

    def test_ordinary_write_may_not_erase_the_approval_record(self):
        self.live(record(GEN1))
        before = self.path().read_bytes()
        erased = json.loads(before)
        del erased["server_execution_identity"]
        with self.assertRaises(cfg.ConfigError):
            cfg.atomic_write_config(self.path(), erased)
        self.assertEqual(self.path().read_bytes(), before)

    def test_ordinary_write_may_not_introduce_an_approval_record(self):
        self.live(None)
        proposed = json.loads(self.path().read_text())
        proposed["server_execution_identity"] = record(GEN1)
        with self.assertRaises(cfg.ConfigError):
            cfg.atomic_write_config(self.path(), proposed)
        self.assertNotIn("server_execution_identity", json.loads(self.path().read_text()))

    def test_ordinary_write_that_keeps_the_record_is_unaffected(self):
        self.live(record(GEN1))
        updated = json.loads(self.path().read_text())
        updated["public_host"] = "other.example"
        cfg.atomic_write_config(self.path(), updated)
        reread = json.loads(self.path().read_text())
        self.assertEqual(reread["public_host"], "other.example")
        self.assertEqual(reread["server_execution_identity"], record(GEN1))

    def test_declared_transition_changes_the_record(self):
        self.live(record(GEN1))
        current = cfg.load_server_execution_record(self.root)
        proposed = json.loads(self.path().read_text())
        proposed["server_execution_identity"] = record(GEN2)
        cfg.atomic_write_config(self.path(), proposed, _execution_transition=(current, record(GEN2)))
        self.assertEqual(json.loads(self.path().read_text())["server_execution_identity"], record(GEN2))

    def test_transition_that_does_not_match_the_write_is_refused(self):
        self.live(record(GEN1))
        current = cfg.load_server_execution_record(self.root)
        proposed = json.loads(self.path().read_text())
        proposed["server_execution_identity"] = record(GEN2)
        with self.assertRaises(cfg.ConfigError):
            cfg.atomic_write_config(self.path(), proposed, _execution_transition=(current, record("3" * 64)))

    def test_stale_transition_is_refused(self):
        self.live(record(GEN2))
        proposed = json.loads(self.path().read_text())
        proposed["server_execution_identity"] = record("3" * 64)
        with self.assertRaises(cfg.ConfigError):
            cfg.atomic_write_config(self.path(), proposed,
                                    _execution_transition=(record(GEN1), record("3" * 64)))


class OperatorWriterTests(Base):
    def test_writer_requires_the_local_operator(self):
        self.live(None)
        with mock.patch.object(os, "geteuid", return_value=1000):
            with self.assertRaises(cfg.ConfigError):
                cfg.persist_server_execution_approval(self.root, expected_generation=None)

    def test_withdrawal_allocates_a_fresh_generation_and_is_durable(self):
        self.live(None)
        with mock.patch.object(os, "geteuid", return_value=0):
            first = cfg.persist_server_execution_approval(self.root, expected_generation=None)
            self.assertIsNone(first["profile"])
            self.assertRegex(first["generation"], "^[0-9a-f]{64}$")
            second = cfg.persist_server_execution_approval(
                self.root, expected_generation=first["generation"])
        self.assertNotEqual(first["generation"], second["generation"])
        self.assertEqual(cfg.load_server_execution_record(self.root), second)

    def test_writer_refuses_a_stale_expected_generation(self):
        self.live(record(GEN1))
        with mock.patch.object(os, "geteuid", return_value=0):
            with self.assertRaises(cfg.ConfigError):
                cfg.persist_server_execution_approval(self.root, expected_generation=GEN2)
        self.assertEqual(cfg.load_server_execution_record(self.root), record(GEN1))


class RestoreCliAuthorityTests(Base):
    """`system restore` (tools/frp-restore) applies the same record rules to the archive payload."""

    @classmethod
    def restore_module(cls):
        loader = importlib.machinery.SourceFileLoader("frp_restore_uei", str(ROOT / "tools" / "frp-restore"))
        spec = importlib.util.spec_from_loader("frp_restore_uei", loader)
        module = importlib.util.module_from_spec(spec)
        loader.exec_module(module)
        return module

    def staged(self, rec):
        extracted = self.tmp / "extracted"
        shutil.rmtree(extracted, ignore_errors=True)
        config = {"public_host": "h.example"}
        if rec is not None:
            config["server_execution_identity"] = rec
        write(extracted / "payload/etc/drlink/config.json", json.dumps(config) + "\n")
        return extracted

    def test_same_state_backup_restores(self):
        module = self.restore_module()
        self.live(record(GEN1))
        module.assert_restore_execution_authority(self.root, self.staged(record(GEN1)))

    def test_backup_without_any_approval_restores_onto_a_tree_without_one(self):
        module = self.restore_module()
        self.live(None)
        module.assert_restore_execution_authority(self.root, self.staged(None))

    def test_backup_with_another_generation_is_refused(self):
        module = self.restore_module()
        self.live(record(GEN2))
        with self.assertRaises(module.RestoreError) as ctx:
            module.assert_restore_execution_authority(self.root, self.staged(record(GEN1)))
        self.assertIn("approval generation", str(ctx.exception))

    def test_backup_cannot_erase_a_retained_withdrawal(self):
        module = self.restore_module()
        self.live(record(GEN1))
        with self.assertRaises(module.RestoreError):
            module.assert_restore_execution_authority(self.root, self.staged(None))

    def test_backup_cannot_create_an_approval(self):
        module = self.restore_module()
        self.live(None)
        with self.assertRaises(module.RestoreError):
            module.assert_restore_execution_authority(
                self.root, self.staged(record(GEN1, active_profile(GEN1, self.work))))


if __name__ == "__main__":
    unittest.main()
