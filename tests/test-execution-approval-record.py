#!/usr/bin/env python3
"""Server execution approval record: load rules, restore authority, floor, config write guard.

The record lives in etc/drlink/config.json as ``server_execution_identity`` and is
{machine_id, generation, profile}. ``profile`` None is an explicit, durable withdrawal.
Nothing here touches real systemd or a real /etc; every case uses a temporary root.
"""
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
        raise cfg.ConfigError("config.json is not valid JSON") from exc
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


def software(base, floor, contract="current"):
    """The parts of a release tree that show how it enforces the approval record."""
    text = (ROOT / "lib/drlink_control_db.py").read_text()
    declared = "UEI_SECURITY_FLOOR = %d" % drlink_control_db.UEI_SECURITY_FLOOR
    assert declared in text
    write(base / CONTROL_DB, text.replace(declared, "UEI_SECURITY_FLOOR = %d" % floor, 1))
    unit = (ROOT / "server/drlink-mcp-bridge.service").read_text()
    if contract == "current":
        write(base / LIB / "drlink_mcp_control.py", "UEI_SECURITY_FLOOR = %d\n" % floor)
    else:
        write(base / LIB / "drlink_mcp_control.py", "EXIT_CONFIG = 78\n")
        unit = unit.replace("WatchdogSec=6s", "WatchdogSec=15")
        unit = unit.replace("Environment=DRLINK_MCP_NATIVE_OWNER_UNIT=drlink-mcp-bridge.service\n", "")
        if contract == "prior":
            write(base / LIB / "drlink_mcp_full_control.py", "def server_execution_approval(root):\n    pass\n")
    write(base / "etc/systemd/system/drlink-mcp-bridge.service", unit)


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

    def snapshot(self, rec, floor=drlink_control_db.UEI_SECURITY_FLOOR, with_config=True, contract="current"):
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
            software(files, floor, contract)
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
    def payload(self, floor, contract="current"):
        payload = self.tmp / "payload"
        shutil.rmtree(payload, ignore_errors=True)
        software(payload, floor, contract)
        return payload

    def test_a_failed_or_undone_upgrade_can_return_to_the_first_release_with_records(self):
        # That release declares its floor in one module and uses another watchdog, but it reads the
        # same record and denies after a withdrawal. Refusing it would strand a failed upgrade.
        floor = drlink_control_db.UEI_SECURITY_FLOOR
        self.live(record(GEN1))
        cfg.assert_server_execution_payload_compatible(self.root, self.payload(floor, "prior"))
        for broken in ((floor - 1, "prior"), (floor, "unknown")):
            with self.subTest(broken=broken), self.assertRaises(cfg.ConfigError):
                cfg.assert_server_execution_payload_compatible(self.root, self.payload(*broken))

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

    def test_a_failed_first_installation_can_be_undone_but_an_approval_keeps_the_floor(self):
        nothing = self.tmp / "nothing"
        nothing.mkdir()
        with mock.patch.object(cfg, "server_execution_floor_required", return_value=True):  # its database remains
            self.live(None)
            cfg.assert_server_execution_payload_compatible(self.root, nothing)
            with self.assertRaises(cfg.ConfigError):
                cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
            self.live(record(GEN1))
            with self.assertRaises(cfg.ConfigError):
                cfg.assert_server_execution_payload_compatible(self.root, nothing)

    def test_floor_is_not_enforced_before_any_approval_exists(self):
        self.live(None)
        cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))


    def test_an_upgrade_without_any_approval_since_can_be_undone(self):
        """The first start of this release records the cutover by itself; that alone is nobody's decision."""
        from drlink_control_plane import ControlPlane
        self.live(None)
        plane = ControlPlane(str(self.root))
        try:
            for _start in range(2):
                with plane.batch():
                    drlink_control_db.activate_uei_global_cutover(plane.conn)
            self.assertTrue(cfg.server_execution_floor_required(self.root))
            cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
            with plane.batch():  # a Managed Host negotiates its approval, or a Rule names an account
                drlink_control_db.retain_uei_security_floor(plane.conn)
            with self.assertRaisesRegex(cfg.ConfigError, "UEI_SECURITY_FLOOR"):
                cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
            with plane.batch():  # and a later start does not forget it
                drlink_control_db.activate_uei_global_cutover(plane.conn)
            with self.assertRaisesRegex(cfg.ConfigError, "UEI_SECURITY_FLOOR"):
                cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
        finally:
            plane.close()

    def test_an_authority_from_before_the_cutover_keeps_the_floor(self):
        from drlink_control_plane import ControlPlane
        self.live(None)
        plane = ControlPlane(str(self.root))
        try:
            with plane.batch():
                drlink_control_db.retain_uei_security_floor(plane.conn)
                drlink_control_db.activate_uei_global_cutover(plane.conn)
            with self.assertRaisesRegex(cfg.ConfigError, "UEI_SECURITY_FLOOR"):
                cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))
        finally:
            plane.close()


class InheritedExecutionTests(Base):
    """An upgrade keeps the AI operations that were allowed before it, and nothing more."""
    payload = PayloadFloorTests.payload

    def setUp(self):
        super().setUp()
        from drlink_control_plane import ControlPlane
        self.live(None)
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(self.plane.close)
        self.enroll("a", "before")

    def enroll(self, letter, label):
        self.plane.upsert_client(letter * 32, label=label, hostname=label)

    def cutover(self):
        with self.plane.batch():
            drlink_control_db.activate_uei_global_cutover(self.plane.conn)

    def allowed(self, letter):
        return not drlink_control_db.uei_legacy_disabled(self.plane.conn, letter * 32)

    def test_only_hosts_enrolled_before_the_upgrade_go_on_as_before(self):
        self.cutover()
        self.enroll("b", "after")
        self.assertEqual((self.allowed("a"), self.allowed("b"), self.allowed("c")), (True, False, False))
        self.assertTrue(drlink_control_db.uei_legacy_disabled(self.plane.conn), "This Server itself is account-bound")
        self.cutover()  # every later start
        self.assertFalse(self.allowed("b"))
        self.assertEqual(self.plane.hosts_with_inherited_execution(), ["before"])

    def test_the_first_negotiation_of_a_host_ends_it_there(self):
        self.enroll("b", "other")
        self.cutover()
        with self.plane.batch():
            self.plane.conn.execute("UPDATE clients SET ai_execution_version=1 WHERE id=?", ("a" * 32,))
        self.assertEqual((self.allowed("a"), self.allowed("b")), (False, True))

    def test_a_restore_ends_it_everywhere(self):
        self.cutover()
        with self.plane.batch():
            self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES ('uei_recovery_epoch','1')")
        self.assertFalse(self.allowed("a"))

    def test_long_jobs_of_the_older_release_do_not_forbid_the_way_back(self):
        with self.plane.batch():
            self.plane.conn.execute(
                "INSERT INTO managed_job_reservations(job_id,principal_id,client_id,started_at,expires_at) "
                "VALUES ('mhj_1','p',?,'2026-12-01T00:00:00+00:00','2026-12-02T00:00:00+00:00')", ("a" * 32,))
        self.assertFalse(cfg.server_execution_floor_required(self.root))
        self.cutover()
        cfg.assert_server_execution_payload_compatible(self.root, self.payload(1))

    def test_going_back_and_upgrading_again_is_a_new_cutover(self):
        self.cutover()
        self.assertFalse(cfg.undo_unused_execution_cutover(self.root, self.payload(drlink_control_db.UEI_SECURITY_FLOOR)))
        self.assertTrue(cfg.undo_unused_execution_cutover(self.root, self.payload(1)))
        self.assertFalse(cfg.server_execution_floor_required(self.root))
        self.enroll("b", "enrolled-on-the-older-release")
        self.cutover()
        self.assertEqual((self.allowed("a"), self.allowed("b")), (True, True))
        with self.plane.batch():
            drlink_control_db.retain_uei_security_floor(self.plane.conn)
        self.assertFalse(cfg.undo_unused_execution_cutover(self.root, self.payload(1)), "an approval stays")
        self.assertTrue(cfg.server_execution_floor_required(self.root))


class InheritedAgentTests(unittest.TestCase):
    """The updated Agent goes on as before only when it replaced one that had no approvals."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="frp-inherited."))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.state = self.root / "etc/frp/client-state.json"
        self.lib = self.root / LIB

    def agent(self, floor, state):
        write(self.state, json.dumps(state), 0o600)
        for name in ("drlink_control_db.py", "drlink_v24_runtime.py", "drlink_ai_agent.py"):
            write(self.lib / name, "" if floor is None else "UEI_SECURITY_FLOOR = %d\n" % floor)

    def update(self):
        import drlink_v24_runtime as runtime
        kept = runtime.keep_inherited_execution(self.state, self.lib)
        self.assertEqual(runtime.runs_inherited_execution(self.root), kept)
        return kept

    def test_an_agent_without_approvals_is_carried_over(self):
        self.agent(None, {"machine_id": "a" * 32, "services": {"ssh": {"port": 22}}})
        self.assertTrue(self.update())
        self.assertTrue(self.update())
        state = json.loads(self.state.read_text())
        self.assertEqual(state["services"], {"ssh": {"port": 22}})
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_an_approval_or_a_withdrawal_or_a_newer_agent_is_not(self):
        self.agent(None, {"machine_id": "a" * 32, "execution_identity": None})
        self.assertFalse(self.update())
        self.agent(2, {"machine_id": "a" * 32})
        self.assertFalse(self.update())
        self.agent(None, {"machine_id": "a" * 32})
        write(self.lib / "drlink_control_db.py", "UEI_SECURITY_FLOOR = 2\n")  # the first release with approvals
        self.assertFalse(self.update())
        shutil.rmtree(self.lib)  # a new installation
        self.assertFalse(self.update())

    def test_the_agent_obeys_when_the_server_ended_it(self):
        import drlink_ai_agent
        import drlink_mgmt_sync
        self.agent(None, {"machine_id": "a" * 32})
        loop = drlink_ai_agent.AgentLoop(agent_root=str(self.root))
        calls = []

        def claim(**kwargs):
            calls.append(kwargs)
            raise drlink_ai_agent.ControlPlaneError("Compatible account-bound execution is required on this host")
        with mock.patch.object(drlink_mgmt_sync, "claim_ai_jobs_on_server", side_effect=claim):
            with self.assertRaises(drlink_ai_agent.ControlPlaneError):
                loop._claim()
        self.assertTrue(loop._account_bound_execution)
        self.assertNotIn("profile", calls[0])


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


class UnreadableConfigTests(Base):
    """An unreadable config.json hides the approval state, so nothing may be restored over it blindly."""

    def test_unreadable_live_config_refuses_every_software_restore(self):
        write(self.root / "etc/drlink/config.json", "{ not json")
        for rec in (None, record(GEN1), record(GEN1, active_profile(GEN1, self.work))):
            with self.subTest(rec=rec), self.assertRaises(ValueError):
                dest, meta = self.snapshot(rec)
                frp_install_txn.assert_restore_authority(self.root, dest, meta)

    def test_unreadable_snapshot_config_never_replaces_a_retained_record(self):
        self.live(record(GEN1))
        dest, meta = self.snapshot(None)
        write(dest / "files/etc/drlink/config.json", "{ not json")
        with self.assertRaises(ValueError):
            frp_install_txn.assert_restore_authority(self.root, dest, meta)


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


if __name__ == "__main__":
    unittest.main()
