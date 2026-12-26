#!/usr/bin/env python3
"""Native least-privilege Egress library traversal and public Bulk help regressions."""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
from unittest import mock
import grp
import pwd
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install-server.sh"
CATALOG_PATH = ROOT / "lib/frp_cli_final_commands.json"


class StaticPublicContract(unittest.TestCase):
    def test_bulk_enrollment_discoverable_under_context_help(self):
        rows = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        current = [x for x in rows if x.get("path") == ["set", "enrollment"]]
        self.assertEqual(len(current), 1)
        spec = current[0]
        self.assertIn("set enrollment bulk", spec["examples"])
        self.assertIn("bulk", spec["args"][0]["complete"])
        self.assertTrue(
            any(x.get("path") == ["set", "enrollment", "bulk"] for x in rows)
        )
        module_spec = importlib.util.spec_from_file_location(
            "egress_help_catalog", ROOT / "lib/frp_cli_catalog.py"
        )
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        rendered = module.command_help(spec)
        self.assertIn("set enrollment bulk", rendered)
        self.assertIn("zero-touch, manual, bulk", rendered)

    def test_an_existing_acl_keeps_its_entries_and_gives_the_group_what_the_mode_says(self):
        import sys
        from unittest.mock import patch
        sys.path.insert(0, str(ROOT / "lib"))
        import frp_egress_control as control
        entry = lambda tag, perm, who=0xffffffff: struct.pack("<HHI", tag, perm, who)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d"
            path.mkdir()
            # What earlier versions left: a named account may pass, the group may not list.
            os.setxattr(path, "system.posix_acl_access", struct.pack("<I", 2) + entry(1, 7) + entry(2, 1, 34567)
                        + entry(4, 1) + entry(16, 1) + entry(32, 0))
            with patch.object(control.os, "chown"):
                control._share(path, os.getgid(), 0o750)
            acl = os.getxattr(path, "system.posix_acl_access")
            entries = {(tag, who): perm for tag, perm, who in struct.iter_unpack("<HHI", acl[4:])}
            self.assertEqual(entries[(4, 0xffffffff)], 5)
            self.assertEqual(entries[(2, 34567)], 1)
            self.assertEqual(entries[(32, 0xffffffff)], 0)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o750)

    def test_sharing_the_open_database_keeps_its_locks(self):
        import sqlite3
        sys.path.insert(0, str(ROOT / "lib"))
        import frp_egress_control as control
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "drlink.db"
            conn = sqlite3.connect(db, isolation_level=None)
            self.addCleanup(conn.close)
            conn.execute("CREATE TABLE t(a)")
            conn.execute("BEGIN IMMEDIATE")
            with mock.patch.object(control.os, "chown"):
                control._share(db, os.getgid(), 0o640)
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o640)
            other = subprocess.run(
                [sys.executable, "-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1],timeout=0,isolation_level=None)\n"
                 "try: c.execute('BEGIN IMMEDIATE'); print('taken')\nexcept sqlite3.OperationalError as e: print(e)", str(db)],
                capture_output=True, text=True, timeout=20)
            self.assertIn("locked", other.stdout, other.stderr)
            link = Path(tmp) / "link"
            link.symlink_to(db)
            with self.assertRaises(OSError):
                control._share(link, os.getgid(), 0o644)
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o640)

    def test_a_replaced_configuration_file_is_readable_for_its_group_before_it_takes_the_name(self):
        sys.path.insert(0, str(ROOT / "lib"))
        import frp_control_locks as locks
        import frp_server_config as config
        root_file = lambda mode, gid: os.stat_result((stat.S_IFREG | mode, 1, 1, 1, 0, gid, 1, 0, 0, 0))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{}")
            for mode, gid, shared in ((0o640, 991, True), (0o600, 0, False), (0o644, 991, False), (0o640, 0, False)):
                done = []
                with mock.patch.object(locks.os, "geteuid", return_value=0), \
                        mock.patch.object(locks.os, "lstat", return_value=root_file(mode, gid)), \
                        mock.patch.object(locks.os, "fchown", side_effect=lambda fd, uid, g: done.append((uid, g))), \
                        mock.patch.object(locks, "durable_replace", side_effect=lambda tmp, target: done.append(
                            stat.S_IMODE(Path(tmp).stat().st_mode))):
                    config._atomic_write_config_unlocked(path, {"a": 1})
                self.assertEqual(done, [(0, gid), 0o640] if shared else [0o600], (oct(mode), gid))

    def test_install_source_explicitly_grants_narrow_egress_library_traverse(self):
        text = INSTALLER.read_text(encoding="utf-8")
        name = "frp_server_ensure_sandbox_dirs() {"
        self.assertIn(name, text)
        start = text.index(name)
        body = text[start : text.index("\n}\n", start) + 2]
        self.assertIn('lib_dir="$(frp_server_fs /usr/local/lib/drlink)"', body)
        self.assertIn("frp_egress_control.share_program_files(", body)
        self.assertNotIn('chmod 0755 "$lib_dir"', body)


@unittest.skipUnless(
    os.geteuid() == 0 and shutil.which("runuser") is not None,
    "requires native sandbox root execution",
)
class LiveNativeServiceUserTraverse(unittest.TestCase):
    def setUp(self):
        try:
            pwd.getpwnam("drlink-egress")
            grp.getgrnam("drlink-run")
        except KeyError:
            self.skipTest("installed egress runtime principal unavailable")
        self.t = tempfile.TemporaryDirectory(prefix="drlink-egress-library-r54-")
        self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name)
        self.root.chmod(0o755)
        self.lib = self.root / "usr/local/lib/drlink"
        self.lib.mkdir(parents=True)
        self.lib.chmod(0o700)
        self.entry = self.lib / "native_egress_script.py"
        self.entry.write_text("print('NATIVE_EGRESS_EXECUTED')\n", encoding="utf-8")
        self.entry.chmod(0o644)

    def _reconcile(self):
        env = os.environ.copy()
        env["FRP_SERVER_TEST_ROOT"] = str(self.root)
        run = subprocess.run(
            ["bash", "-c", f'source "{INSTALLER}"; frp_server_ensure_sandbox_dirs'],
            env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stderr[-1600:])

    def test_existing_named_executor_acl_survives_egress_reconciliation(self):
        self._reconcile()
        # A separate named UID, not a membership grant in the Egress group.
        helper = ROOT / "tools/operator-native-mcp-full-control.py"
        spec = importlib.util.spec_from_file_location("fixture_native_acl", helper)
        import sys
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        from unittest.mock import patch
        uid = 34567
        while uid == pwd.getpwnam("drlink-egress").pw_uid:
            uid += 1
        with patch.object(mod, "safe_path"):
            mod.grant_executor_code_access(self.lib, uid)
        before = os.getxattr(self.lib, "system.posix_acl_access")
        self.assertEqual(self.lib.stat().st_mode & 7, 0)
        self._reconcile()
        self.assertEqual(os.getxattr(self.lib, "system.posix_acl_access"), before)
        entries = {(tag, ident): perm for tag, perm, ident in struct.iter_unpack("<HHI", before[4:])}
        self.assertEqual(entries[(2, uid)] & entries[(16, 0xffffffff)], 5)

    def test_service_can_load_installed_scripts_without_world_directory_access(self):
        self._reconcile()
        # The code is not secret, but the directory must not be world-listable
        # or world-traversable merely to run the non-root Egress service.
        mode = stat.S_IMODE(self.lib.stat().st_mode)
        self.assertEqual(mode & 0o007, 0, oct(mode))
        self.assertFalse(bool(mode & stat.S_IWGRP))
        user = subprocess.run(
            ["runuser", "-u", "drlink-egress", "--", "python3", str(self.entry)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(user.returncode, 0, user.stderr)
        self.assertEqual(user.stdout.strip(), "NATIVE_EGRESS_EXECUTED")
        nobody = subprocess.run(
            ["runuser", "-u", "nobody", "--", "python3", str(self.entry)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertNotEqual(nobody.returncode, 0)
        token_dir = self.root / "etc/frp"
        self.assertEqual(stat.S_IMODE(token_dir.stat().st_mode), 0o700)
        self._reconcile()
        again = subprocess.run(
            ["runuser", "-u", "drlink-egress", "--", "python3", str(self.entry)],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(again.returncode, 0, again.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
