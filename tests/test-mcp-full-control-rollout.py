#!/usr/bin/env python3
"""The account that the installer prepares for commands on the Server, and how diagnostics read a
profile that an older version wrote as a systemd drop-in."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import pwd
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
HELPER = ROOT / "tools/operator-native-mcp-full-control.py"
if not HELPER.exists():
    HELPER = Path(__file__).with_name("operator-native-mcp-full-control.py")
spec = importlib.util.spec_from_file_location("native_mcp_rollout", HELPER)
rollout = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rollout
spec.loader.exec_module(rollout)


def _profile_environment(settings):
    values = {
        "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
        "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED": "1",
        "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "1",
        "DRLINK_MCP_SERVER_ALLOWED_ROOTS": os.pathsep.join(settings["roots"]),
        "DRLINK_MCP_SERVER_ADMIN_ENABLED": "1" if settings["admin"] else "0",
    }
    if "exec_accounts" in settings:
        values["DRLINK_MCP_SERVER_EXEC_ACCOUNTS"] = json.dumps(settings["exec_accounts"], sort_keys=True, separators=(",", ":"))
        # Clear inherited singleton values so an older native executor cannot
        # accidentally run the old default against a new local account map.
        values["DRLINK_MCP_SERVER_EXEC_USER"] = ""
        values["DRLINK_MCP_SERVER_DEFAULT_CWD"] = ""
        values["DRLINK_MCP_SERVER_READ_USER"] = settings.get("reader") or ""
        if "legacy_account" in settings:
            values["DRLINK_MCP_SERVER_LEGACY_ACCOUNT"] = settings["legacy_account"] or ""
            values["DRLINK_MCP_SERVER_LEGACY_RULE_IDS"] = json.dumps(
                settings["legacy_rules"], sort_keys=True, separators=(",", ":"))
    else:
        values["DRLINK_MCP_SERVER_EXEC_USER"] = settings["exec_user"]
        values["DRLINK_MCP_SERVER_DEFAULT_CWD"] = settings["roots"][0]
    return values


def dropin(settings):
    values = _profile_environment(settings)
    if settings.get("approval_identity"):
        values["DRLINK_MCP_OAUTH_OPERATOR_IDENTITY"] = settings["approval_identity"]
    def escape(value):
        return value.replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"')
    text = "# Managed by operator-native-mcp-full-control.py; see rollout receipt.\n[Service]\n"
    text += "".join('Environment="' + key + "=" + escape(value) + '"\n'
                    for key, value in values.items())
    return text.encode()


class RolloutTests(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        temp = tempfile.TemporaryDirectory(prefix="native-mcp-rollout-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.account = pwd.getpwuid(os.geteuid())
        self.settings = {"exec_user": self.account.pw_name, "uid": self.account.pw_uid,
                         "roots": [str(self.root)], "admin": self.account.pw_uid == 0}
        for item in (patch.object(rollout, "OWNER_UID", os.geteuid()),
                     patch.object(rollout, "OWNER_GID", os.getegid()),
                     patch.object(rollout, "require_root")):
            item.start()
            self.addCleanup(item.stop)

    def test_diagnostics_reports_profile_mismatch_not_overall_pass(self):
        from drlink_control_plane import ControlPlane
        import drlink_mcp_full_control as full
        import frp_doctor
        plane = ControlPlane(str(self.root))
        self.addCleanup(plane.close)
        values = _profile_environment(self.settings)
        stored = full.managed_profile_environment(dropin(self.settings))
        report = frp_doctor.Report()
        report.role = "server"
        report.scope = "mcp"
        with patch.object(full,"read_managed_profile",return_value=stored), \
             patch.object(ControlPlane,"_native_mcp_runtime_settings",
                return_value=dict(values,DRLINK_MCP_SERVER_ADMIN_ENABLED="1" if values["DRLINK_MCP_SERVER_ADMIN_ENABLED"]=="0" else "0")), \
             patch("drlink_mcp_tls.doctor_checks",return_value=[{"id":"mcp_tls","status":"PASS","summary":"fixture TLS"}]):
            self.assertEqual(plane.native_mcp_runtime_status()["profile_consistency"],"MISMATCH")
            self.assertEqual(plane.native_mcp_local_accounts(),[])
            self.assertEqual(plane.native_mcp_account_details(),[])
            self.assertFalse(plane.native_mcp_reader_ready())
            with patch("drlink_v24.resolve_ai_execution_grant") as resolve:
                grants=plane.native_mcp_grant_test("fixture","command-exec")
                self.assertEqual(grants[0]["result"],"NOT TESTED")
                resolve.assert_not_called()
            frp_doctor.check_mcp_tls(report,frp_doctor.Paths(str(self.root)))
        self.assertEqual(report.overall(),"FAIL")
        self.assertIn("Overall: FAIL",frp_doctor.render_human(report))
        self.assertTrue(any(c["id"]=="mcp_execution_profile_consistency" and c["status"]==frp_doctor.FAIL for c in report.checks))
        with patch.object(full,"read_managed_profile",return_value=stored):
            self.assertEqual(full.managed_profile_consistency(values),("MATCH","Stored and running execution settings match"))
            self.assertEqual(full.managed_profile_consistency(None)[0],"UNVERIFIED")
            with patch.object(ControlPlane,"_native_mcp_runtime_settings",return_value=values):
                self.assertEqual(plane.native_mcp_local_accounts(),[self.account.pw_name])
                self.assertEqual(plane.native_mcp_account_details()[0]["uid"],self.account.pw_uid)
            with patch.object(ControlPlane,"_native_mcp_runtime_settings",return_value=None):
                self.assertEqual(plane.native_mcp_local_accounts(),[])
                self.assertEqual(plane.native_mcp_grant_test("fixture","command-exec")[0]["result"],"NOT TESTED")
        with patch.object(full,"read_managed_profile",side_effect=full.FullControlDenied("duplicate")):
            self.assertEqual(full.managed_profile_consistency(values)[0],"INVALID")

    def test_executor_acl_preserves_effective_group_and_named_rights(self):
        undefined=0xffffffff
        old=[(1,7,undefined),(2,7,12345),(4,5,undefined),
             (8,6,23456),(16,1,undefined),(32,0,undefined)]
        raw=struct.pack("<I",2)+b"".join(struct.pack("<HHI",*e) for e in old)
        out=rollout._executor_code_acl(raw,0o710,34567)
        entries={(tag,ident):perm for tag,perm,ident in struct.iter_unpack("<HHI",out[4:])}
        newmask=entries[(16,undefined)]
        self.assertEqual(newmask,5)
        for tag,perm,ident in old:
            if tag in (2,4,8):
                self.assertEqual(entries[(tag,ident)] & newmask,perm & 1)
        self.assertEqual(entries[(2,34567)],5)
        self.assertEqual(entries[(1,undefined)],7)
        self.assertEqual(entries[(32,undefined)],0)
        self.assertEqual(rollout._executor_code_acl(out,0o750,34567),out)
        basic=rollout._executor_code_acl(None,0o710,34567)
        self.assertEqual(rollout._executor_code_acl(basic,0o750,34567),basic)

    def test_executor_acl_kernel_roundtrip_without_setfacl(self):
        path=self.root/"code-acl"
        path.mkdir(mode=0o710)
        path.chmod(0o710)
        uid=34567 if os.geteuid()!=34567 else 34568
        with patch.object(rollout,"safe_path"):
            rollout.grant_executor_code_access(path,uid)
            raw=os.getxattr(path,"system.posix_acl_access")
            self.assertEqual(raw,rollout._executor_code_acl(None,0o710,uid))
            self.assertEqual(path.stat().st_mode & 0o777,0o750)
            rollout.grant_executor_code_access(path,uid)
            self.assertEqual(os.getxattr(path,"system.posix_acl_access"),raw)

    def test_default_preparation_preserves_explicit_profile(self):
        with patch.object(rollout, "state", return_value={"sha256":"existing"}), \
             patch.object(rollout.pwd, "getpwnam") as account, \
             patch.object(rollout.subprocess, "run") as execute:
            self.assertEqual(rollout.prepare_default_executor()["status"], "existing explicit profile preserved")
            account.assert_not_called()
            execute.assert_not_called()

    def prepare(self, *, exists=None, group=None, members=None, imports=(True,), workspace=None):
        """Run the real preparation on this account's own files; returns (result or error, commands, ACL calls).

        `exists` are the fields of an account that is there already. Only the account database, useradd
        and the ACL of the installed folder are stood in for: the folder and its rights are real."""
        uid, gid = (os.geteuid() or 34567), (os.getegid() or 34567)
        folder = self.root / "drlink-mcp"
        if workspace is not None:
            workspace(folder)
        entry = SimpleNamespace(**{"pw_name": "drlink-mcp", "pw_uid": uid, "pw_gid": gid, "pw_dir": str(folder),
                                   "pw_shell": "/usr/sbin/nologin", **(exists or {})})
        state = {"account": entry if exists is not None else None}
        commands, imports = [], list(imports)

        def getpwnam(name):
            if state["account"] is None:
                raise KeyError(name)
            return state["account"]

        def getgrnam(name):
            if group is None:
                raise KeyError(name)
            return SimpleNamespace(gr_name=name)

        def run(command, **options):
            commands.append(command)
            if command[0] == "useradd":
                self.assertTrue(options.get("check"))
                state["account"] = entry
                return SimpleNamespace(returncode=0)
            self.assertEqual((options["user"], options["group"], options["extra_groups"]), (uid, gid, []))
            return SimpleNamespace(returncode=0 if imports.pop(0) else 1)

        with patch.object(rollout, "require_root"), patch.object(rollout, "state", return_value=None), \
                patch.object(rollout, "safe_path"), patch.object(rollout, "DEFAULT_WORKSPACE", folder), \
                patch.object(rollout.pwd, "getpwnam", getpwnam), patch.object(rollout.grp, "getgrnam", getgrnam), \
                patch.object(rollout.grp, "getgrgid", return_value=SimpleNamespace(gr_name=group or "drlink-mcp")), \
                patch.object(rollout.os, "getgrouplist", return_value=[gid, *(members or ())]), \
                patch.object(rollout.shutil, "which", return_value="/usr/sbin/nologin"), \
                patch.object(rollout.subprocess, "run", run), \
                patch.object(rollout, "grant_executor_code_access") as grant:
            try:
                result = rollout.prepare_default_executor()
            except (rollout.RolloutError, OSError) as error:
                result = error
        return result, commands, grant.call_args_list, folder

    def test_a_new_account_is_isolated(self):
        result, commands, grants, folder = self.prepare()
        self.assertEqual(result["status"], "prepared")
        self.assertEqual(commands[0], ["useradd", "--system", "--user-group", "--no-create-home", "--home-dir", str(folder),
                                       "--shell", "/usr/sbin/nologin", "drlink-mcp"])
        info = folder.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o7777),
                         ((os.geteuid() or 34567), (os.getegid() or 34567), 0o700))
        self.assertEqual(grants, [])
        # A second run, as an update makes it, finds everything and creates nothing.
        result, commands, _, _ = self.prepare(exists={})
        self.assertEqual((result["status"], len(commands)), ("prepared", 1))

    def test_a_group_without_its_account_is_refused(self):
        result, commands, _, folder = self.prepare(group="drlink-mcp")
        self.assertIsInstance(result, rollout.RolloutError)
        self.assertIn("group already exists without its account", str(result))
        self.assertEqual((commands, folder.exists()), ([], False))

    def test_an_account_that_is_not_isolated_is_refused(self):
        cases = {"root": ({"pw_uid": 0}, {}), "root group": ({"pw_gid": 0}, {}), "home": ({"pw_dir": "/root"}, {}),
                 "shell": ({"pw_shell": "/bin/bash"}, {}), "shared group": ({}, {"group": "users"}),
                 "more groups": ({}, {"members": [27]})}
        for name, (fields, more) in cases.items():
            with self.subTest(name=name):
                result, commands, _, folder = self.prepare(exists=fields, **more)
                self.assertIsInstance(result, rollout.RolloutError)
                self.assertIn("does not match the isolated profile", str(result))
                self.assertEqual((commands, folder.exists()), ([], False))

    def test_a_foreign_workspace_is_left_as_it_is(self):
        def open_to_all(folder):
            folder.mkdir()
            folder.chmod(0o755)

        result, commands, _, folder = self.prepare(exists={}, workspace=open_to_all)
        self.assertIsInstance(result, rollout.RolloutError)
        self.assertIn("ownership/mode is unsafe", str(result))
        self.assertEqual((commands, folder.stat().st_mode & 0o777), ([], 0o755))
        folder.rmdir()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        result, commands, _, folder = self.prepare(exists={}, workspace=lambda path: path.symlink_to(elsewhere))
        self.assertIsInstance(result, OSError)
        self.assertEqual(commands, [])

    def test_the_account_gets_the_right_to_read_the_programs_only_when_it_needs_it(self):
        result, _, grants, _ = self.prepare(exists={}, imports=(False, True))
        self.assertEqual(result["status"], "prepared")
        self.assertEqual([call.args for call in grants], [(Path("/usr/local/lib/drlink"), os.geteuid() or 34567)])
        result, _, grants, _ = self.prepare(exists={}, imports=(False, False))
        self.assertIsInstance(result, rollout.RolloutError)
        self.assertIn("cannot load installed software", str(result))

    def test_only_the_preparation_can_be_asked_for(self):
        for arguments in ([], ["--apply"], ["--configure-installed"], ["--prepare-default", "--head", "a" * 40]):
            with self.subTest(arguments=arguments), patch("sys.stderr"), \
                    patch.object(rollout, "prepare_default_executor") as prepare:
                with self.assertRaises(SystemExit):
                    rollout.main(arguments)
                prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
