#!/usr/bin/env python3
"""Disposable Native MCP rollout fixtures; no real systemd or privilege changes."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import pwd
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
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


class RolloutTests(unittest.TestCase):
    def setUp(self):
        # The rollout rejects group/world-writable paths. Test fixtures must
        # stay private even when the calling shell inherits a permissive umask
        # (for example 0002 in shared developer environments).
        self._previous_umask = os.umask(0o077)
        self.temp = tempfile.TemporaryDirectory(prefix="native-mcp-rollout-")
        self.root = Path(self.temp.name)
        self.layout = rollout.Layout(self.root / "installed")
        self.layout.root.mkdir()
        self.account = pwd.getpwuid(os.geteuid())
        self.settings = rollout.profile(self.account.pw_name, [str(self.root)], os.geteuid() == 0)
        self.files = {name: ("# candidate module\nVALUE = " + str(i) + "\n").encode()
                      for i, name in enumerate(rollout.TARGETS[:-1])}
        self.head = "a" * 40
        self.dependencies = {
            "usr/local/lib/drlink/" + name: b"# compatible installed dependency\n"
            for name in ("drlink_mcp_server_executor.py", "drlink_v24.py", "drlink_rule_expiry.py")
        }
        self.selected = {"head": self.head, "source": str(self.root), "clean": True,
                         "files": self.files, "dependencies": self.dependencies}
        for name, data in self.dependencies.items():
            target = self.layout.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.patches = [patch.object(rollout, "OWNER_UID", os.geteuid()),
                        patch.object(rollout, "OWNER_GID", os.getegid()),
                        patch.object(rollout, "require_root"),
                        patch.object(rollout, "candidate", return_value=self.selected),
                        patch.object(rollout, "service")]
        self.mocks = [item.start() for item in self.patches]
        for name in rollout.TARGETS[:1]:
            target = self.layout.target(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"# original module\n")
        self.untouched = {
            "etc/systemd/system/drlink-mcp-bridge.service": b"[Service]\nUser=root\n",
            "etc/systemd/system/drlink-mcp-bridge.service.d/native-self.conf": (
                b"[Service]\nEnvironment=DRLINK_MCP_SERVER_SELF_ENABLED=1\n"
                b"Environment=DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED=0\n"),
            "etc/drlink/oauth.json": b"fixture OAuth state\n",
            "var/lib/drlink/control.db": b"fixture database\n",
            "etc/letsencrypt/live/fixture/fullchain.pem": b"fixture certificate\n",
        }
        for name, data in self.untouched.items():
            target = self.layout.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()
        os.umask(self._previous_umask)

    def test_fixture_tree_is_private_under_shared_umask(self):
        for path in (self.layout.root, *self.layout.root.rglob("*")):
            if path.exists():
                self.assertEqual(
                    path.stat().st_mode & 0o022,
                    0,
                    "rollout fixture is group/world writable: %s" % path,
                )

    def install(self):
        return rollout.apply(self.root, self.head, self.settings, self.layout)

    def assert_untouched(self):
        for name, data in self.untouched.items():
            self.assertEqual((self.layout.root / name).read_bytes(), data, name)

    def installed_runtime(self):
        for name, data in self.files.items():
            target = self.layout.target(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def test_installed_profile_only_configures_existing_runtime(self):
        self.installed_runtime()
        with patch.object(rollout, "verify_selected_worker"), patch.object(rollout, "verify_installed_profile") as verify:
            result = rollout.configure_installed(self.settings, self.layout)
            self.assertEqual(result["status"], "configured")
            verify.assert_called_once_with(self.settings)
            self.assertEqual(self.layout.target(rollout.TARGETS[-1]).read_bytes(), rollout.dropin(self.settings))
            self.assertEqual(rollout.configure_installed(self.settings, self.layout)["status"], "already configured")
            for name, data in self.files.items():
                self.assertEqual(self.layout.target(name).read_bytes(), data)
            self.assert_untouched()

    def test_multi_account_local_profile_pins_uid_and_preserves_existing(self):
        current = self.account.pw_name
        users = [current] if self.account.pw_uid == 0 else [current, "root"]
        settings = rollout.multi_account_profile(users, [str(self.root)], True,
                                                  reader=current if self.account.pw_uid else None)
        self.assertEqual(set(settings["exec_accounts"]), set(users))
        self.assertEqual(settings["exec_accounts"][current]["uid"], self.account.pw_uid)
        self.assertEqual(rollout._profile_environment(settings)["DRLINK_MCP_SERVER_EXEC_USER"], "")
        self.assertEqual(rollout._profile_environment(settings)["DRLINK_MCP_SERVER_DEFAULT_CWD"], "")
        with self.assertRaises(rollout.RolloutError):
            rollout.multi_account_profile(["root"], [str(self.root)], True, reader="root")
        with self.assertRaises(rollout.RolloutError):
            rollout.multi_account_profile(users, [str(self.root)], False)
        self.installed_runtime()
        with patch.object(rollout, "verify_selected_worker"), patch.object(rollout, "verify_installed_profile"):
            self.assertEqual(rollout.configure_installed(settings, self.layout)["status"], "configured")
            self.assertEqual(rollout.configure_installed(settings, self.layout)["status"], "already configured")
        self.assert_untouched()

    def test_optional_account_cwd_uses_runtime_home_without_mutating_profile(self):
        from types import SimpleNamespace
        name = self.account.pw_name
        entry = {"uid": self.account.pw_uid}
        settings = {"exec_accounts": {name: entry}, "roots": [self.account.pw_dir]}
        self.assertEqual(rollout.effective_profile_cwd(name, entry), self.account.pw_dir)
        with patch.object(rollout.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as probe:
            rollout.verify_selected_worker(settings, self.layout)
        self.assertIn(self.account.pw_dir, probe.call_args.args[0])
        self.assertEqual(entry, {"uid": self.account.pw_uid})
        with self.assertRaisesRegex(rollout.RolloutError, "changed after review"):
            rollout.effective_profile_cwd(name, {"uid": self.account.pw_uid + 1})

    def test_running_profile_reader_exact_keys_and_invalid_values(self):
        from drlink_mcp_full_control import running_profile_environment_values, FullControlDenied
        key = b"DRLINK_MCP_SERVER_EXEC_USER"
        raw = b"UNRELATED=private\0" + key + b"=operator\0" + key + b"\xff=ignored\0"
        expected = {key.decode("ascii"): "operator"}
        self.assertEqual(running_profile_environment_values(raw), expected)
        for invalid in (key+b"=operator\0"+key+b"=other\0", key+b"=\xff\0",
                        b"x"*(1024*1024+1)):
            with self.subTest(size=len(invalid)), self.assertRaises(FullControlDenied):
                running_profile_environment_values(invalid)
        from io import BytesIO
        with patch.object(rollout.subprocess, "check_output", return_value="123\n"), \
             patch("builtins.open", return_value=BytesIO(raw)):
            self.assertEqual(rollout.running_profile_environment(), expected)
        with patch.object(rollout.subprocess, "check_output", return_value="123\n"), \
             patch("builtins.open", return_value=BytesIO(key+b"=\xff\0")):
            with self.assertRaisesRegex(rollout.RolloutError, "encoding"):
                rollout.running_profile_environment()

    def test_legacy_profile_semantics_not_serialization_order(self):
        from drlink_mcp_full_control import managed_profile_environment
        prefix = "DRLINK_MCP_SERVER_"
        settings = rollout.multi_account_profile([self.account.pw_name], [str(self.root)],
            self.account.pw_uid == 0, reader=self.account.pw_name if self.account.pw_uid else None)
        settings.update(legacy_account=self.account.pw_name,legacy_rules={"old":"a"*64})
        values = rollout._profile_environment(settings)
        lines = rollout.dropin(settings).decode().splitlines()
        prior = ("# Previous generator\n [Service] \n" + "\n".join(
            "  " + line.replace("Environment=", "Environment = ",1) + "  "
            for line in reversed(lines[2:]))+"\n").encode()
        self.assertEqual(managed_profile_environment(prior),managed_profile_environment(rollout.dropin(settings)))
        self.assertEqual(rollout._existing_profile_settings(values,prior),settings)
        for invalid in (prior+b"Environment=DRLINK_MCP_SERVER_ADMIN_ENABLED=0\n",
                        prior+b"ExecStart=/bin/true\n", prior+b"[Unit]\n",
                        prior+b"Environment=OTHER=1\n", prior+b"Environment=\n"):
            with self.subTest(invalid=invalid[-60:]), self.assertRaises(rollout.RolloutError):
                rollout._existing_profile_settings(values,invalid)
        with self.assertRaises(rollout.RolloutError):
            rollout._existing_profile_settings(dict(values,DRLINK_MCP_SERVER_ADMIN_ENABLED="2"),prior)
        changed = dict(values)
        changed[prefix+"EXEC_ACCOUNTS"] = json.dumps(settings["exec_accounts"],indent=2)
        self.assertEqual(rollout._existing_profile_settings(changed,prior),settings)
        changed[prefix+"EXEC_ACCOUNTS"] = '{"x":{"uid":0,"uid":1}}'
        with self.assertRaises(rollout.RolloutError):
            rollout._existing_profile_settings(changed,prior)

    def test_diagnostics_reports_profile_mismatch_not_overall_pass(self):
        from drlink_control_plane import ControlPlane
        import drlink_mcp_full_control as full
        import frp_doctor
        plane = ControlPlane(str(self.layout.root))
        self.addCleanup(plane.close)
        values = rollout._profile_environment(self.settings)
        stored = full.managed_profile_environment(rollout.dropin(self.settings))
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
            self.assertEqual(plane.native_mcp_configured_profile()["accounts"],[self.account.pw_name])
            with patch("drlink_v24.resolve_ai_execution_grant") as resolve:
                grants=plane.native_mcp_grant_test("fixture","command-exec")
                self.assertEqual(grants[0]["result"],"NOT TESTED")
                resolve.assert_not_called()
            frp_doctor.check_mcp_tls(report,frp_doctor.Paths(str(self.layout.root)))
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

    def test_semantically_equal_review_does_not_rewrite_existing_profile(self):
        self.installed_runtime()
        target=self.layout.target(rollout.TARGETS[-1])
        target.parent.mkdir(parents=True,exist_ok=True)
        lines=rollout.dropin(self.settings).splitlines()
        previous=b"# previous format\n[Service]\n"+b"\n".join(reversed(lines[2:]))+b"\n"
        target.write_bytes(previous)
        with patch.object(rollout,"running_profile_environment",return_value=rollout._profile_environment(self.settings)), \
             patch.object(rollout,"verify_selected_worker"), patch.object(rollout,"verify_installed_profile"):
            plan=rollout.prepare_profile_update(self.settings,self.layout)
            self.assertFalse(plan["migration"])
            self.assertEqual(rollout.configure_installed(self.settings,self.layout,reviewed=plan)["status"],"already configured")
            self.assertEqual(target.read_bytes(),previous)
            self.mocks[-1].assert_not_called()
        self.assert_untouched()

    def test_migration_preserves_old_scope_and_rolls_back_exact_bytes(self):
        self.installed_runtime()
        target = self.layout.target(rollout.TARGETS[-1])
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = rollout.dropin(self.settings).splitlines()
        old_bytes = b"# Previous generator\n[Service]\n"+b"\n".join(reversed(lines[2:]))+b"\n"
        target.write_bytes(old_bytes)
        old = rollout._profile_environment(self.settings)
        user = self.account.pw_name
        extra = "root" if self.account.pw_uid else "nobody"
        proposed = rollout.multi_account_profile([user, extra], ["/"], True,
                                                  reader=user if self.account.pw_uid else extra)
        snapshots = {"air_old": "a"*64, "air_disabled": ""}
        with patch.object(rollout, "running_profile_environment", return_value=old), \
             patch.object(rollout, "read_legacy_rule_snapshot", return_value=snapshots):
            reviewed = rollout.prepare_profile_update(proposed, self.layout)
            new = reviewed["settings"]
            self.assertEqual(new["exec_accounts"][user]["roots"], self.settings["roots"])
            self.assertEqual(new["exec_accounts"][user]["cwd"], self.settings["roots"][0])
            self.assertEqual(new["exec_accounts"][extra]["roots"], ["/"])
            self.assertEqual(new["legacy_account"], user)
            self.assertEqual(new["legacy_rules"], snapshots)
            self.assertEqual(target.read_bytes(), old_bytes)
            with patch.object(rollout, "verify_selected_worker"), \
                 patch.object(rollout, "verify_installed_profile", side_effect=rollout.RolloutError("fixture activation failure")):
                with self.assertRaisesRegex(rollout.RolloutError, "rolled back"):
                    rollout.configure_installed(new, self.layout, reviewed=reviewed)
            self.assertEqual(target.read_bytes(), old_bytes)
            with patch.object(rollout, "verify_selected_worker"), patch.object(rollout, "verify_installed_profile"):
                self.assertEqual(rollout.configure_installed(new, self.layout, reviewed=reviewed)["status"], "migrated")
            self.assertEqual(target.read_bytes(), rollout.dropin(new))
            self.assertEqual(rollout._profile_environment(new)["DRLINK_MCP_SERVER_EXEC_USER"], "")
        self.assert_untouched()

    def test_reviewed_replacement_can_remove_account_without_inheriting_legacy_grant(self):
        self.installed_runtime()
        target=self.layout.target(rollout.TARGETS[-1])
        target.parent.mkdir(parents=True,exist_ok=True)
        old_bytes=rollout.dropin(self.settings)
        target.write_bytes(old_bytes)
        old=rollout._profile_environment(self.settings)
        user=self.account.pw_name
        extra="root" if self.account.pw_uid else "nobody"
        proposed=rollout.multi_account_profile([extra],["/"],True,
            reader=extra if extra!="root" else None)
        with patch.object(rollout,"running_profile_environment",return_value=old), \
             patch.object(rollout,"read_legacy_rule_snapshot",return_value={"old":"a"*64}):
            plan=rollout.prepare_profile_update(proposed,self.layout,replace=True)
            self.assertTrue(plan["replacement"])
            self.assertNotIn(user,plan["settings"]["exec_accounts"])
            self.assertIsNone(plan["settings"]["legacy_account"])
            self.assertEqual(plan["settings"]["legacy_rules"],{"old":""})
            self.assertEqual(target.read_bytes(),old_bytes)
            with patch.object(rollout,"verify_selected_worker"), \
                 patch.object(rollout,"verify_installed_profile",side_effect=rollout.RolloutError("activation failure")):
                with self.assertRaisesRegex(rollout.RolloutError,"rolled back"):
                    rollout.configure_installed(plan["settings"],self.layout,reviewed=plan)
            self.assertEqual(target.read_bytes(),old_bytes)
        self.assert_untouched()

    def test_migration_rejects_omitted_old_account_and_stale_review(self):
        self.installed_runtime()
        target = self.layout.target(rollout.TARGETS[-1])
        target.parent.mkdir(parents=True, exist_ok=True)
        old_bytes = rollout.dropin(self.settings)
        target.write_bytes(old_bytes)
        old = rollout._profile_environment(self.settings)
        user = self.account.pw_name
        extra = "root" if self.account.pw_uid else "nobody"
        with patch.object(rollout, "running_profile_environment", return_value=old), \
             patch.object(rollout, "read_legacy_rule_snapshot", return_value={}):
            with self.assertRaisesRegex(rollout.RolloutError, "Retain existing"):
                rollout.prepare_profile_update(rollout.multi_account_profile([extra], ["/"], True), self.layout)
            reviewed = rollout.prepare_profile_update(
                rollout.multi_account_profile([user, extra], ["/"], True), self.layout)
            target.write_bytes(old_bytes + b"# concurrent edit\n")
            with self.assertRaisesRegex(rollout.RolloutError, "changed after review"):
                rollout.configure_installed(reviewed["settings"], self.layout, reviewed=reviewed)
            self.assertEqual(target.read_bytes(), old_bytes + b"# concurrent edit\n")
        self.assert_untouched()

    def test_installed_profile_conflict_refused_and_failed_activation_rolls_back(self):
        self.installed_runtime()
        target = self.layout.target(rollout.TARGETS[-1])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"# existing explicit local settings")
        with self.assertRaisesRegex(rollout.RolloutError, "existing operator"):
            rollout.configure_installed(self.settings, self.layout)
        self.assertEqual(target.read_bytes(), b"# existing explicit local settings")
        self.mocks[-1].assert_not_called()
        target.unlink()
        with patch.object(rollout, "verify_selected_worker"), patch.object(rollout, "verify_installed_profile", side_effect=rollout.RolloutError("fixture conflict")):
            with self.assertRaisesRegex(rollout.RolloutError, "rolled back"):
                rollout.configure_installed(self.settings, self.layout)
        self.assertFalse(target.exists())
        self.assert_untouched()

    def test_unusable_selected_worker_does_not_change_profile(self):
        self.installed_runtime()
        with patch.object(rollout, "verify_selected_worker", side_effect=rollout.RolloutError("worker unavailable")):
            with self.assertRaisesRegex(rollout.RolloutError, "worker unavailable"):
                rollout.configure_installed(self.settings, self.layout)
        self.assertFalse(self.layout.target(rollout.TARGETS[-1]).exists())
        self.mocks[-1].assert_not_called()
        self.assert_untouched()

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

    def test_selected_account_acl_is_transactional_on_worker_failure(self):
        self.installed_runtime()
        library = self.layout.root / "usr/local/lib/drlink"
        library.chmod(0o710)
        account = pwd.getpwnam("nobody")
        if account.pw_uid == os.geteuid():
            self.skipTest("fixture owner is selected account")
        proposed = rollout.multi_account_profile(["nobody"], [str(self.root)], reader="nobody")
        with patch.object(rollout, "verify_selected_worker", side_effect=rollout.RolloutError("worker unavailable")):
            with self.assertRaisesRegex(rollout.RolloutError, "worker unavailable"):
                rollout.configure_installed(proposed, self.layout)
        self.assertEqual(library.stat().st_mode & 0o777, 0o710)
        with self.assertRaises(OSError) as cm:
            os.getxattr(library, "system.posix_acl_access")
        self.assertEqual(cm.exception.errno, rollout.errno.ENODATA)
        self.assertFalse(self.layout.target(rollout.TARGETS[-1]).exists())
        self.assert_untouched()

    def test_selected_account_acl_preserves_existing_on_activation_failure(self):
        self.installed_runtime()
        library = self.layout.root / "usr/local/lib/drlink"
        library.chmod(0o710)
        account = pwd.getpwnam("nobody")
        if account.pw_uid == os.geteuid():
            self.skipTest("fixture owner is selected account")
        original = rollout._executor_code_acl(None, 0o710, 34567)
        os.setxattr(library, "system.posix_acl_access", original)
        proposed = rollout.multi_account_profile(["nobody"], [str(self.root)], reader="nobody")
        with patch.object(rollout, "verify_selected_worker"), patch.object(rollout, "verify_installed_profile", side_effect=rollout.RolloutError("activation failed")):
            with self.assertRaisesRegex(rollout.RolloutError, "rolled back"):
                rollout.configure_installed(proposed, self.layout)
        self.assertEqual(os.getxattr(library, "system.posix_acl_access"), original)
        self.assertEqual(library.stat().st_mode & 0o777, 0o750)
        self.assertFalse(self.layout.target(rollout.TARGETS[-1]).exists())
        self.assert_untouched()

    @unittest.skipUnless(os.geteuid() == 0, "real UID worker probe requires root")
    def test_explicit_existing_account_can_import_protected_installed_code(self):
        self.installed_runtime()
        # Only the disposable fixture ancestors are opened for traversal.
        self.root.chmod(0o711)
        library = self.layout.root / "usr/local/lib/drlink"
        for directory in (self.layout.root, self.layout.root / "usr", self.layout.root / "usr/local", library.parent):
            directory.chmod(0o711)
        library.chmod(0o710)
        for name in self.files:
            self.layout.target(name).chmod(0o644)
        approved = self.root / "approved"
        approved.mkdir(mode=0o755)
        approved.chmod(0o755)
        proposed = rollout.multi_account_profile(["nobody", "root"], [str(approved)], True, reader="nobody")
        with self.assertRaisesRegex(rollout.RolloutError, "cannot load installed code"):
            rollout.verify_selected_worker(proposed, self.layout)
        with patch.object(rollout, "verify_installed_profile"):
            self.assertEqual(rollout.configure_installed(proposed, self.layout)["status"], "configured")
        rollout.verify_selected_worker(proposed, self.layout)
        raw = os.getxattr(library, "system.posix_acl_access")
        entries = {(tag, uid): perm for tag, perm, uid in struct.iter_unpack("<HHI", raw[4:])}
        self.assertEqual(entries[(2, pwd.getpwnam("nobody").pw_uid)], 5)
        self.assertEqual(library.stat().st_mode & 0o007, 0)
        self.assertEqual(library.stat().st_mode & 0o022, 0)
        self.assert_untouched()

    def test_default_preparation_preserves_explicit_profile(self):
        with patch.object(rollout, "state", return_value={"sha256":"existing"}), \
             patch.object(rollout.pwd, "getpwnam") as account, \
             patch.object(rollout.subprocess, "run") as execute:
            self.assertEqual(rollout.prepare_default_executor()["status"], "existing explicit profile preserved")
            account.assert_not_called()
            execute.assert_not_called()

    def test_check_is_read_only_and_lists_exact_targets(self):
        before = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        result = rollout.check(self.root, self.head, self.settings, self.layout)
        after = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual({item["path"] for item in result["changes"]},
                         {str(self.layout.target(name)) for name in rollout.TARGETS})
        self.mocks[-1].assert_not_called()
        self.assertFalse(self.layout.backups.exists())

    def test_check_rejects_missing_runtime_dependency_without_mutation(self):
        dependency = self.layout.root / next(iter(self.dependencies))
        dependency.unlink()
        before = self.layout.target(rollout.TARGETS[0]).read_bytes()
        with self.assertRaisesRegex(rollout.RolloutError, "dependency"):
            rollout.check(self.root, self.head, self.settings, self.layout)
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), before)
        self.mocks[-1].assert_not_called()
        self.assertFalse(self.layout.backups.exists())

    def test_apply_rejects_incompatible_runtime_dependency_before_restart(self):
        dependency = self.layout.root / "usr/local/lib/drlink/drlink_v24.py"
        dependency.write_bytes(b"# older Server without Server-self authorization\n")
        before = self.layout.target(rollout.TARGETS[0]).read_bytes()
        with self.assertRaisesRegex(rollout.RolloutError, "dependency"):
            self.install()
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), before)
        self.mocks[-1].assert_not_called()
        self.assertFalse(self.layout.backups.exists())

    def test_apply_and_rollback_preserve_unrelated_state(self):
        result = self.install()
        self.mocks[-2].assert_called_once_with(self.root, self.head, clean_required=True)
        for name, data in self.files.items():
            self.assertEqual(self.layout.target(name).read_bytes(), data)
        receipt = Path(result["receipt"])
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(set(json.loads(receipt.read_text())["files"]), set(rollout.TARGETS))
        self.assertEqual([call.args[0] for call in self.mocks[-1].call_args_list],
                         ["is-active", "daemon-reload", "restart", "is-active"])
        self.assert_untouched()
        rollout.rollback(receipt, self.layout)
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), b"# original module\n")
        for name in rollout.TARGETS[1:]:
            self.assertFalse(self.layout.target(name).exists())
        self.assert_untouched()

    def test_failed_restart_restores_original_and_absent_files(self):
        failed = False
        def service(action):
            nonlocal failed
            if action == "restart" and not failed:
                failed = True
                raise rollout.RolloutError("fixture first restart failed")
        self.mocks[-1].side_effect = service
        with self.assertRaisesRegex(rollout.RolloutError, "was rolled back"):
            self.install()
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), b"# original module\n")
        for name in rollout.TARGETS[1:]:
            self.assertFalse(self.layout.target(name).exists())
        self.assertEqual(sum(call.args[0] == "restart" for call in self.mocks[-1].call_args_list), 2)
        self.assert_untouched()

    def test_full_control_dropin_takes_precedence_without_changing_self_profile(self):
        self.install()
        environment = {}
        directory = self.layout.target(rollout.TARGETS[-1]).parent
        for path in sorted(directory.glob("*.conf")):
            for line in path.read_text().splitlines():
                if line.startswith("Environment="):
                    for assignment in shlex.split(line[len("Environment="):]):
                        key, value = assignment.split("=", 1)
                        environment[key] = value
        self.assertEqual(environment["DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED"], "1")
        self.assertEqual(environment["DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED"], "1")
        self.assertEqual(environment["DRLINK_MCP_SERVER_EXEC_USER"], self.account.pw_name)
        self.assert_untouched()

    def test_concurrent_edit_during_backup_is_preserved(self):
        target = self.layout.target(rollout.TARGETS[0])
        def service(action):
            if action == "is-active":
                target.write_bytes(b"# independently updated module\n")
        self.mocks[-1].side_effect = service
        with self.assertRaisesRegex(rollout.RolloutError, "changed while preparing"):
            self.install()
        self.assertEqual(target.read_bytes(), b"# independently updated module\n")
        for name in rollout.TARGETS[1:]:
            self.assertFalse(self.layout.target(name).exists())

    def test_rollback_rejects_later_edits_before_any_restore(self):
        result = self.install()
        changed = self.layout.target(rollout.TARGETS[1])
        changed.write_bytes(b"# later independent edit\n")
        self.mocks[-1].reset_mock()
        with self.assertRaisesRegex(rollout.RolloutError, "subsequently modified"):
            rollout.rollback(result["receipt"], self.layout)
        self.assertEqual(changed.read_bytes(), b"# later independent edit\n")
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), self.files[rollout.TARGETS[0]])
        self.mocks[-1].assert_not_called()

    def test_rollback_rejects_corrupt_backup(self):
        result = self.install()
        (Path(result["receipt"]).parent / "0.before").write_bytes(b"tampered backup")
        with self.assertRaisesRegex(rollout.RolloutError, "backup hash"):
            rollout.rollback(result["receipt"], self.layout)
        self.assertEqual(self.layout.target(rollout.TARGETS[0]).read_bytes(), self.files[rollout.TARGETS[0]])

    def test_rollback_preserves_later_permission_edit(self):
        result = self.install()
        target = self.layout.target(rollout.TARGETS[0])
        target.chmod(0o600)
        with self.assertRaisesRegex(rollout.RolloutError, "subsequently modified"):
            rollout.rollback(result["receipt"], self.layout)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_receipt_directory_traversal_is_rejected(self):
        with self.assertRaisesRegex(rollout.RolloutError, "dedicated rollout"):
            rollout.load_receipt(self.layout.backups / ".." / "receipt.json", self.layout)

    def test_operator_oauth_identity_hint_is_explicit_and_display_only(self):
        settings = rollout.profile(
            self.account.pw_name, [str(self.root)], os.geteuid() == 0,
            approval_identity="plugin-personal-e2e")
        self.assertEqual(settings["approval_identity"], "plugin-personal-e2e")
        conf = rollout.dropin(settings).decode()
        self.assertIn('Environment="DRLINK_MCP_OAUTH_OPERATOR_IDENTITY=plugin-personal-e2e"', conf)
        self.assertEqual(rollout.check(self.root, self.head, settings, self.layout)["profile"], settings)
        self.assertNotIn("DRLINK_MCP_OAUTH_OPERATOR_IDENTITY", rollout.dropin(self.settings).decode())
        for bad in ("", "agent with space", "agent<script>", "a\nEnvironment=BAD=1", "/tmp/x"):
            with self.assertRaisesRegex(rollout.RolloutError, "AI Identity name"):
                rollout.profile(self.account.pw_name, [str(self.root)], os.geteuid() == 0,
                                approval_identity=bad)

    def test_account_root_and_path_gates(self):
        with self.assertRaisesRegex(rollout.RolloutError, "separate --allow-root"):
            rollout.profile("root", [str(self.root)])
        for user, roots in (("", [str(self.root)]), (self.account.pw_name, []),
                            (self.account.pw_name, ["relative"]),
                            (self.account.pw_name, [str(self.root / "missing")])):
            with self.assertRaises(rollout.RolloutError):
                rollout.profile(user, roots, True)
        self.mocks[2].side_effect = rollout.RolloutError("root required")
        with self.assertRaisesRegex(rollout.RolloutError, "root required"):
            self.install()
        self.mocks[-2].assert_not_called()

    def test_symlink_target_is_rejected(self):
        target = self.layout.target(rollout.TARGETS[1])
        target.symlink_to(self.root / "unrelated")
        with self.assertRaisesRegex(rollout.RolloutError, "Symlink"):
            self.install()
        self.mocks[-1].assert_not_called()

    def test_dropin_is_separate_and_escapes_systemd_values(self):
        settings = dict(self.settings, roots=['/fixture/percent% and "quote"'])
        text = rollout.dropin(settings).decode()
        self.assertIn('percent%% and \\"quote\\"', text)
        self.assertNotIn("User=", text)
        self.assertNotIn("ExecStart", text)
        self.assertNotIn("OAUTH", text)
        self.assertIn("DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED=1", text)

    def test_real_git_clean_exact_head_provenance(self):
        self.patches[-2].stop()
        source = self.root / "source"
        (source / "lib").mkdir(parents=True)
        for name in (*rollout.MODULES, "drlink_mcp_server_executor.py", "drlink_v24.py", "drlink_rule_expiry.py"):
            (source / "lib" / name).write_text("VALUE = 1\n")
        def git(*args):
            return subprocess.check_output(["git", "-C", str(source), *args], stderr=subprocess.DEVNULL).decode().strip()
        git("init", "-q")
        git("add", "lib")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        head = git("rev-parse", "HEAD")
        selected = rollout.candidate(source, head, clean_required=True)
        self.assertTrue(selected["clean"])
        self.assertEqual(set(selected["files"]), set(rollout.TARGETS[:-1]))
        with self.assertRaisesRegex(rollout.RolloutError, "does not match"):
            rollout.candidate(source, "b" * 40, clean_required=True)
        with self.assertRaisesRegex(rollout.RolloutError, "requires --head"):
            rollout.candidate(source, clean_required=True)
        (source / "lib" / rollout.MODULES[0]).write_text("VALUE = 2\n")
        with self.assertRaisesRegex(rollout.RolloutError, "completely clean"):
            rollout.candidate(source, head, clean_required=True)


if __name__ == "__main__":
    unittest.main()
