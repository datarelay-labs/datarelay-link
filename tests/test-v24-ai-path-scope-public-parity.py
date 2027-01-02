#!/usr/bin/env python3
"""P1 Finding AA: public AI file path-scope configuration parity.

Expose existing ai_policy_path_scopes through public v2.4 CLI / Wizard /
ConfigurationBundle / test ai-access without weakening fail-closed runtime.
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

from drlink_control_plane import ControlPlane
import product_fixtures  # noqa: E402,F401
import drlink_control_cli as cli
import drlink_v24 as v24
from drlink_v24_bundle import apply_v24_plan, export_configuration_v24, prepare_v24_plan
from drlink_v24_wizard import ScriptedIO, set_wizard_io


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")


def _verify(plane: ControlPlane, name: str) -> None:
    plane.conn.execute(
        "UPDATE ai_principals SET credential_status = 'verified', enabled = 1 WHERE name = ?",
        (name,),
    )
    plane.conn.commit()


class AiPathScopePublicParity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ai-paths-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)
        self.vendor = Path(self.tmp) / "var" / "lib" / "vendor"
        self.vendor.mkdir(parents=True, exist_ok=True)
        (self.vendor / "app.log").write_text("payload\n", encoding="utf-8")
        self.etc = Path(self.tmp) / "etc"
        self.etc.mkdir(parents=True, exist_ok=True)
        (self.etc / "config.yaml").write_text("secret: 1\n", encoding="utf-8")
        self.vendor_glob = str(self.vendor / "**")
        self._seed()

    def tearDown(self):
        set_wizard_io(None)
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM"):
            os.environ.pop(key, None)

    def _seed(self) -> None:
        self.plane.set_ai_principal("bot", enabled=True)
        _verify(self.plane, "bot")
        self.plane.upsert_client(
            "a" * 32, label="ubuntu-prod", hostname="ubuntu-prod", connected=True
        )
        v24.set_permission_object(
            self.plane,
            "read-only",
            permissions=["host-info", "file-read"],
            oneshot=True,
        )
        v24.set_permission_object(
            self.plane, "info-only", permissions=["host-info"], oneshot=True
        )

    def _run(self, *tokens):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.dispatch(list(tokens), root=self.tmp, plane=self.plane)
        return rc, out.getvalue(), err.getvalue()

    def _auth(self, capability: str, *, operand: str | None = None) -> dict:
        return v24.authorize_ai_capability_v24(
            self.plane,
            identity="bot",
            destination="ubuntu-prod",
            capability=capability,
            operand=operand,
        )

    def test_windows_native_path_scope_is_bound_to_signed_executor_dialect(self):
        from drlink_control_plane import windows_absolute_path, windows_path_allowed
        self.assertEqual(windows_absolute_path(r"c:\Data\report.txt"), "C:/Data/report.txt")
        for invalid in (r"C:relative", r"\\server\share\file", r"\\?\C:\Data\file", "C:/Data/../file", "C:/Data/file:stream", "C:/Data/NUL.txt", "C:/Data/COM1.log", "C:/Data/CONIN$", "C:/Data/report.", "C:/Data/report ", "C:/Data/%2e%2e/file", "C:/Data/SHORT~1", "C:/Data//file", "C:/Data/*.txt"):
            self.assertIsNone(windows_absolute_path(invalid), invalid)
            self.assertFalse(windows_path_allowed(invalid, ["/**"]), invalid)
        self.assertTrue(windows_path_allowed("C:/Data/report.txt", ["C:/Data/**"]))
        self.assertFalse(windows_path_allowed("C:/Data-other/report.txt", ["C:/Data/**"]))
        self.assertFalse(windows_path_allowed("C:/data/report.txt", ["C:/Data/**"]))
        self.assertFalse(windows_path_allowed("C:/Data/report.txt", ["/Data/**"]))
        self.assertTrue(windows_path_allowed("C:/Data/report.txt", ["/**"]))
        v24.set_ai_access_rule(self.plane, "native-path", source="bot", destination="ubuntu-prod", permission="read-only", paths=["C:/Data/**"], enabled=True, oneshot=True)
        self.assertEqual(self._auth("read_file", operand="C:/Data/report.txt")["action"], "DENY")
        self.plane.record_ai_executor_platform("a" * 32, "windows")
        self.assertEqual(self._auth("read_file", operand="C:/Data/report.txt")["action"], "ALLOW")
        self.assertEqual(self._auth("read_file", operand="C:/Elsewhere/report.txt")["action"], "DENY")
        self.assertEqual(self._auth("read_file", operand="/Data/report.txt")["action"], "DENY")
        self.plane.record_ai_executor_platform("a" * 32, "posix")
        self.assertEqual(self._auth("read_file", operand="C:/Data/report.txt")["action"], "DENY")

    def test_native_rule_wizard_reviews_default_and_additional_accounts(self):
        from unittest.mock import patch
        v24.set_permission_object(self.plane, "ops", permissions=["host-info","command-exec","file-read"], oneshot=True)
        # Two approved accounts: the wizard asks for the account and the second one; Edit chooses the directories.
        script = ScriptedIO(["bot", "server:self", "custom", "ops",
                             "aella", "y", "Permanent", "2", "File access", "2", self.vendor_glob, "1"])
        set_wizard_io(script)
        with patch.object(self.plane, "native_mcp_local_accounts", return_value=["aella","root"]):
            rc, out, err = self._run("set","ai-access","native-wizard")
        self.assertEqual(rc, 0, err)
        row = self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='native-wizard'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(v24.ai_rule_execution(row), {"default":"aella","accounts":["aella","root"]})
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "native-wizard"), [self.vendor_glob])
        self.assertIn("Run As on this Server", "".join(script.out))

    def test_native_policy_test_distinguishes_policy_and_execution_grant(self):
        import json
        import pwd
        from unittest.mock import patch
        name=pwd.getpwuid(os.geteuid()).pw_name
        v24.set_permission_object(self.plane,"command-only",permissions=["command-exec"],oneshot=True)
        v24.set_ai_access_rule(self.plane,"native-diagnostic",source="bot",destination="server:self",
            permission="command-only",execution={"default":name,"accounts":[name]},enabled=True,confirm=True)
        settings={"DRLINK_MCP_SERVER_"+key:"1" for key in ("SELF_ENABLED","LOCAL_EXEC_ENABLED","FULL_CONTROL_ENABLED","ADMIN_ENABLED")}
        settings["DRLINK_MCP_SERVER_ALLOWED_ROOTS"]=str(self.vendor)
        settings["DRLINK_MCP_SERVER_EXEC_ACCOUNTS"]=json.dumps({name:{"uid":os.geteuid(),"cwd":str(self.vendor),"roots":[str(self.vendor)]}})
        settings.update(DRLINK_MCP_SERVER_EXEC_USER="",DRLINK_MCP_SERVER_DEFAULT_CWD="",
                        DRLINK_MCP_SERVER_READ_USER="")
        import drlink_mcp_full_control as full
        # The prior #355 diagnostic convergence requires a matching trusted
        # stored profile as well as running settings. Keep the real parser and
        # consistency check; substitute only the fixture's protected-file read.
        with patch.object(self.plane,"_native_mcp_runtime_settings",return_value=settings), \
             patch.object(full,"read_managed_profile",return_value=None):
            rc,out,err=self._run("test","ai-access","source","bot","destination","server:self","permission","command-only")
            self.assertEqual(rc,0,err)
            self.assertIn("command-exec: NOT TESTED",out)
        with patch.object(self.plane,"_native_mcp_runtime_settings",return_value=settings), \
             patch.object(full,"read_managed_profile",return_value=settings):
            rc,out,err=self._run("test","ai-access","source","bot","destination","server:self","permission","command-only")
            self.assertEqual(rc,0,err)
            self.assertIn("Policy Result:\n  ALLOW",out)
            self.assertIn("command-exec: DENY (NO_COMPLETE_EXECUTION_GRANT)",out)
            self.assertIn("Live OS execution: NOT TESTED",out)
            v24.set_ai_access_rule(self.plane,"native-diagnostic",paths=[self.vendor_glob],confirm=True)
            rc,out,err=self._run("test","ai-access","source","bot","destination","server:self","permission","command-only")
            self.assertEqual(rc,0,err)
            self.assertIn("command-exec: ALLOW (ALLOWED) account="+name,out)
            self.assertIn("Default cwd", "\n".join(self.plane._native_mcp_diagnostics()))

    def test_native_readonly_without_reader_cancels_before_rule_creation(self):
        from unittest.mock import patch
        script=ScriptedIO(["bot","server:self","Read Only","n"])
        set_wizard_io(script)
        with patch.object(self.plane,"native_mcp_reader_ready",return_value=False):
            rc,out,err=self._run("set","ai-access","native-reader")
        self.assertEqual(rc,0,err)
        self.assertIn("No OS account of this Server is approved for AI operations without administrator rights","".join(script.out))
        self.assertIsNone(self.plane.conn.execute("SELECT id FROM ai_policy_rules WHERE name='native-reader'").fetchone())

    def test_management_to_reader_review_replaces_old_binding(self):
        import pwd
        from unittest.mock import patch
        reader=pwd.getpwuid(os.geteuid()).pw_name
        if os.geteuid()==0:
            reader="nobody"
        v24.set_permission_object(self.plane,"ops",permissions=["command-exec","file-read"],oneshot=True)
        v24.set_ai_access_rule(self.plane,"native-to-reader",source="bot",destination="server:self",
            permission="ops",paths=[self.vendor_glob],execution={"default":"root","accounts":["root"]},
            enabled=True,confirm=True)
        revision=self.plane.current_revision()
        with self.assertRaisesRegex(v24.ControlPlaneError,"single nonprivileged reader"):
            v24.set_ai_access_rule(self.plane,"native-to-reader",permission="read-only",confirm=True)
        self.assertEqual(self.plane.current_revision(),revision)
        script=ScriptedIO(["2","Permissions","Read Only","1","y"])
        set_wizard_io(script)
        with patch.object(self.plane,"native_mcp_local_accounts",return_value=["root",reader]), \
             patch.object(self.plane,"native_mcp_reader_account",return_value=reader,create=True):
            rc,out,err=self._run("set","ai-access","native-to-reader")
        self.assertEqual(rc,0,err)
        row=self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='native-to-reader'").fetchone()
        self.assertEqual(v24.ai_rule_execution(row),{"default":reader,"accounts":[reader]})
        self.assertIn("Run As          : "+reader,"".join(script.out))
        kwargs=dict(identity="bot",destination="server:self",local_accounts=["root",reader],
                    reader_account=reader,operand=str(self.vendor/"app.log"))
        self.assertEqual(v24.resolve_ai_execution_grant(self.plane,capability="read_file",**kwargs)["action"],"ALLOW")
        self.assertEqual(v24.resolve_ai_execution_grant(self.plane,capability="read_file",run_as="root",**kwargs)["action"],"DENY")
        self.assertEqual(v24.resolve_ai_execution_grant(self.plane,capability="exec",**kwargs)["action"],"DENY")

    def test_native_invalid_account_roots_are_not_offered_as_ready(self):
        import json,pwd
        from unittest.mock import patch
        import drlink_mcp_full_control as full
        user=pwd.getpwuid(os.geteuid()).pw_name
        settings={"DRLINK_MCP_SERVER_"+key:"1" for key in ("SELF_ENABLED","LOCAL_EXEC_ENABLED","FULL_CONTROL_ENABLED","ADMIN_ENABLED")}
        settings["DRLINK_MCP_SERVER_ALLOWED_ROOTS"]=str(self.vendor)
        settings["DRLINK_MCP_SERVER_READ_USER"]=user if os.geteuid()!=0 else ""
        for cwd,roots in ((str(self.vendor),[str(self.vendor/"missing")]),
                          (str(self.vendor/"missing"),[str(self.vendor)]),
                          ("/",[str(self.vendor)])):
            settings["DRLINK_MCP_SERVER_EXEC_ACCOUNTS"]=json.dumps({user:{"uid":os.geteuid(),"cwd":cwd,"roots":roots}})
            with patch.object(self.plane,"_native_mcp_runtime_settings",return_value=settings):
                self.assertEqual(self.plane.native_mcp_runtime_status()["readiness"],"Not ready")
                self.assertEqual(self.plane.native_mcp_local_accounts(),[])
                self.assertFalse(self.plane.native_mcp_reader_ready())
                self.assertEqual(self.plane.native_mcp_account_details(),[])

    def test_native_command_only_wizard_includes_cwd_scope(self):
        from unittest.mock import patch
        v24.set_permission_object(self.plane,"command-only",permissions=["host-info","command-exec"],oneshot=True)
        script=ScriptedIO(["bot","server:self","custom","command-only","Permanent","1"])
        set_wizard_io(script)
        with patch.object(self.plane,"native_mcp_local_accounts",return_value=["aella"]):
            rc,out,err=self._run("set","ai-access","native-command")
        self.assertEqual(rc,0,err)
        self.assertEqual(v24.resolve_ai_execution_grant(self.plane,identity="bot",
            destination="server:self",capability="exec",local_accounts=["aella"],
            operand=str(self.vendor))["action"],"ALLOW")

    def test_missing_native_profile_never_saves_enabled_management_rule(self):
        from unittest.mock import patch
        v24.set_permission_object(self.plane,"command-only",permissions=["host-info","command-exec"],oneshot=True)
        script=ScriptedIO(["bot","server:self","custom","command-only","n"])
        set_wizard_io(script)
        with patch.object(self.plane,"native_mcp_local_accounts",return_value=[]):
            rc,out,err=self._run("set","ai-access","missing-native")
        self.assertIsNone(self.plane.conn.execute("SELECT id FROM ai_policy_rules WHERE name='missing-native'").fetchone())
        self.assertIn("Approve one now? It is a local approval of this Server only", "".join(script.out))

    def test_native_rule_can_enter_same_server_setup_inline(self):
        from unittest.mock import patch
        v24.set_permission_object(self.plane,"command-only",permissions=["command-exec"],oneshot=True)
        script=ScriptedIO(["bot","server:self","custom","command-only","y","Permanent","1"])
        set_wizard_io(script)
        approved=[]
        with patch.object(self.plane,"native_mcp_local_accounts",side_effect=lambda:list(approved)), \
             patch("drlink_v24_wizard.run_local_execution_setup",side_effect=lambda *_a:approved.append("aella")) as setup:
            rc,out,err=self._run("set","ai-access","inline-native")
        self.assertEqual(rc,0,err)
        setup.assert_called_once()
        row=self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='inline-native'").fetchone()
        self.assertEqual(v24.ai_rule_execution(row),{"default":"aella","accounts":["aella"]})

    def test_native_edit_shows_existing_and_proposed_accounts(self):
        from unittest.mock import patch
        v24.set_permission_object(self.plane,"command-only",permissions=["command-exec"],oneshot=True)
        v24.set_ai_access_rule(self.plane,"native-edit",source="bot",destination="server:self",
            permission="command-only",paths=[self.vendor_glob],
            execution={"default":"aella","accounts":["aella","root"]},enabled=True,confirm=True)
        script=ScriptedIO(["2","Run As","aella","n","1","y"])
        set_wizard_io(script)
        with patch.object(self.plane,"native_mcp_local_accounts",return_value=["aella","root"]):
            rc,out,err=self._run("set","ai-access","native-edit")
        self.assertEqual(rc,0,err)
        rendered="".join(script.out)
        self.assertIn("Before",rendered)
        self.assertIn("Run As : aella (also allowed: root)",rendered)
        self.assertIn("Run As : aella\n",rendered[rendered.rindex("After"):])
        row=self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='native-edit'").fetchone()
        self.assertEqual(v24.ai_rule_execution(row),{"default":"aella","accounts":["aella"]})

    def test_full_management_default_paths_and_managed_no_account_prompt(self):
        script=ScriptedIO(["bot","Individual Managed Host","ubuntu-prod","Run Commands & Manage Files","/**","Permanent","1"])
        set_wizard_io(script)
        rc,out,err=self._run("set","ai-access","managed-full")
        self.assertEqual(rc,0,err)
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane,"managed-full"),["/**"])
        self.assertNotIn("Run As on","".join(script.out))

    def test_managed_hosts_keep_central_policy_without_account_binding(self):
        v24.set_permission_object(self.plane,"ops",permissions=["host-info","command-exec"],oneshot=True)
        rc,out,err=self._run("set","ai-access","managed-ops","source","bot",
            "destination","ubuntu-prod","permission","ops","enabled")
        self.assertEqual(rc,0,err)
        self.assertEqual(self._auth("exec")["action"],"ALLOW")
        revision=self.plane.current_revision()
        rc,out,err=self._run("set","ai-access","managed-ops","accounts","root","default-account","root")
        self.assertNotEqual(rc,0)
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(self._auth("exec")["action"],"ALLOW")
        import yaml
        doc={"configurationBundle":{"context":"server","aiAccess":{"rules":[{
            "name":"managed-ops","execution":{"default":"root","accounts":["root"]}}]}}}
        with self.assertRaises(v24.ControlPlaneError):
            prepare_v24_plan(self.plane,yaml.safe_dump(doc),role="server")
        self.assertEqual(self.plane.current_revision(),revision)
        with self.assertRaises(v24.ControlPlaneError):
            v24.set_ai_access_rule(self.plane,"group-ops",source="bot",
                destination=v24.TRUSTED_MANAGED_HOSTS_TARGET,permission="ops",
                execution={"default":"root","accounts":["root"]},enabled=True,confirm=True)
        v24.set_ai_access_rule(self.plane,"native-ops",source="bot",destination="server:self",
            permission="ops",execution={"default":"root","accounts":["root"]},enabled=True,confirm=True)
        with self.assertRaises(v24.ControlPlaneError):
            v24.set_ai_access_rule(self.plane,"native-ops",destination="ubuntu-prod",confirm=True)
        row=self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='native-ops'").fetchone()
        self.assertEqual(row["destination_ref_kind"],"server")
        self.assertEqual(v24.ai_rule_execution(row),{"default":"root","accounts":["root"]})

    def test_uei_approved_profile_grants_are_exact_and_nonwidening(self):
        import copy,json
        v24.set_permission_object(self.plane,'uei-ops',permissions=['command-exec','file-read'],oneshot=True)
        v24.set_ai_access_rule(self.plane,'uei-target',source='bot',destination='ubuntu-prod',
            permission='uei-ops',paths=[self.vendor_glob],enabled=True,confirm=True)
        def entry(name,uid,admin=False):
            return {'identity':{'name':name,'uid':uid,'gid':uid,'home':'/home/'+name,
                'groups':[uid],'shell':'/bin/sh','source':'a'*64},'administrative':admin,
                'roots':[str(self.vendor)],'cwd':str(self.vendor)}
        profile={'version':1,'generation':'b'*64,'default':'developer','accounts':{
            'developer':entry('developer',1000),'other':entry('other',1001),'root':entry('root',0,True)}}
        kwargs=dict(identity='bot',destination='ubuntu-prod',capability='exec',
            local_accounts=['developer','other','root'],operand=str(self.vendor))
        def resolve(**options):
            return v24.resolve_ai_execution_grant(self.plane,**dict(kwargs,approved_profile=profile,**options))
        def binding(value):
            self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE name=?',
                (json.dumps(value),'uei-target'))
            self.plane.conn.commit()
        # Current public schema still refuses host-default until UEI dispatch is
        # wired. Exercise the future stored representation in the isolated DB.
        self.assertEqual(resolve(legacy_account='root')['action'],'DENY')
        self.assertEqual(v24.resolve_ai_execution_grant(self.plane,**kwargs)['reason_code'],'EXECUTION_PROFILE_REQUIRED')
        binding({'mode':'host-default'})
        result=resolve()
        self.assertEqual(result['account'],'developer')
        self.assertEqual(result['accounts'],['developer'])
        self.assertEqual(result['execution_identity']['generation'],profile['generation'])
        self.assertEqual(resolve(run_as='other')['action'],'DENY')
        self.assertEqual(resolve(operand=None)['account'],'developer')
        self.assertEqual(resolve(operand=str(self.vendor/'..'/'outside'))['action'],'DENY')
        # Existing server path aliases must not affect an authenticated remote
        # target's lexical scope. The Agent still verifies actual paths.
        remote_alias = self.vendor/'remote-directory'
        remote_alias.symlink_to(self.etc,target_is_directory=True)
        self.assertEqual(resolve(operand=str(remote_alias))['action'],'ALLOW')
        self.assertEqual(resolve(operand=str(self.etc))['action'],'DENY')
        rule_id = result['winner']['id']
        self.plane.conn.execute('UPDATE ai_policy_path_scopes SET pattern=? WHERE rule_id=?',('/**',rule_id))
        self.plane.conn.commit()
        self.assertEqual(resolve(operand=str(self.etc))['action'],'DENY')
        self.plane.conn.execute('UPDATE ai_policy_path_scopes SET pattern=? WHERE rule_id=?',(self.vendor_glob,rule_id))
        self.plane.conn.commit()

        self.assertEqual(resolve(run_as='root')['action'],'DENY')
        profile['default']='root'
        self.assertEqual(resolve()['action'],'DENY')
        profile['default']='developer'
        binding({'default':'developer','accounts':['developer','root']})
        self.assertEqual(resolve(run_as='root')['account'],'root')
        first=resolve()['execution_identity']
        profile['generation']='c'*64
        self.assertNotEqual(resolve()['execution_identity'],first)
        profile['accounts']['root']['administrative']=False
        self.assertEqual(resolve()['reason_code'],'INVALID_EXECUTION_PROFILE')
        profile['accounts']['root']['administrative']=True
        binding({'mode':'host-default','accounts':['root']})
        self.assertEqual(resolve()['action'],'DENY')
        self.plane.conn.execute('UPDATE ai_policy_rules SET execution_json=? WHERE name=?',
            ('{"mode":"host-default","mode":"host-default"}','uei-target'))
        self.plane.conn.commit()
        self.assertEqual(resolve()['action'],'DENY')
        binding({'mode':'host-default'})
        self.plane.record_ai_executor_platform('a'*32,'windows')
        self.assertEqual(resolve()['reason_code'],'UNSUPPORTED_EXECUTION_PROFILE_PLATFORM')

    def test_uei_public_host_default_and_explicit_binding_roundtrip(self):
        import json,yaml
        v24.set_permission_object(self.plane,"uei-ops",permissions=["host-info","command-exec"],oneshot=True)
        def stored(name):
            row=self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name=?",(name,)).fetchone()
            return v24.ai_rule_execution(row)
        rc,out,err=self._run("set","ai-access","uei-public","source","bot","destination","ubuntu-prod",
            "permission","uei-ops","paths",self.vendor_glob,"execution","host-default","enabled")
        self.assertEqual(rc,0,err)
        self.assertEqual(stored("uei-public"),{"mode":"host-default"})
        self.assertEqual(self._auth("exec")["action"],"DENY")
        rc,out,err=self._run("show","ai-access","uei-public")
        self.assertEqual(rc,0,err);self.assertIn("host-default",out)
        rc,out,err=self._run("set","ai-access","uei-public","execution","host-default",
            "accounts","root","default-account","root")
        self.assertNotEqual(rc,0)
        self.assertEqual(stored("uei-public"),{"mode":"host-default"})
        def entry(name,uid,admin=False):
            return {"identity":{"name":name,"uid":uid,"gid":uid,"home":"/home/"+name,
                "groups":[uid],"shell":"/bin/sh","source":"a"*64},"administrative":admin,
                "roots":[str(self.vendor)],"cwd":str(self.vendor)}
        profile={"version":1,"generation":"b"*64,"default":"developer",
            "accounts":{"developer":entry("developer",1000),"other":entry("other",1001),"root":entry("root",0,True)}}
        self.plane.record_uei_executor("a"*32,enrollment="c"*64,profile=profile,worker="native-job-v1")
        def resolve(**extra):
            return v24.resolve_ai_execution_grant(self.plane,identity="bot",destination="ubuntu-prod",
                capability="exec",operand=str(self.vendor),local_accounts=list(profile["accounts"]),
                approved_profile=profile,**extra)
        self.assertEqual(resolve()["account"],"developer")
        self.assertEqual(resolve(run_as="other")["action"],"DENY")
        from frp_ctl_grammar import match
        grammar=match(["set","ai-access","uei-public","execution","host-default"],"server")
        self.assertEqual(grammar["status"],"ok",grammar)
        script=ScriptedIO(["2","Run As","1","1"])
        set_wizard_io(script)
        rc,out,err=self._run("set","ai-access","uei-public")
        set_wizard_io(None)
        self.assertEqual(rc,0,err)
        self.assertEqual(stored("uei-public"),{"mode":"host-default"})
        self.assertIn("The default approved for the host (now developer; recommended)","".join(script.out))
        rc,out,err=self._run("set","ai-access","uei-public","accounts","developer,other","default-account","developer")
        self.assertEqual(rc,0,err)
        self.assertEqual(resolve(run_as="other")["account"],"other")
        self.assertEqual(resolve(run_as="root")["action"],"DENY")
        document={"configurationBundle":{"context":"server","aiAccess":{"rules":[{
            "name":"uei-public","execution":{"mode":"host-default"}}]}}}
        plan=prepare_v24_plan(self.plane,yaml.safe_dump(document),role="server")
        apply_v24_plan(self.plane,plan,confirm=True)
        self.assertEqual(stored("uei-public"),{"mode":"host-default"})
        exported=yaml.safe_load(export_configuration_v24(self.plane))
        rule=next(r for r in exported["configurationBundle"]["aiAccess"]["rules"] if r["name"]=="uei-public")
        self.assertEqual(rule["execution"],{"mode":"host-default"})
        self.assertEqual(resolve(run_as="other")["action"],"DENY")
        with self.assertRaises(v24.ControlPlaneError):
            v24.set_ai_access_rule(self.plane,"uei-public",destination="server:self",confirm=True)
        self.assertEqual(stored("uei-public"),{"mode":"host-default"})
        for value in (None,{"mode":"host-default","accounts":["root"]},{"mode":"root"}):
            document["configurationBundle"]["aiAccess"]["rules"][0]["execution"]=value
            with self.assertRaises(v24.ControlPlaneError):
                prepare_v24_plan(self.plane,yaml.safe_dump(document),role="server")
        self.plane.record_uei_executor("a"*32,enrollment="c"*64,profile=None)
        self.assertEqual(self._auth("exec")["action"],"DENY")
        rc,out,err=self._run("set","ai-access","uei-public","disabled")
        self.assertEqual(rc,0,err)

    def test_execution_binding_cli_bundle_roundtrip_and_omitted_edit(self):
        import yaml
        v24.set_permission_object(self.plane, "ops", permissions=["host-info", "command-exec"], oneshot=True)
        rc, out, err = self._run("set", "ai-access", "multi-user", "source", "bot",
            "destination", "server:self", "permission", "ops", "paths", self.vendor_glob,
            "accounts", "aella,root", "default-account", "aella", "enabled")
        self.assertEqual(rc, 0, err)
        binding = {"accounts":["aella","root"],"default":"aella"}
        def stored():
            row = self.plane.conn.execute("SELECT * FROM ai_policy_rules WHERE name='multi-user'").fetchone()
            return v24.ai_rule_execution(row)
        self.assertEqual(stored(), binding)
        rc, out, err = self._run("show", "ai-access", "multi-user")
        self.assertEqual(rc, 0, err)
        self.assertIn("Default account: aella", out)
        self.assertIn("aella, root", out)
        revision = self.plane.current_revision()
        rc, out, err = self._run("set", "ai-access", "multi-user", "accounts", "root")
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.plane.current_revision(), revision)
        self.assertEqual(stored(), binding)
        data = yaml.safe_load(export_configuration_v24(self.plane))
        rule = next(item for item in data["configurationBundle"]["aiAccess"]["rules"] if item["name"]=="multi-user")
        self.assertEqual(rule["execution"], binding)
        doc = {"configurationBundle":{"context":"server","aiAccess":{"rules":[{"name":"multi-user",
             "execution":{"accounts":["root"],"default":"root"}}]}}}
        plan = prepare_v24_plan(self.plane, yaml.safe_dump(doc), role="server")
        self.assertTrue(any("execution account" in warning.lower() for warning in plan.security_impact))
        from unittest.mock import patch
        from drlink_control_plane import ConfirmationRequired
        with patch.dict(os.environ,{"DRLINK_CONFIRM":"no"}):
            with self.assertRaises(ConfirmationRequired):
                apply_v24_plan(self.plane, plan, confirm=False)
        self.assertEqual(stored(),binding)
        apply_v24_plan(self.plane, plan, confirm=True)
        self.assertEqual(stored(), {"accounts":["root"],"default":"root"})
        doc["configurationBundle"]["aiAccess"]["rules"][0] = {"name":"multi-user","paths":[self.vendor_glob]}
        plan = prepare_v24_plan(self.plane, yaml.safe_dump(doc), role="server")
        apply_v24_plan(self.plane, plan, confirm=True)
        self.assertEqual(stored(), {"accounts":["root"],"default":"root"})
        doc["configurationBundle"]["aiAccess"]["rules"][0]["execution"] = {"accounts":["aella"],"default":"root"}
        with self.assertRaises(Exception):
            prepare_v24_plan(self.plane, yaml.safe_dump(doc), role="server")
        self.assertEqual(stored(), {"accounts":["root"],"default":"root"})

    def test_cli_can_configure_path_scopes_for_file_rule(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "paths",
            self.vendor_glob,
            "enabled",
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            v24.list_ai_policy_path_scopes(self.plane, "allow-read"),
            [self.vendor_glob],
        )
        rc, out, err = self._run("show", "ai-access", "allow-read")
        self.assertEqual(rc, 0, err)
        self.assertIn(self.vendor_glob, out)
        self.assertIn("Paths", out)

    def test_missing_path_scope_remains_fail_closed(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "enabled",
        )
        self.assertEqual(rc, 0, err)
        denied = self._auth("read_file", operand=str(self.vendor / "app.log"))
        self.assertEqual(denied["action"], "DENY")
        self.assertIn("path scope", denied["reason"])

    def test_in_scope_allow_out_of_scope_deny(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "paths",
            "%s,/opt/other/**" % self.vendor_glob,
            "enabled",
        )
        self.assertEqual(rc, 0, err)
        allowed = self._auth("read_file", operand=str(self.vendor / "app.log"))
        self.assertEqual(allowed["action"], "ALLOW")
        outside = self._auth("read_file", operand=str(self.etc / "config.yaml"))
        self.assertEqual(outside["action"], "DENY")
        self.assertIn("outside allowed scope", outside["reason"])

    def test_a_link_on_the_server_does_not_decide_about_a_path_of_a_host(self):
        """The path names a file of the host. The Server may have a link of the same name."""
        link = Path(self.tmp) / "shared"
        link.symlink_to(self.etc)
        rc, _out, err = self._run(
            "set", "ai-access", "allow-read", "source", "bot", "destination", "ubuntu-prod",
            "permission", "read-only", "paths", str(link / "**"), "enabled")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self._auth("read_file", operand=str(link / "config.yaml"))["action"], "ALLOW")
        # What the Server's link points to is not in the scope.
        self.assertEqual(self._auth("read_file", operand=str(self.etc / "config.yaml"))["action"], "DENY")
        for operand in (str(link) + "/../etc/config.yaml", str(link) + "/%2e%2e/etc/config.yaml",
                        str(link) + "x/config.yaml", str(link)[1:], "", None):
            with self.subTest(operand=operand):
                self.assertEqual(self._auth("read_file", operand=operand)["action"], "DENY")

    def test_non_file_permission_does_not_require_paths(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-info",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "info-only",
            "enabled",
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "allow-info"), [])
        self.assertEqual(self._auth("get_system_info")["action"], "ALLOW")
        rc, out, err = self._run(
            "test",
            "ai-access",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "info-only",
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("ALLOW", out)
        self.assertNotIn("path context", out.lower())

    def test_partial_edit_preserves_omitted_paths_and_explicit_clear(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "paths",
            self.vendor_glob,
            "enabled",
        )
        self.assertEqual(rc, 0, err)
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "destination",
            "ubuntu-prod",
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            v24.list_ai_policy_path_scopes(self.plane, "allow-read"),
            [self.vendor_glob],
        )
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "paths",
            "-",
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "allow-read"), [])

    def test_bundle_cli_parity_export_reapply_no_change(self):
        yaml_text = """
configurationBundle:
  context: server
  permissionObjects:
    - name: read-only
      permissions: [host-info, file-read]
  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-read
        source: bot
        destination: ubuntu-prod
        permission: read-only
        paths:
          - %s
        enabled: true
""" % self.vendor_glob
        plan = prepare_v24_plan(self.plane, yaml_text)
        apply_v24_plan(self.plane, plan)
        self.assertEqual(
            v24.list_ai_policy_path_scopes(self.plane, "allow-read"),
            [self.vendor_glob],
        )
        exported = export_configuration_v24(self.plane)
        self.assertIn("paths:", exported)
        self.assertIn(self.vendor_glob, exported)
        plan2 = prepare_v24_plan(self.plane, exported)
        kinds = {(c.get("op"), c.get("kind"), c.get("name")) for c in plan2.changes}
        self.assertIn(("NO_CHANGE", "ai-access-rule", "allow-read"), kinds)

        # Omit paths on edit preserves scopes.
        omit_yaml = """
configurationBundle:
  context: server
  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-read
        source: bot
        destination: ubuntu-prod
        permission: read-only
        enabled: true
"""
        plan3 = prepare_v24_plan(self.plane, omit_yaml)
        apply_v24_plan(self.plane, plan3)
        self.assertEqual(
            v24.list_ai_policy_path_scopes(self.plane, "allow-read"),
            [self.vendor_glob],
        )

        # Explicit empty paths clears.
        clear_yaml = """
configurationBundle:
  context: server
  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-read
        source: bot
        destination: ubuntu-prod
        permission: read-only
        paths: []
        enabled: true
"""
        plan4 = prepare_v24_plan(self.plane, clear_yaml)
        apply_v24_plan(self.plane, plan4)
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "allow-read"), [])

    def test_test_ai_access_path_aware_and_mcp_agree(self):
        rc, _out, err = self._run(
            "set",
            "ai-access",
            "allow-read",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "paths",
            self.vendor_glob,
            "enabled",
        )
        self.assertEqual(rc, 0, err)

        # Without path: must not claim unconditional ALLOW.
        rc, out, err = self._run(
            "test",
            "ai-access",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("DENY", out)
        self.assertIn("path context", out.lower())

        in_path = str(self.vendor / "app.log")
        out_path = str(self.etc / "config.yaml")
        rc, out, err = self._run(
            "test",
            "ai-access",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "path",
            in_path,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("ALLOW", out)
        self.assertEqual(self._auth("read_file", operand=in_path)["action"], "ALLOW")

        rc, out, err = self._run(
            "test",
            "ai-access",
            "source",
            "bot",
            "destination",
            "ubuntu-prod",
            "permission",
            "read-only",
            "path",
            out_path,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("DENY", out)
        self.assertEqual(self._auth("read_file", operand=out_path)["action"], "DENY")

    def test_noninteractive_bare_rule_cannot_create_old_policy(self):
        before = self.plane.current_revision()
        set_wizard_io(None)
        rc, _, err = self._run("set", "ai-access", "bare")
        self.assertNotEqual(rc, 0)
        self.assertIn("TTY", err)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_access_rules").fetchone()[0], 0)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM ai_policy_rules").fetchone()[0], 0)
        self.assertEqual(self.plane.current_revision(), before)

    def test_first_mode_free_rule_and_retired_mode_rejected(self):
        before = self.plane.current_revision()
        rc, _, err = self._run("set", "ai-access", "bad", "mode", "whitelist",
                               "source", "bot", "destination", "ubuntu-prod",
                               "permission", "info-only", "enabled")
        self.assertNotEqual(rc, 0)
        self.assertIn("mode", err)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertIsNone(v24.get_access_policy(self.plane, "ai")["mode"])
        rc, _, err = self._run("set", "ai-access", "good", "source", "bot",
                               "destination", "ubuntu-prod", "permission", "info-only", "enabled")
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.get_access_policy(self.plane, "ai")["mode"], "whitelist")

    def test_named_free_profile_review_cancel_then_apply(self):
        before = self.plane.current_revision()
        answers = ["bot", "Individual Managed Host", "ubuntu-prod", "Read Only",
                   self.vendor_glob, "Permanent", "2", "Rule name", "profile-rule"]
        set_wizard_io(ScriptedIO(answers + ["3"]))
        rc, _, err = self._run("set", "ai-access")
        self.assertEqual(rc, 0, err)
        self.assertIsNone(v24.get_permission_object(self.plane, "profile-read-only"))
        self.assertEqual(self.plane.current_revision(), before)
        set_wizard_io(ScriptedIO(answers + ["1"]))
        rc, _, err = self._run("set", "ai-access")
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.expand_permissions(self.plane, "profile-read-only"),
                         {"host-info", "process-read", "file-read"})
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "profile-rule"), [self.vendor_glob])
        self.assertEqual(self._auth("read_file", operand=str(self.vendor / "app.log"))["action"], "ALLOW")
        self.assertEqual(self._auth("read_file", operand=str(self.etc / "config.yaml"))["action"], "DENY")
        self.assertEqual(self._auth("exec", operand="id")["action"], "DENY")

    def test_builtin_profile_collision_does_not_rewrite_existing_permission(self):
        v24.set_permission_object(self.plane, "profile-read-only", permissions=["host-info"], oneshot=True)
        before = self.plane.current_revision()
        answers = ["bot", "Individual Managed Host", "ubuntu-prod", "Read Only", self.vendor_glob, "Permanent"]
        set_wizard_io(ScriptedIO(answers + ["3"]))
        self._run("set", "ai-access", "collision")
        self.assertEqual(self.plane.current_revision(), before)
        set_wizard_io(ScriptedIO(answers + ["1"]))
        rc, _, err = self._run("set", "ai-access", "collision")
        self.assertEqual(rc, 0, err)
        # The operator's own definition stays; the profile gets a name of its own.
        self.assertEqual(v24.expand_permissions(self.plane, "profile-read-only"), {"host-info"})
        self.assertEqual(v24.expand_permissions(self.plane, "profile-read-only-2"), {"host-info", "process-read", "file-read"})

    def test_wizard_examples_and_identity_rule_view(self):
        scripted = ScriptedIO(["1", "3", "1", "custom", "read-only", "*", "?", "/**", "Permanent", "1"])
        set_wizard_io(scripted)
        rc, _, err = self._run("set", "ai-access", "wizard-all")
        self.assertEqual(rc, 0, err)
        messages = "".join(scripted.out)
        self.assertIn("/** means every path", messages)
        self.assertIn("/srv is /srv and everything below it, the same as /srv/**", messages)
        self.assertIn("not a valid absolute path", messages)
        self.assertEqual(v24.list_ai_policy_path_scopes(self.plane, "wizard-all"), ["/**"])
        rc, out, err = self._run("show", "ai-identity", "bot")
        self.assertEqual(rc, 0, err)
        self.assertIn("wizard-all", out)
        self.assertIn("ubuntu-prod", out)
        self.assertIn("read-only", out)
        self.assertIn("/**", out)

    def test_policy_reset_cancel_reports_not_applied_without_mutation(self):
        from unittest.mock import patch
        self._run("set", "ai-access", "one", "source", "bot", "destination",
                  "ubuntu-prod", "permission", "info-only", "enabled")
        before = self.plane.current_revision()
        os.environ.pop("DRLINK_CONFIRM", None)
        with patch("sys.stdin", io.StringIO("n\n")):
            rc, out, err = self._run("unset", "ai-access", "policy")
        # Match Remote/Internet Access: a requested mutation not applied is
        # nonzero, even when the operator deliberately cancels the review.
        self.assertEqual(rc, 1, err)
        self.assertIn("Reset ALL AI Access Rules", out)
        self.assertIn("Cancelled", out)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(v24.get_access_policy(self.plane, "ai")["mode"], "whitelist")
        self.assertIsNotNone(self.plane.conn.execute(
            "SELECT 1 FROM ai_policy_rules WHERE name='one'").fetchone())
        rc, _, _ = self._run("unset", "ai-access", "policy", "unexpected")
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.plane.current_revision(), before)

    def test_tty_invalid_utf8_reprompts_without_accepting_corrupted_input(self):
        from unittest.mock import patch
        from drlink_v24_wizard import TtyIO
        invalid = UnicodeDecodeError("utf-8", b"\xc3", 0, 1, "invalid continuation byte")
        with patch("builtins.input", side_effect=[invalid, "\udcc3", "/**"]) as read:
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(TtyIO().ask("Path: "), "/**")
        self.assertEqual(read.call_count, 3)
        self.assertIn("Invalid UTF-8 input", out.getvalue())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux PTY regression")
    def test_tty_pty_backspace_and_invalid_utf8_recovery(self):
        import pty
        import select
        import subprocess
        import termios
        import time

        for invalid in (False, True):
            with self.subTest(invalid=invalid):
                master, slave = pty.openpty()
                attrs = termios.tcgetattr(slave)
                attrs[6][termios.VERASE] = b"\x7f"
                termios.tcsetattr(slave, termios.TCSANOW, attrs)
                proc = subprocess.Popen(
                    [sys.executable, "-c",
                     "from drlink_v24_wizard import TtyIO; print('VALUE='+TtyIO().ask('Path: '))"],
                    stdin=slave, stdout=slave, stderr=slave,
                    env=dict(os.environ, PYTHONPATH=str(ROOT / "lib"), PYTHONUTF8="1"),
                )
                os.close(slave)
                output = bytearray()

                def read_until(token):
                    deadline = time.monotonic() + 5
                    while token not in output:
                        remaining = deadline - time.monotonic()
                        self.assertGreater(remaining, 0, repr(output))
                        if select.select([master], [], [], remaining)[0]:
                            chunk = os.read(master, 4096)
                            self.assertTrue(chunk, repr(output))
                            output.extend(chunk)

                try:
                    read_until(b"Path: ")
                    if invalid:
                        os.write(master, b"\xc3\n")
                        read_until(b"Invalid UTF-8 input")
                        os.write(master, b"/**\n")
                    else:
                        os.write(master, b"wrong" + b"\x7f" * 5 + b"/**\n")
                    read_until(b"VALUE=/**")
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    os.close(master)

    def test_wizard_binds_paths_for_file_permission(self):
        # AI Access is WHITELIST-only; wizard does not ask for policy mode.
        # Choices: identity bot, individual host, ubuntu-prod, an existing
        # Permission Object, directories, Apply.
        set_wizard_io(
            ScriptedIO(
                [
                    "1",
                    "3",
                    "1",
                    "custom",
                    "read-only",
                    self.vendor_glob,
                    "Permanent",
                    "1",
                ]
            )
        )
        rc, _out, err = self._run("set", "ai-access", "wizard-read")
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            v24.list_ai_policy_path_scopes(self.plane, "wizard-read"),
            [self.vendor_glob],
        )


if __name__ == "__main__":
    unittest.main()
