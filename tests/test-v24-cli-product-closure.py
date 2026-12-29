#!/usr/bin/env python3
"""Closure tests for retained v2.4 CLI product behavior (wizards, AI OAuth, offline Agent, rollback)."""
from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import product_fixtures  # noqa: E402,F401
import drlink_control_cli as cli
import drlink_v24 as v24
from drlink_v24_bundle import apply_v24_plan, prepare_v24_plan
from drlink_v24_wizard import ScriptedIO, set_wizard_io
import drlink_v24_ai_identity as ai_id


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")


def _agent_root(tmp: str, hostname: str = "ubuntu-prod") -> None:
    Path(tmp, "etc/frp").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/frp/client-state.json").write_text(
        '{\n  "machine_id": "aabbccddeeff00112233445566778899",\n  "hostname": "%s",\n  "label": "%s"\n}\n'
        % (hostname, hostname),
        encoding="utf-8",
    )
    Path(tmp, "etc/frp/frpc.toml").write_text("[common]\n", encoding="utf-8")
    Path(tmp, "etc/frp/client-identity.key").write_text("x", encoding="utf-8")
    # Remove server role marker if present
    cfg = Path(tmp, "etc/drlink/config.json")
    if cfg.exists():
        cfg.unlink()


class WizardCancelAtomicty(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-wiz-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.set_object_type("ubuntu-prod", "host")
        self.plane.set_object_value("ubuntu-prod", "198.51.100.10")
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)

    def tearDown(self):
        set_wizard_io(None)
        self.plane.close()
        for k in ("DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION", "DRLINK_WIZARD_ANSWERS", "DRLINK_FAULT_ACTIVATION", "DRLINK_FAULT_ROLLBACK", "DRLINK_SERVER_REACHABLE", "DRLINK_OAUTH_FORCE_FAIL"):
            os.environ.pop(k, None)

    def _rev(self):
        return self.plane.current_revision()

    def test_mcp_server_setup_separates_identity_policy(self):
        import frp_cli_catalog as catalog
        import frp_ctl_grammar as grammar
        rev = self._rev()
        menu = catalog.render_navigation_menu("server.ai")
        self.assertIn("MCP Server Settings", menu)
        self.assertIn("Configure MCP Server connectivity and execution", menu)
        self.assertIn("Connect or manage AI Identity", menu)
        self.assertEqual(catalog.navigation_entries("server.ai")[0][-1], "set mcp-server")
        self.assertNotIn("MCP Server Settings", catalog.render_navigation_menu("server.system.settings"))
        completions = grammar.completion_candidates("set ", "server", [], {}, [])
        self.assertIn("mcp-server", completions)
        self.assertNotIn("ai-mcp", completions)
        self.assertNotIn("mcp-server", grammar.completion_candidates("set ", "client", [], {}, []))
        self.assertEqual(grammar.match(["set", "mcp-server"], role="server")["status"], "ok")
        for tokens in (["set", "ai-mcp"], ["set", "server", "mcp"], ["set", "mcp-server", "extra"]):
            self.assertNotEqual(grammar.match(tokens, role="server")["status"], "ok")
        self.assertNotEqual(grammar.match(["set", "server", "mcp", "hostname", "mcp.example.com"], role="server")["status"], "ok")
        self.assertEqual(grammar.match(["set", "mcp-server", "hostname", "mcp.example.com"], role="server")["status"], "ok")
        scripted = ScriptedIO(["0"])
        set_wizard_io(scripted)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.dispatch(["set", "mcp-server"], root=self.tmp, plane=self.plane), 0)
        rendered = "".join(scripted.out)
        for label in ("MCP Server Settings", "Configure endpoint, TLS and Server execution", "Diagnostics"):
            self.assertIn(label, rendered)
        for label in ("2) Server execution", "Connect or manage AI service", "List AI connections", "MCP Bridge settings"):
            self.assertNotIn(label, rendered)
        self.assertEqual(self._rev(), rev)
        ready = {"frontend_available": True, "cloud_compatible": True,
                 "certificate": "VALID", "url": "https://mcp.example.test/mcp"}
        import drlink_mcp_tls as tls
        ready["certificate"] = tls.STATUS_VALID
        for configured, answers, calls in ((False, ["1", "n"], 0), (False, ["1", "y"], 1), (True, ["1", "n"], 0), (True, ["1", "y"], 1)):
            set_wizard_io(ScriptedIO(answers))
            with mock.patch.object(cli, "_guide_mcp_server", return_value=0) as guide, \
                 mock.patch.object(tls, "status_view", return_value=ready), \
                 mock.patch.object(self.plane, "native_mcp_runtime_status", return_value={"readiness":"Configured" if configured else "Disabled","reason":"fixture","full":configured}), \
                 mock.patch("drlink_v24_wizard._configure_mcp_local_execution", return_value=0) as execution:
                self.assertEqual(cli.dispatch(["set", "mcp-server"], root=self.tmp, plane=self.plane), 0)
                guide.assert_called_once()
                self.assertEqual(execution.call_count, calls)
        set_wizard_io(ScriptedIO(["1"]))
        with mock.patch.object(cli, "_guide_mcp_server", return_value=0), \
             mock.patch.object(tls, "status_view", return_value={}), \
             mock.patch("drlink_v24_wizard._configure_mcp_local_execution") as execution:
            self.assertEqual(cli.dispatch(["set", "mcp-server"], root=self.tmp, plane=self.plane), 0)
            execution.assert_not_called()
        set_wizard_io(ScriptedIO(["2"]))
        with mock.patch.object(self.plane, "diagnostics_mcp", return_value="MCP diagnostic\n") as diagnostic, mock.patch.object(cli, "_guide_mcp_server") as guide, redirect_stdout(io.StringIO()):
            self.assertEqual(cli.dispatch(["set", "mcp-server"], root=self.tmp, plane=self.plane), 0)
            diagnostic.assert_called_once()
            guide.assert_not_called()
        self.assertEqual(self._rev(), rev)

    def test_create_wizard_cancel_no_mutation(self):
        rev = self._rev()
        # type ip, invalid then valid value, review cancel
        set_wizard_io(ScriptedIO(["1", "10.10.999.0", "203.0.113.10", "3"]))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "network-object", "office-admin"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertIn("No changes were applied", out.getvalue())
        self.assertIsNone(self.plane.get_object("office-admin"))
        self.assertEqual(self._rev(), rev)

    def test_rule_wizard_inline_object_cancel(self):
        rev = self._rev()
        # Policy mode blacklist, source = create network object, then cancel at review
        # Choices: mode=1 blacklist; source=+create NO (index of + Create Network Object);
        # name, type ip, value; destination=ubuntu-prod; service=ssh; enabled=Y; review=Cancel
        nos = [r["name"] for r in v24.list_network_objects(self.plane)]
        # options: existing hosts + create buttons. ubuntu-prod is first.
        # Source step: pick + Create Network Object — after listing existing
        create_idx = str(len(nos) + 1)  # first allow_create
        answers = [
            "1",  # blacklist
            create_idx,  # + Create Network Object
            "office-admin",
            "1",  # ip
            "203.0.113.10",
            "1",  # destination ubuntu-prod (first)
            "1",  # service ssh
            "y",  # enabled
            "3",  # cancel
        ]
        set_wizard_io(ScriptedIO(answers))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "remote-access", "office-ssh"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertIn("No changes were applied", out.getvalue())
        self.assertIsNone(self.plane.get_object("office-admin"))
        self.assertIsNone(self.plane._get_rule("remote", "office-ssh"))
        pol = v24.get_access_policy(self.plane, "remote")
        self.assertIsNone(pol["mode"])
        self.assertEqual(self._rev(), rev)

    def test_create_wizard_apply_persists(self):
        set_wizard_io(ScriptedIO(["1", "203.0.113.10", "1"]))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "network-object", "office-admin"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertIsNotNone(self.plane.get_object("office-admin"))

    def test_edit_wizard_cancel(self):
        v24.set_network_object(self.plane, "office-admin", type="ip", value="203.0.113.10", oneshot=True)
        rev = self._rev()
        set_wizard_io(ScriptedIO(["1", "203.0.113.11", "3"]))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "network-object", "office-admin"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        vals = self.plane._object_values(self.plane.get_object("office-admin")["id"])
        self.assertEqual(vals[0], "203.0.113.10")
        self.assertEqual(self._rev(), rev)

    def test_invalid_network_value_wizard_errors_never_echo_submitted_text(self):
        """S-014/O-015: a pasted credential-like value must not appear in wizard errors."""
        marker = "TEST_ONLY_WIZARD_VALUE_MARKER_NOT_A_SECRET"
        samples = (
            ("ip", "1", "https://" + marker + ".example.invalid/path", "Invalid IP"),
            ("cidr", "2", "192.0.2.1/999" + marker, "Invalid CIDR"),
            ("fqdn", "3", "https://" + marker + ".example.invalid", "Invalid FQDN"),
        )
        initial_revision = self._rev()
        for kind, selection, invalid, guidance in samples:
            with self.subTest(kind=kind):
                name = "test-wizard-redaction-" + kind
                output = []
                set_wizard_io(ScriptedIO([selection, invalid, "cancel"], out=output))
                with redirect_stdout(io.StringIO()):
                    rc = cli.dispatch(["set", "network-object", name], root=self.tmp, plane=self.plane)
                self.assertEqual(rc, 0)
                diagnostic = "\n".join(line for line in output if "ERROR:" in line)
                self.assertIn(guidance, diagnostic)
                self.assertNotIn(marker, diagnostic)
                self.assertNotIn(invalid, diagnostic)
                self.assertIsNone(self.plane.get_object(name))
                self.assertEqual(self._rev(), initial_revision)

    def test_invalid_input_remains_on_step(self):
        set_wizard_io(ScriptedIO(["2", "10.10.999.0/24", "10.10.0.0/16", "1"]))
        out_lines = []
        io_obj = ScriptedIO(["2", "10.10.999.0/24", "10.10.0.0/16", "1"], out=out_lines)
        set_wizard_io(io_obj)
        with redirect_stdout(io.StringIO()):
            rc = cli.dispatch(["set", "network-object", "corp"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        blob = "".join(out_lines)
        self.assertIn("Invalid CIDR", blob)
        obj = self.plane.get_object("corp")
        self.assertIsNotNone(obj)
        self.assertEqual(self.plane._object_values(obj["id"])[0], "10.10.0.0/16")


class AIIdentityOAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ai-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)

    def tearDown(self):
        set_wizard_io(None)
        self.plane.close()
        for k in (
            "DRLINK_CONFIRM",
            "DRLINK_SKIP_ACTIVATION",
            "DRLINK_OAUTH_FORCE_FAIL",
            "DRLINK_OAUTH_CLIENT_SECRET",
            "DRLINK_OAUTH_AUTHORIZATION_CODE",
        ):
            os.environ.pop(k, None)

    def test_client_credentials_without_secret_not_verified(self):
        self.plane.set_ai_principal("custom-ai", enabled=True)
        with self.assertRaises(ControlPlaneError):
            ai_id.verify_client_credentials(self.plane, "custom-ai", client_secret=None)
        row = self.plane.get_principal("custom-ai")
        self.assertNotEqual(str(row["credential_status"]).lower(), "verified")

    def test_client_credentials_prompt_uses_secret_input(self):
        self.plane.set_ai_principal("custom-ai", enabled=True)
        issued = self.plane.rotate_ai_credential("custom-ai")
        secret = issued["token"]

        class SecretIO:
            def __init__(self):
                self.secret_prompts = []
            def ask(self, prompt=""):
                raise AssertionError("secret must not use visible ask()")
            def ask_secret(self, prompt=""):
                self.secret_prompts.append(prompt)
                return secret

        io = SecretIO()
        result = ai_id.verify_client_credentials(self.plane, "custom-ai", io=io)
        self.assertEqual(result["auth"], "VERIFIED")
        self.assertEqual(io.secret_prompts, ["Client secret: "])

    def test_client_credentials_success(self):
        self.plane.set_ai_principal("custom-ai", enabled=True)
        issued = self.plane.rotate_ai_credential("custom-ai")
        secret = issued["token"]
        result = ai_id.verify_client_credentials(self.plane, "custom-ai", client_secret=secret)
        self.assertEqual(result["auth"], "VERIFIED")
        self.assertNotIn("token", result)
        self.assertNotIn(secret, str(result))

    def test_client_credentials_wrong_secret(self):
        self.plane.set_ai_principal("custom-ai", enabled=True)
        self.plane.rotate_ai_credential("custom-ai")
        with self.assertRaises(ControlPlaneError):
            ai_id.verify_client_credentials(
                self.plane, "custom-ai", client_secret="wrong-secret", force_fail=False
            )

    def test_client_credentials_other_client_secret(self):
        self.plane.set_ai_principal("custom-ai", enabled=True)
        self.plane.set_ai_principal("other-ai", enabled=True)
        other = self.plane.rotate_ai_credential("other-ai")
        with self.assertRaises(ControlPlaneError):
            ai_id.verify_client_credentials(
                self.plane, "custom-ai", client_secret=other["token"], force_fail=False
            )

    def test_display_name_alone_not_verified(self):
        self.plane.set_ai_principal("claude", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'pending' WHERE name = 'claude'"
        )
        ev = v24.evaluate_ai_access_v24(
            self.plane, identity="claude", destination="ubuntu-prod", permission="host-info"
        )
        self.assertEqual(ev["auth"], "UNAUTHENTICATED")
        self.assertEqual(ev["result"], "DENY")

    def test_ai_access_requires_verified_even_when_enforcement_disabled(self):
        self.plane.set_ai_principal("claude", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'pending' WHERE name = 'claude'"
        )
        v24.set_network_object(self.plane, "ubuntu-prod", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_permission_object(self.plane, "read-only", permissions=["host-info"], oneshot=True)
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.set_ai_access_rule(
                self.plane,
                "r1",
                mode="whitelist",
                source="claude",
                destination="ubuntu-prod",
                permission="read-only",
                enabled=True,
                oneshot=True,
            )
        self.assertIn("VERIFIED", str(ctx.exception))
        ai_id.verify_client_credentials(
            self.plane, "claude", client_secret=self.plane.rotate_ai_credential("claude")["token"])
        v24.set_ai_access_rule(
            self.plane,
            "r1",
            mode="whitelist",
            source="claude",
            destination="ubuntu-prod",
            permission="read-only",
            enabled=True,
            oneshot=True,
        )
        v24.set_policy_enforcement(self.plane, "ai", False, confirm=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'pending' WHERE name = 'claude'"
        )
        ev = v24.evaluate_ai_access_v24(
            self.plane, identity="claude", destination="ubuntu-prod", permission="command-exec"
        )
        self.assertEqual(ev["result"], "DENY")
        self.assertEqual(ev["auth"], "UNAUTHENTICATED")

    def test_wizard_ai_identity_requires_public_tls(self):
        rev = self.plane.current_revision()
        set_wizard_io(ScriptedIO(["Claude", "n"]))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "ai-identity", "claude"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertIsNone(self.plane.get_principal("claude"))
        self.assertEqual(self.plane.current_revision(), rev)
        self.assertIn("No changes were applied", out.getvalue())

    def test_wizard_ai_identity_cancel_zero_revision(self):
        rev_before = self.plane.current_revision()
        set_wizard_io(ScriptedIO(["1", "cancel"]))
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(["set", "ai-identity", "claude"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertIn("No changes were applied", out.getvalue())
        self.assertIsNone(self.plane.get_principal("claude"))
        self.assertEqual(self.plane.current_revision(), rev_before)
        oauth_clients = self.plane.conn.execute(
            "SELECT COUNT(*) AS c FROM ai_oauth_clients WHERE client_id = 'claude'"
        ).fetchone()["c"]
        self.assertEqual(oauth_clients, 0)


class AgentBundleOfflineLifecycle(unittest.TestCase):
    def setUp(self):
        import socket

        self.tmp = tempfile.mkdtemp(prefix="drlink-agent-")
        _agent_root(self.tmp, hostname="127.0.0.1")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        # Online/reconnected HEALTHY requires a reachable local target. Keep
        # owned listeners for both services used by these bundle scenarios.
        self.ssh_target = socket.socket()
        self.ssh_target.bind(("127.0.0.1", 0))
        self.ssh_target.listen(32)
        self.addCleanup(self.ssh_target.close)
        self.postgres_target = socket.socket()
        self.postgres_target.bind(("127.0.0.1", 0))
        self.postgres_target.listen(32)
        self.addCleanup(self.postgres_target.close)
        ssh_port = self.ssh_target.getsockname()[1]
        postgres_port = self.postgres_target.getsockname()[1]
        # Seed synchronized catalog + service object
        v24.set_service_object(self.plane, "ssh", type="tcp", port=ssh_port, oneshot=True)
        v24.set_service_object(self.plane, "postgres", type="tcp", port=postgres_port, oneshot=True)
        v24.set_service_object(self.plane, "dns-udp", type="udp", port=53, oneshot=True)
        now = v24.utc_now_iso() if hasattr(v24, "utc_now_iso") else __import__("drlink_control_db", fromlist=["utc_now_iso"]).utc_now_iso()
        for name, typ, port in (("ssh", "tcp", ssh_port), ("postgres", "tcp", postgres_port)):
            self.plane.conn.execute(
                "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?, ?, ?, ?)",
                ("service-object", name, '{"name":"%s","type":"%s","port":%d}' % (name, typ, port), now),
            )

    def tearDown(self):
        self.plane.close()
        for k in ("DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION", "DRLINK_SERVER_REACHABLE"):
            os.environ.pop(k, None)

    def _apply_bundle(self, yaml_text: str):
        plan = prepare_v24_plan(self.plane, yaml_text)
        return apply_v24_plan(self.plane, plan, confirm=True)

    def test_D1_online_create(self):
        yaml_text = """configurationBundle:
  context: agent
  remoteServices:
    - name: ssh
      destination: this-host
      service: ssh
      enabled: true
"""
        self._apply_bundle(yaml_text)
        row = self.plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name = 'ssh'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["status"], "HEALTHY")
        self.assertIsNotNone(row["endpoint_port"])

    def test_D2_offline_edit_preserves_endpoint(self):
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: ssh
      destination: this-host
      service: ssh
      enabled: true
"""
        )
        row = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='ssh'").fetchone()
        port = row["endpoint_port"]
        os.environ["DRLINK_SERVER_REACHABLE"] = "0"
        # Real offline edit (desired-state change) — not a no-op reapply.
        v24.set_remote_service_agent(
            self.plane,
            "ssh",
            destination="this-host",
            service="ssh",
            enabled=True,
            oneshot=True,
            root=self.tmp,
            server_reachable=False,
        )
        row2 = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='ssh'").fetchone()
        self.assertEqual(row2["endpoint_port"], port)
        self.assertEqual(row2["status"], "DEGRADED")
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        v24.synchronize_agent_remote_services(self.plane, root=self.tmp)
        row3 = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='ssh'").fetchone()
        self.assertEqual(row3["endpoint_port"], port)
        self.assertEqual(row3["status"], "HEALTHY")

    def test_D3_new_while_offline_pending(self):
        os.environ["DRLINK_SERVER_REACHABLE"] = "0"
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: db
      destination: this-host
      service: postgres
      enabled: true
"""
        )
        row = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='db'").fetchone()
        self.assertEqual(row["status"], "DEGRADED")
        self.assertTrue(row["pending_allocation"] or row["endpoint_port"] is None)
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        v24.synchronize_agent_remote_services(self.plane, root=self.tmp)
        row2 = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='db'").fetchone()
        self.assertEqual(row2["status"], "HEALTHY")
        self.assertIsNotNone(row2["endpoint_port"])

    def test_D3b_self_machine_id_bypass_not_external_inventory(self):
        """Self destination_client_id == local machine_id is valid without MH inventory;
        any other bound client_id still requires inventory (fail-closed)."""
        self_id = "aabbccddeeff00112233445566778899"
        external_id = "00112233445566778899aabbccddeeff"
        self.assertIsNone(
            v24._destination_dependency_status(
                self.plane,
                "this-host",
                root=self.tmp,
                destination_client_id=self_id,
            )
        )
        reason = v24._destination_dependency_status(
            self.plane,
            "database-prod",
            root=self.tmp,
            destination_client_id=external_id,
        )
        self.assertIsNotNone(reason)
        self.assertIn("missing or invalid after reconnect", reason)
        self.assertIn(external_id[:12], reason)

    def test_D4_offline_delete(self):
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: ssh
      destination: this-host
      service: ssh
      enabled: true
"""
        )
        port = self.plane.conn.execute(
            "SELECT endpoint_port FROM agent_remote_services WHERE name='ssh'"
        ).fetchone()["endpoint_port"]
        os.environ["DRLINK_SERVER_REACHABLE"] = "0"
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: ssh
      state: absent
"""
        )
        # Local desired gone or tombstoned
        row = self.plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name='ssh'"
        ).fetchone()
        self.assertTrue(row is None or row["delete_pending"] == 1)
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        v24.synchronize_agent_remote_services(self.plane, root=self.tmp)
        row2 = self.plane.conn.execute(
            "SELECT * FROM agent_remote_services WHERE name='ssh' AND delete_pending = 0"
        ).fetchone()
        self.assertIsNone(row2)
        # Port released — should be reusable
        used = {
            r[0]
            for r in self.plane.conn.execute(
                "SELECT public_port FROM port_reservations WHERE released = 0 AND public_port = ?",
                (port,),
            )
        }
        self.assertEqual(used, set())

    def test_D5_dependency_missing_degraded(self):
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: db
      destination: this-host
      service: postgres
      enabled: true
"""
        )
        os.environ["DRLINK_SERVER_REACHABLE"] = "0"
        # Server removes dependency while agent offline — simulate by deleting local service object + catalog
        sobj = v24.get_service_object(self.plane, "postgres")
        self.plane.conn.execute("DELETE FROM service_objects WHERE id = ?", (sobj["id"],))
        self.plane.conn.execute(
            "DELETE FROM agent_object_catalog WHERE kind='service-object' AND name='postgres'"
        )
        os.environ["DRLINK_SERVER_REACHABLE"] = "1"
        v24.synchronize_agent_remote_services(self.plane, root=self.tmp)
        row = self.plane.conn.execute("SELECT * FROM agent_remote_services WHERE name='db'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["status"], "DEGRADED")
        self.assertIn("missing", (row["reason"] or "").lower())

    def test_D6_udp_rejected(self):
        with self.assertRaises(Exception) as ctx:
            self._apply_bundle(
                """configurationBundle:
  context: agent
  remoteServices:
    - name: dns
      destination: this-host
      service: dns-udp
      enabled: true
"""
            )
        self.assertIn("UDP", str(ctx.exception))
        self.assertIsNone(
            self.plane.conn.execute("SELECT 1 FROM agent_remote_services WHERE name='dns'").fetchone()
        )

    def test_D7_cross_pool_rejected(self):
        v24.set_service_object(self.plane, "legacy-db", type="fixed-tcp", port=1521, oneshot=True)
        self._apply_bundle(
            """configurationBundle:
  context: agent
  remoteServices:
    - name: app
      destination: this-host
      service: ssh
      enabled: true
"""
        )
        with self.assertRaises(Exception) as ctx:
            v24.set_remote_service_agent(
                self.plane,
                "app",
                destination="this-host",
                service="legacy-db",
                enabled=True,
                oneshot=True,
                root=self.tmp,
                server_reachable=True,
            )
        self.assertIn("Fixed TCP", str(ctx.exception))

    def test_server_sections_rejected_on_agent(self):
        with self.assertRaises(Exception) as ctx:
            prepare_v24_plan(
                self.plane,
                """configurationBundle:
  context: agent
  networkObjects:
    - name: x
      type: ip
      value: 1.2.3.4
  remoteServices:
    - name: ssh
      destination: this-host
      service: ssh
      enabled: true
""",
            )
        self.assertIn("Server section", str(ctx.exception))


class ActivationRollback(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-rb-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        # Activation enabled for these tests
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_network_object(self.plane, "office", type="ip", value="203.0.113.10", oneshot=True)

    def tearDown(self):
        self.plane.close()
        for k in ("DRLINK_CONFIRM", "DRLINK_FAULT_ACTIVATION", "DRLINK_FAULT_ROLLBACK", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(k, None)

    def test_E1_activation_failure_restores(self):
        rev_before = self.plane.current_revision()
        office = self.plane.get_object("office")
        self.assertIsNotNone(office)
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.set_network_object(self.plane, "partner", type="ip", value="203.0.113.50", oneshot=True)
        msg = str(ctx.exception)
        self.assertIn("Previous configuration was restored", msg)
        self.assertNotIn("No changes were applied", msg)
        self.assertIsNone(self.plane.get_object("partner"))
        self.assertIsNotNone(self.plane.get_object("office"))
        self.assertEqual(self.plane.current_revision(), rev_before)

    def test_E2_rollback_failure_truthful(self):
        os.environ["DRLINK_FAULT_ACTIVATION"] = "1"
        os.environ["DRLINK_FAULT_ROLLBACK"] = "1"
        with self.assertRaises(ControlPlaneError) as ctx:
            v24.set_network_object(self.plane, "partner", type="ip", value="203.0.113.50", oneshot=True)
        msg = str(ctx.exception)
        self.assertIn("rollback was not fully successful", msg)
        self.assertIn("system diagnostics", msg)
        self.assertNotIn("No changes were applied", msg)
        self.assertNotIn("Previous configuration was restored", msg)


class DocumentedAiPathExamples(unittest.TestCase):
    def test_concrete_ai_path_commands_are_accepted_by_public_grammar(self):
        import frp_ctl_grammar as grammar
        count = 0
        for name in ("CLI_REFERENCE.md", "AI_ACCESS_MCP.md",
                     "DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md"):
            for number, command in enumerate((ROOT / "docs" / name).read_text().splitlines(), 1):
                if not command.startswith("set ai-access ") or " paths " not in command:
                    continue
                if any(marker in command for marker in ("<", "...", "[")):
                    continue
                with self.subTest(document=name, line=number):
                    result = grammar.match(grammar.tokenize(command), role="server")
                    self.assertEqual(result["status"], "ok", result)
                    count += 1
        self.assertGreaterEqual(count, 8)


class PublicCliDispatch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-pub-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)

    def tearDown(self):
        set_wizard_io(None)
        self.plane.close()
        for k in ("DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(k, None)

    def test_wildcard_remove_without_configured_provider_is_noop(self):
        with mock.patch.object(cli.mcp_tls, "wildcard_status", return_value={"provider": None}), \
             mock.patch.object(cli, "_confirm_from_stdin") as confirm, \
             redirect_stdout(io.StringIO()) as output:
            result = cli._wildcard_certificate(self.plane, ["remove"])
        self.assertEqual(result, 0)
        self.assertIn("No DNS provider is configured", output.getvalue())
        confirm.assert_not_called()

    def test_uninstalled_host_answers_context_help_locally(self):
        import drlink_cli
        with redirect_stdout(io.StringIO()) as output:
            result = drlink_cli.answer(None, {"status": "ok", "action": "context_help", "message": "Commands"})
        self.assertEqual(result, 0)
        self.assertIn("Commands", output.getvalue())
        with tempfile.TemporaryDirectory(prefix="drlink-uninstalled-") as root:
            env = dict(os.environ, FRP_DEPLOY_TEST_ROOT=root)
            env.pop("DRLINK_TEST_ROOT", None)
            for words, code in ((["system", "version"], 0), (["show", "status"], 1), (["menu"], 1)):
                proc = subprocess.run([str(ROOT / "tools/frpctl"), *words], env=env, stdin=subprocess.DEVNULL,
                                      text=True, capture_output=True, timeout=60)
                said = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, code, said)
                self.assertIn("no completed DRLink installation", said)
                self.assertIn("system diagnostics", said)
                self.assertNotIn("Run this command on the DRLink Server", said)

    def test_certificate_revoke_resolves_hostname_before_change(self):
        scope = "a" * 64
        revision = "b" * 64
        record = {"scope_id": scope, "sans": ["web.example.com"], "revision": revision,
                  "fingerprint_sha256": "fixture", "state": "active"}
        with mock.patch.object(cli.mcp_tls, "remote_service_certificate_status", return_value=[record]), \
             mock.patch.object(cli.mcp_tls, "change_remote_service_certificate", return_value=record) as change, \
             mock.patch.object(cli, "_confirm_from_stdin", return_value=True), \
             mock.patch.object(cli, "_serve_certificates", return_value=0), \
             mock.patch.object(cli.mcp_tls, "_audit"), \
             redirect_stdout(io.StringIO()):
            result = cli._remote_service_certificate(self.plane, ["revoke", "web.example.com", revision])
        self.assertEqual(result, 0)
        change.assert_called_once_with(self.tmp, scope=scope, revision=revision, operation="revoke")

    def test_mcp_wizard_review_uses_configured_public_port(self):
        import drlink_mcp_tls as tls
        from drlink_v24_wizard import ScriptedIO
        reviewed = []
        def capture(_io, _session, lines):
            reviewed.extend(lines)
            return "cancel"
        with mock.patch.object(tls, "require_public_frontend"), \
             mock.patch.object(tls, "status_view", return_value={"frontend_available": False}), \
             mock.patch.object(tls, "load_state", return_value={}), \
             mock.patch.object(tls, "mcp_url", return_value="https://mcp.example.com:8443/mcp"), \
             mock.patch("drlink_v24_wizard._ask_text", return_value="mcp.example.com"), \
             mock.patch("drlink_v24_wizard._ask_choice", return_value="Automatic public certificate"), \
             mock.patch("drlink_v24_wizard._review_menu", side_effect=capture):
            result = cli._guide_mcp_server(self.plane, io=ScriptedIO([]))
        self.assertEqual(result, 0)
        self.assertIn("AI clients will use: https://mcp.example.com:8443/mcp", reviewed)

    def test_certificate_status_uses_human_view_in_terminal(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True
        output = Terminal()
        with mock.patch.object(cli.mcp_tls, "remote_service_certificate_status", return_value=[{"hostname": "web.example.com", "state": "VALID"}]), \
             mock.patch.object(cli, "_certificates_in_use", side_effect=lambda _p, rows: rows), \
             mock.patch.object(cli.mcp_tls, "wildcard_status", return_value={"name": None, "state": "not configured", "detail": "", "provider": {}, "certificate": {}}), \
             mock.patch.object(cli.mcp_tls, "remote_service_origin_trust_status", return_value=[]), \
             redirect_stdout(output):
            self.assertEqual(cli._remote_service_certificate(self.plane, ["status"]), 0)
        self.assertIn("web.example.com", output.getvalue())
        self.assertNotIn('"purpose"', output.getvalue())

    def test_unreachable_legacy_dispatch_branches_are_removed(self):
        root = Path(__file__).resolve().parents[1]
        control_source = (root / "lib/drlink_control_cli.py").read_text(encoding="utf-8")
        v24_source = (root / "lib/drlink_v24_cli.py").read_text(encoding="utf-8")
        self.assertNotIn("plane.remove_client", control_source)
        self.assertNotIn('if res == "enrollment":', v24_source)

    def test_public_dispatch_oneshot_and_wizard(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.dispatch(
                ["set", "network-object", "office-admin", "type", "ip", "value", "203.0.113.10"],
                root=self.tmp,
                plane=self.plane,
            )
        self.assertEqual(rc, 0)
        set_wizard_io(ScriptedIO(["1", "203.0.113.20", "1"]))
        with redirect_stdout(io.StringIO()):
            rc2 = cli.dispatch(["set", "network-object", "vpn-admin"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc2, 0)
        self.assertIsNotNone(self.plane.get_object("vpn-admin"))


if __name__ == "__main__":
    unittest.main()
