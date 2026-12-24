#!/usr/bin/env python3
"""Proxy Users through the public CLI, installer certificate and packaging lists."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as CLI
import drlink_proxy_tls as PTLS
import drlink_proxy_users as PU
import drlink_v24 as v24
import frp_cli_catalog as CATALOG
import frp_ctl_grammar as GRAMMAR
import frp_infrastructure_ports as PORTS
import frp_pki
from drlink_control_plane import ControlPlane

SECRET = "correct horse battery"


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-proxy-cli-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "etc/drlink").mkdir(parents=True)
        self.config = self.root / "etc/drlink/config.json"
        self.config.write_text(json.dumps({"public_host": "relay.example.com"}))
        for patcher in (
            mock.patch.object(PU, "KDF_ITERATIONS", 1000),
            mock.patch.object(PU, "KDF_MIN_ITERATIONS", 1000),
            mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root)}),
            mock.patch.object(v24, "detect_cli_role", return_value="server"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        plane = ControlPlane(str(self.root))
        try:
            v24.set_network_object(plane, "office", type="ip", value="10.0.0.5", oneshot=True)
            v24.set_network_object(plane, "site", type="ip", value="140.82.112.3", oneshot=True)
            v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
        finally:
            plane.close()

    def run_cli(self, *args, stdin=""):
        """Return (exit code, all text the operator sees)."""
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                try:
                    code = CLI.main(list(args))
                except SystemExit as exc:
                    code = exc.code
        return (0 if code is None else code), out.getvalue()

    def ok(self, *args, **kw):
        code, text = self.run_cli(*args, **kw)
        self.assertEqual(code, 0, text)
        return text

    def fails(self, *args, **kw):
        code, text = self.run_cli(*args, **kw)
        self.assertNotEqual(code, 0, text)
        return text

    def test_lifecycle(self):
        text = self.ok("set", "proxy-user", "alice", "password-stdin", stdin=SECRET + "\n")
        self.assertIn("created", text)
        self.ok("set", "proxy-user", "alice", "description", "Build", "server")
        self.assertIn("ACTIVE", self.ok("show", "proxy-users"))
        text = self.ok("show", "proxy-user", "alice")
        self.assertIn("Build server", text)
        self.assertIn("no rule names this user", text)
        self.assertIn(
            "password changed",
            self.ok("set", "proxy-user", "alice", "password-stdin", stdin="another long one\n"),
        )
        self.assertIn("disabled", self.ok("set", "proxy-user", "alice", "disabled"))
        self.assertIn("already disabled", self.ok("set", "proxy-user", "alice", "disabled"))
        self.ok("set", "proxy-user", "alice", "enabled")
        self.ok("set", "proxy-user", "alice", "revoked", stdin="y\n")
        self.assertIn("REVOKED", self.ok("show", "proxy-users"))
        self.ok("unset", "proxy-user", "alice")
        self.assertIn("No Proxy Users", self.ok("show", "proxy-users"))

    def test_rule_binding_and_policy_test(self):
        self.ok("set", "proxy-user", "alice", "password-stdin", stdin=SECRET + "\n")
        self.ok(
            "set", "internet-access", "allow", "mode", "whitelist", "source", "office",
            "destination", "site", "service", "https", "proxy-users", "alice", "enabled",
        )
        self.assertIn("Proxy Users: alice", self.ok("show", "internet-access", "allow"))
        test = ("test", "internet-access", "source", "office", "destination", "site", "service", "https")
        self.assertIn("authentication is required", self.ok(*test))
        self.assertIn("ALLOW", self.ok(*test, "proxy-user", "alice"))
        self.assertIn("allow", self.fails("unset", "proxy-user", "alice"))
        # Loosening needs an explicit yes; a refusal changes nothing.
        self.run_cli("set", "internet-access", "allow", "proxy-users", "none", stdin="n\n")
        self.assertIn("Proxy Users: alice", self.ok("show", "internet-access", "allow"))
        self.ok("set", "internet-access", "allow", "proxy-users", "none", stdin="y\n")
        self.assertIn("not required", self.ok("show", "internet-access", "allow"))

    def test_password_is_never_an_argument(self):
        self.ok("set", "proxy-user", "alice", "password-stdin", stdin=SECRET + "\n")
        for action in ("password", "password-stdin"):
            text = self.fails("set", "proxy-user", "alice", action, "hunter2-hunter2")
            self.assertIn("never taken from the command line", text)
            self.assertNotIn("hunter2", text)
        self.assertIn("needs a terminal", self.fails("set", "proxy-user", "bob"))
        self.assertTrue(GRAMMAR.looks_secret("set proxy-user alice password hunter2"))

    def test_prompt_asks_twice(self):
        with mock.patch.object(CLI, "_stdin_is_interactive", return_value=True):
            with mock.patch("getpass.getpass", side_effect=[SECRET, "different one"]):
                self.assertIn("different", self.fails("set", "proxy-user", "alice"))
            with mock.patch("getpass.getpass", side_effect=[SECRET, SECRET]):
                self.assertIn("created", self.ok("set", "proxy-user", "alice"))
            self.assertIn("already exists", self.fails("set", "proxy-user", "alice"))

    def test_errors_change_nothing(self):
        self.assertIn("not found", self.fails("show", "proxy-user", "ghost"))
        self.assertIn("not found", self.fails("unset", "proxy-user", "ghost"))
        self.assertIn("not found", self.fails("set", "proxy-user", "ghost", "disabled"))
        self.assertIn("Usage", self.fails("set", "proxy-user", "ghost", "nonsense"))
        self.assertIn(
            "at least 12", self.fails("set", "proxy-user", "alice", "password-stdin", stdin="short\n")
        )

    def test_endpoint_state_is_shown(self):
        self.assertIn("https://relay.example.com:6104", self.ok("show", "proxy-users"))
        self.assertIn("UNKNOWN", self.ok("show", "proxy-users"))
        live = self.root / "run/drlink/egress/effective.json"
        live.parent.mkdir(parents=True)
        for state, text in (("listening", "LISTENING"), ("off", "OFF")):
            live.write_text(json.dumps({"proxy_tls": {"state": state}}))
            self.assertIn(text, self.ok("show", "proxy-users"))
        live.write_text(json.dumps({"proxy_tls": {"state": "error", "error": "no certificate"}}))
        self.assertIn("ERROR (no certificate)", self.ok("show", "proxy-users"))

    def test_agent_host_is_refused(self):
        with mock.patch.object(v24, "detect_cli_role", return_value="agent"):
            for args in (("show", "proxy-users"), ("set", "proxy-user", "a"), ("unset", "proxy-user", "a")):
                self.assertIn("ERROR", self.fails(*args))

    def test_help_and_discovery(self):
        commands = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text())
        paths = {tuple(item["path"]) for item in commands}
        for path in (("show", "proxy-users"), ("show", "proxy-user"), ("set", "proxy-user"), ("unset", "proxy-user")):
            self.assertIn(path, paths)
            self.assertIn(path[1], GRAMMAR.CONTROL_PLANE_SHOW if path[0] == "show" else GRAMMAR.CONTROL_PLANE_MUTATE)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required")
class Certificate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-egress-tls-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pki = self.root / "etc/drlink/pki"
        self.config = self.root / "etc/drlink/config.json"
        self.config.parent.mkdir(parents=True)
        frp_pki.ensure_pki(str(self.pki), "relay.example.com")
        self.write(public_host="relay.example.com", public_ip="203.0.113.7")
        self.out = self.root / "etc/drlink/egress-tls"

    def write(self, **cfg):
        cfg.setdefault("tls_ca_cert", "/etc/drlink/pki/ca.crt")
        self.config.write_text(json.dumps(cfg))

    def issue(self):
        return frp_pki.ensure_egress_leaf(str(self.config), root=str(self.root))["action"]

    def test_issue_reuse_and_reissue(self):
        ca_before = (self.pki / "ca.crt").read_bytes()
        self.assertEqual(self.issue(), "issued")
        dns, ips = frp_pki.read_cert_sans(self.out / "server.crt")
        self.assertIn("relay.example.com", dns)
        self.assertIn("203.0.113.7", ips)
        self.assertNotEqual(
            (self.out / "server.key").read_bytes(), (self.pki / "server.key").read_bytes()
        )
        self.assertEqual(stat.S_IMODE((self.out / "server.key").stat().st_mode) & 0o007, 0)
        PTLS.server_context(str(self.out / "server.crt"), str(self.out / "server.key"))
        self.assertEqual(self.issue(), "reused")
        self.write(public_host="new.example.com")
        self.assertEqual(self.issue(), "issued")
        (self.out / "server.key").write_text("damaged")
        self.assertEqual(self.issue(), "issued")
        self.assertEqual((self.pki / "ca.crt").read_bytes(), ca_before)

    def test_own_certificate_is_left_alone(self):
        self.write(public_host="relay.example.com", egress_tls_cert="/etc/ssl/own.crt")
        self.assertEqual(self.issue(), "external")
        self.assertFalse(self.out.exists())

    def test_missing_ca_is_an_error_and_never_creates_one(self):
        shutil.rmtree(self.pki)
        with self.assertRaises(frp_pki.PkiError):
            self.issue()
        self.assertFalse(self.pki.exists())

    def test_settings(self):
        with mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": ""}):
            settings = PTLS.tls_settings({})
            self.assertEqual(settings["port"], PORTS.DEFAULT_EGRESS_TLS_LISTEN_PORT)
            self.assertEqual(Path(settings["cert"]).parent.as_posix(), frp_pki.EGRESS_TLS_DIR)
            for bad in (0, 70000, "x"):
                with self.assertRaises(PTLS.ProxyTlsError):
                    PTLS.tls_settings({"egress_tls_listen_port": bad})
        self.assertIn(6104, PORTS.infrastructure_ports({}))
        self.assertIn(7000, PORTS.infrastructure_ports({"egress_tls_listen_port": 7000}))


class Packaging(unittest.TestCase):
    def test_modules_are_installed_where_they_are_imported(self):
        manifest = (ROOT / "lib/server-project-files.manifest").read_text()
        installer = (ROOT / "install-server.sh").read_text()
        bundle = (ROOT / "scripts/build-bundles.py").read_text()
        for name in ("drlink_proxy_users.py", "drlink_proxy_tls.py"):
            self.assertIn("usr/local/lib/drlink/%s 0644 lib/%s python" % (name, name), manifest)
            self.assertIn("lib/%s" % name, installer)
            self.assertIn("lib/%s" % name, bundle)
        import drlink_agent_payload

        # The Agent imports the control plane, which imports the user module.
        self.assertIn("drlink_proxy_users.py", drlink_agent_payload.AGENT_LIB_FILES)

    def test_uninstall_removes_the_proxy_key(self):
        text = (ROOT / "uninstall-server.sh").read_text()
        self.assertIn('try_rm_rf "$(frp_u_path /etc/drlink/egress-tls)"', text)


if __name__ == "__main__":
    unittest.main()
