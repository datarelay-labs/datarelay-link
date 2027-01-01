#!/usr/bin/env python3
"""What an operator reads when something is refused, off or reachable: the cause, whether it is a fault, and the next step."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_install_transport as transport  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
import drlink_web_check as web_check  # noqa: E402
import frp_doctor as doctor  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


class Report:
    role = "server"

    def __init__(self):
        self.found = {}

    def add(self, name, severity, summary, detail="", hint="", *_rest):
        self.found[name] = (severity, summary, detail, hint)


class Diagnostics(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-guidance-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(plane.conn)
        plane.close()

    def executor(self, readiness, consistency, reason="Server-self is disabled"):
        report = Report()
        status = {"readiness": readiness, "reason": reason, "profile_consistency": consistency, "profile_reason": reason}
        with mock.patch.object(ControlPlane, "native_mcp_runtime_status", lambda self: status), \
                mock.patch.object(doctor, "check_mcp_endpoint", lambda *a: None):
            doctor.check_mcp_tls(report, SimpleNamespace(root=self.tmp))
        return report.found["mcp_native_executor"]

    def test_server_execution_that_is_off_is_a_choice_and_no_warning(self):
        severity, summary, _detail, hint = self.executor("Disabled", "NOT_CONFIGURED")
        self.assertEqual(severity, doctor.INFO)
        self.assertIn("Off: AI commands on this Server itself are not enabled", summary)
        self.assertIn("Nothing to do", hint)

    def test_every_real_problem_keeps_its_severity(self):
        for readiness, consistency, severity in (("Not ready", "MISMATCH", doctor.FAIL), ("Not ready", "INVALID", doctor.FAIL),
                                                 ("Disabled", "MATCH", doctor.FAIL), ("Disabled", "MISMATCH", doctor.FAIL),
                                                 ("Not ready", "NOT_CONFIGURED", doctor.WARN), ("Not ready", "STORED", doctor.WARN),
                                                 ("Unknown", "UNVERIFIED", doctor.NOT_TESTED), ("Disabled", "UNVERIFIED", doctor.NOT_TESTED)):
            with self.subTest(readiness=readiness, consistency=consistency):
                found = self.executor(readiness, consistency)
                self.assertEqual(found[0], severity)
                self.assertNotIn("Nothing to do", found[3])


class Connecting(unittest.TestCase):
    def test_ssh_help_tells_the_login_of_the_target_from_the_policy_of_link(self):
        for text in ("as in a direct connection", "Permission denied", "-i <KEY FILE>", "compare the host key", "refused by Remote Access"):
            self.assertIn(text, cli._SSH_NOTE)
        for text in ("StrictHostKeyChecking", "frp_e2e", "known_hosts"):
            self.assertNotIn(text, cli._SSH_NOTE)

    def test_an_https_application_that_cannot_be_checked_names_ca_and_name(self):
        result = {"state": web_check.SERVICE_FAILED, "hostname": "shop.example.com"}
        text = web_check.advise(result, {"scheme": "https", "tls_mode": "server", "origin_trust_ref": "app-ca", "origin_tls_name": "app.internal"}, {})
        self.assertIn("signed by Origin Trust app-ca and made out to app.internal", text)
        text = web_check.advise(result, {"scheme": "https", "tls_mode": "server", "origin_trust_ref": "app-ca"}, {})
        self.assertIn("made out to shop.example.com", text)
        self.assertEqual(web_check.advise(result, {"scheme": "http", "tls_mode": None}, {}), "Check the service on the Agent")

    def test_verified_from_outside_says_when_browsers_warn(self):
        import time
        seen = {"state": web_check.VERIFIED, "checked_at": time.time(), "trusted": False}
        self.assertIn("browsers show a warning", web_check.describe(seen))
        self.assertNotIn("warning", web_check.describe({**seen, "trusted": True}))

    def test_a_proxy_address_holds_no_shell_text_in_its_zone(self):
        self.assertEqual(transport.parse_proxy_url("http://[fe80::1%25eth0]:3128").port, 3128)
        for zone in ("$(id)", "a;b", "a`b", "a'b", "x" * 40, ""):
            with self.subTest(zone=zone), self.assertRaises(transport.ProxyConfigError):
                transport.parse_proxy_url("http://[fe80::1%" + zone + "]:3128")


class ChangingAService(unittest.TestCase):
    BEFORE = {"public_hostname": "a.example.com", "public_scheme": "https", "tls_mode": "server", "destination": "this-host",
              "service": "https", "application": "https", "desired_enabled": True}

    def lines(self, **change):
        after = {**self.BEFORE, **change}
        return "\n".join(wizard._web_change_lines(self.BEFORE, after, after["public_hostname"]))

    def test_the_review_names_old_and_new_and_what_visitors_notice(self):
        self.assertIn("Changes     : none", self.lines())
        text = self.lines(public_hostname="b.example.com")
        self.assertIn("Public DNS name   : a.example.com -> b.example.com", text)
        self.assertIn("a name that answers today keeps answering until the new one is verified", text)
        self.assertIn("open connections end", self.lines(desired_enabled=False))
        self.assertNotIn("keeps answering", self.lines(desired_enabled=False, public_hostname="b.example.com"))
        self.assertIn("visitors get the certificate of the application", self.lines(tls_mode="passthrough"))

    def test_a_shown_value_is_no_part_of_the_answer(self):
        io = wizard.ScriptedIO(["Hostname"], out=[])
        self.assertEqual(wizard._ask_choice(io, "Change field", ["Enabled", "Hostname"], present={"Hostname": "a.example.com"}), "Hostname")
        self.assertIn("2) Hostname  [now: a.example.com]", "".join(io.out))


if __name__ == "__main__":
    unittest.main()
