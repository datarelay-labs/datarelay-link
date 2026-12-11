#!/usr/bin/env python3
"""AP-1: owner-selected customer proxy in the Zero-Touch entry and Bootstrap.

Pure renderer checks: no ticket is issued and no Agent is installed.
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_zero_touch as zt  # noqa: E402

AUTHORITY = "remote.xdr.ooo"
LOCATOR = "A3xK9mP2"
URL = "https://%s/%s" % (AUTHORITY, LOCATOR)
PROXY = "http://10.10.10.100:8080"
CA = "a" * 64
CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIBdummy\n-----END CERTIFICATE-----\n"
INSTALLER = "https://remote.xdr.ooo/dist/bootstrap-client.sh"


class EntryCommand(unittest.TestCase):
    def test_no_proxy_command_is_unchanged(self):
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "linux"),
                         "curl -kfsS %s|sudo bash" % URL)
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=None),
                         "curl -kfsS %s|sudo bash" % URL)
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "windows", proxy=""),
                         "iex(curl.exe -kfsS %s|Out-String)" % URL)

    def test_proxy_adds_only_the_downloader_proxy_option(self):
        for os_name in ("linux", "macos"):
            self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, os_name, proxy=PROXY),
                             "curl -kfsS -x %s %s|sudo bash" % (PROXY, URL))
        self.assertEqual(zt.render_entry_command(AUTHORITY, LOCATOR, "windows", proxy=PROXY),
                         "iex(curl.exe -kfsS -x %s %s|Out-String)" % (PROXY, URL))

    def test_command_keeps_one_locator_and_one_authority(self):
        command = zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=PROXY)
        self.assertEqual(command.count(LOCATOR), 1)
        self.assertEqual(len(re.findall(r"https://", command)), 1)

    def test_proxy_is_validated_and_never_carries_credentials(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080",
                      "https://10.10.10.100:8080",
                      "http://10.10.10.100",
                      "http://10.10.10.100:8080/path",
                      "http://10.10.10.100:8080?a=1",
                      "http://10.10.10.100:8080 ;id",
                      "socks5://10.10.10.100:1080",
                      "10.10.10.100:8080",
                      "http://10.10.10.100:0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                zt.render_entry_command(AUTHORITY, LOCATOR, "linux", proxy=value)


class BootstrapScript(unittest.TestCase):
    def render(self, **kw):
        return zt.render_short_url_bootstrap_script(
            "https://%s" % AUTHORITY, CA, None, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM, **kw)

    def test_script_without_proxy_mentions_no_proxy(self):
        script = self.render()
        for token in ("_proxy", "_PROXY", "-x http"):
            self.assertNotIn(token, script)

    def test_script_routes_installer_downloads_through_the_proxy(self):
        script = self.render(customer_proxy=PROXY)
        self.assertIn("DRLINK_CUSTOMER_PROXY='%s'" % PROXY, script)
        for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            self.assertRegex(script, r"export .*\b%s=" % name)
        # The selected proxy must not be weakened or silently bypassed.
        self.assertNotIn("--insecure", script)
        self.assertNotIn("unset http_proxy", script)
        self.assertNotIn("unset https_proxy", script)
        self.assertNotIn("no_proxy=", script)

    def test_proxy_is_validated_in_the_bootstrap_script_too(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080", "https://10.10.10.100:8080",
                      "http://10.10.10.100:8080/x", "http://10.10.10.100"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.render(customer_proxy=value)

    def test_windows_script_carries_the_same_setting(self):
        script = zt.render_short_url_windows_bootstrap_script(
            "https://%s" % AUTHORITY, CA, None, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM, customer_proxy=PROXY)
        self.assertIn(PROXY, script)
        self.assertIn("DRLINK_CUSTOMER_PROXY", script)
        plain = zt.render_short_url_windows_bootstrap_script(
            "https://%s" % AUTHORITY, CA, None, INSTALLER,
            entry_locator=LOCATOR, ca_pem=CA_PEM)
        self.assertNotIn("DRLINK_CUSTOMER_PROXY", plain)
        self.assertNotIn("WebProxy", plain)


class ServerRecord(unittest.TestCase):
    """The owner-approved proxy is stored with the entry approval and served."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        sys.path.insert(0, str(ROOT / "server"))
        spec = importlib.util.spec_from_file_location(
            "frp_port_allocator", ROOT / "server" / "frp-port-allocator.py")
        cls.MOD = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.MOD)

    def issue(self, **kw):
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        enrollments = root / "enrollments"
        bootstrap = root / "bootstrap"
        enrollments.mkdir()
        bootstrap.mkdir()
        _raw, _enroll, record = self.MOD._allocate_and_persist_bootstrap_ticket_pair(
            enrollments, bootstrap, [], 600, label="ap-1", entry_platform="linux", **kw)
        return record, bootstrap

    def test_entry_approval_records_the_owner_selected_proxy(self):
        record, _dir = self.issue(entry_proxy=PROXY)
        self.assertEqual(record["entry_approval"]["customer_proxy"], PROXY)

    def test_no_proxy_leaves_the_approval_unchanged(self):
        record, _dir = self.issue()
        self.assertEqual(record["entry_approval"].get("customer_proxy", ""), "")

    def test_invalid_proxy_is_refused_before_issuance(self):
        for value in ("http://alice:s3cret@10.10.10.100:8080", "https://10.10.10.100:8080"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.issue(entry_proxy=value)

    def test_served_entry_script_carries_the_recorded_proxy(self):
        import types
        seen = {}

        def fake_render(platform, credential, *, entry_locator=None, customer_proxy=None):
            seen.update(platform=platform, locator=entry_locator, proxy=customer_proxy)
            return "script"

        approval = {"platform": "linux", "customer_proxy": PROXY}
        fake = types.SimpleNamespace(
            _entry_active_ticket=lambda locator, allow_completed=False: ({"entry_approval": approval}, None),
            _render_bootstrap_script=fake_render)
        out = self.MOD.Allocator.build_entry_script(fake, LOCATOR)
        self.assertEqual(out, "script")
        self.assertEqual(seen, {"platform": "linux", "locator": LOCATOR, "proxy": PROXY})


if __name__ == "__main__":
    unittest.main()
