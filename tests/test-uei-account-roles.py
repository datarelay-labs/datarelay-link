#!/usr/bin/env python3
"""The three UEI accounts must never be conflated in screens, CLI help or docs.

installer account  = OS account that ran the Agent installer (installs only)
host-approved      = accounts the host's local administrator approved
AI-Access-allowed  = accounts a Rule allows one AI Identity to use on a target
A job needs the account in both of the last two; root only when both list it.
"""
import io as io_module
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))


def _catalog_entry(path):
    data = json.loads((ROOT / "lib" / "frp_cli_final_commands.json").read_text(encoding="utf-8"))
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if item.get("path") == path:
                return item
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    raise AssertionError("catalog entry missing: %r" % (path,))


class AccountRoleWording(unittest.TestCase):
    def test_system_execution_screen_separates_the_three_accounts(self):
        import drlink_v24_wizard as wizard
        from drlink_control_plane import ControlPlane
        io = wizard.ScriptedIO([])
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(wizard, "_local_execution_record", return_value=("server", None)):
            plane = ControlPlane(directory)
            try:
                self.assertEqual(wizard.run_local_execution_setup(plane, "status", io), 0)
            finally:
                plane.close()
        text = "".join(io.out)
        for needle in ("Installer account", "Approved accounts", "AI Access allowed accounts"):
            self.assertIn(needle, text)
        self.assertIn("root only when both", text)
        self.assertIn("never escalates", text)

    def test_the_status_needs_no_terminal_and_a_change_does(self):
        import drlink_v24_wizard as wizard
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(wizard, "_local_execution_record", return_value=("server", None)), \
                mock.patch.object(wizard.sys, "stdin", io_module.StringIO()), \
                mock.patch.object(wizard.sys, "stdout", io_module.StringIO()) as out:
            plane = ControlPlane(directory)
            try:
                self.assertEqual(wizard.run_local_execution_setup(plane, "status"), 0)
                self.assertIn("Current approval: not configured", out.getvalue())
                for change in ("configure", "withdraw"):
                    with self.assertRaisesRegex(Exception, "requires a TTY"):
                        wizard.run_local_execution_setup(plane, change)
            finally:
                plane.close()

    def test_macos_says_that_there_is_nothing_to_approve(self):
        import drlink_v24_wizard as wizard
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(wizard.sys, "platform", "darwin"):
            plane = ControlPlane(directory)
            try:
                for action in (None, "status", "configure"):
                    io = wizard.ScriptedIO([])
                    self.assertEqual(wizard.run_local_execution_setup(plane, action, io), 0)
                    self.assertIn("AI commands do not run on macOS hosts", "".join(io.out))
            finally:
                plane.close()

    def test_system_execution_help_names_the_three_accounts(self):
        entry = _catalog_entry(["system", "execution"])
        detail = entry["detail"].lower()
        for needle in ("installer account", "approved on the server with set managed-host", "ai access", "root"):
            self.assertIn(needle, detail)

    def test_docs_define_the_three_accounts_once_each(self):
        for name in ("AI_ACCESS_MCP.md", "CLI_REFERENCE.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            for needle in ("installer account", "approved account", "AI-Access-allowed account",
                           "no automatic escalation"):
                self.assertIn(needle, text, (name, needle))


class ToolDocumentationTests(unittest.TestCase):
    def test_every_tool_a_client_sees_is_documented(self):
        import drlink_mcp_bridge
        text = (ROOT / "docs/AI_ACCESS_MCP.md").read_text(encoding="utf-8")
        section = text[text.index("### 8.1 Tools"):text.index("## 9. Secrets")]
        self.assertEqual([entry[0] for entry in drlink_mcp_bridge.TOOL_DEFS if "`%s`" % entry[0] not in section], [])


class AccountSourceLinkTests(unittest.TestCase):
    """Enterprise Linux 8 links nsswitch.conf into /etc/authselect; approval must still work there."""

    def test_only_a_link_that_root_alone_controls_is_followed(self):
        import os
        import drlink_mcp_full_control as full
        linked = Path("/etc/os-release")
        if linked.is_symlink():
            self.assertEqual(full._trusted_link_target(linked), linked.resolve())
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "nsswitch.conf"
            link.symlink_to("/etc/nsswitch.conf")
            os.chmod(tmp, 0o777)
            with self.assertRaises(full.FullControlDenied):
                full._trusted_link_target(link)


if __name__ == "__main__":
    unittest.main()
