#!/usr/bin/env python3
"""The MCP service refuses an invalid job-result retention before it starts serving.

The launcher checks the setting before the Rust listener exists, and the control adapter
checks it again before it opens the Control DB, so neither path serves with a bad value.
"""
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS"
CONTROL = ROOT / "lib/drlink_mcp_control.py"
LAUNCHER = ROOT / "server/drlink-mcp-server"
INVALID = ("invalid", "0", "59", "-1", "1.5", str(366 * 24 * 60 * 60), "9" * 5000)
VALID = (None, "", "  ", "60", "7200", str(365 * 24 * 60 * 60))
TARGET = {"x86_64": "x86_64-unknown-linux-gnu", "aarch64": "aarch64-unknown-linux-gnu",
          "arm64": "aarch64-unknown-linux-gnu"}.get(platform.machine())


def environment(value, **extra):
    env = {k: v for k, v in os.environ.items() if k != NAME}
    env.update(extra)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if value is not None:
        env[NAME] = value
    return env


class McpStartupConfigTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="mcp-cfg-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def assert_refused(self, result, value):
        self.assertEqual(result.returncode, 78, (value[:20], result.stderr))
        self.assertIn(NAME, result.stderr)
        self.assertIn("between 60 and 31536000", result.stderr)
        self.assertIn("Fix:", result.stderr)
        self.assertIn("systemctl restart drlink-mcp-bridge", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def launcher(self, value):
        """Run the real launcher against an install tree whose native server only leaves a mark."""
        install = self.tmp / "install"
        native = install / "native" / TARGET
        native.mkdir(parents=True, exist_ok=True)
        marker = self.tmp / "started"
        marker.unlink(missing_ok=True)
        binary = native / "drlink-mcp-server"
        binary.write_text('#!/bin/sh\nprintf "%%s" "$*" > "%s"\n' % marker)
        binary.chmod(0o755)
        for source in (ROOT / "lib").glob("*.py"):
            link = install / source.name
            if not link.exists():
                link.symlink_to(source)
        result = subprocess.run(["bash", str(LAUNCHER), "one", "two"], capture_output=True, text=True, timeout=60,
                                env=environment(value, DRLINK_INSTALL_ROOT=str(install), DRLINK_PYTHON=sys.executable))
        return result, marker

    @unittest.skipUnless(TARGET and sys.platform == "linux", "the launcher supports Linux only")
    def test_launcher_refuses_invalid_retention_before_the_listener_starts(self):
        for value in INVALID:
            with self.subTest(value=value[:20]):
                result, marker = self.launcher(value)
                self.assert_refused(result, value)
                self.assertFalse(marker.exists(), "the native listener was started")

    @unittest.skipUnless(TARGET and sys.platform == "linux", "the launcher supports Linux only")
    def test_launcher_starts_the_listener_with_a_valid_or_absent_setting(self):
        for value in VALID:
            with self.subTest(value=value):
                result, marker = self.launcher(value)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(marker.read_text(), "one two")

    def test_control_adapter_refuses_before_touching_the_control_db(self):
        state = self.tmp / "state"
        state.mkdir()
        socket = self.tmp / "control.sock"
        result = subprocess.run([sys.executable, str(CONTROL), "--socket", str(socket), "--root", str(state)],
                                capture_output=True, text=True, timeout=60, env=environment("invalid"))
        self.assert_refused(result, "invalid")
        self.assertFalse(socket.exists())
        self.assertEqual(list(state.iterdir()), [])

    def test_unit_does_not_restart_loop_on_a_configuration_error(self):
        unit = (ROOT / "server/drlink-mcp-bridge.service").read_text(encoding="utf-8")
        self.assertIn("Restart=on-failure\n", unit)
        self.assertIn("RestartPreventExitStatus=78\n", unit)


if __name__ == "__main__":
    unittest.main()
