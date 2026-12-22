#!/usr/bin/env python3
"""The installed MCP unit proves to systemd that withdrawals are still being enforced.

The watchdog behaviour itself is exercised by test-umcp-rust-server.py (hung authority) and
test-v24-managed-host-long-jobs.py (completed sweeps). This pins the unit settings they rely on:
a killed service must be replaced, and the socket it left behind must not block the next start.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_agent_jobs as jobs  # noqa: E402


def unit_values(name):
    text = (ROOT / "server/drlink-mcp-bridge.service").read_text(encoding="utf-8")
    return [line.split("=", 1)[1] for line in text.splitlines() if line.startswith(name + "=")]


class UnitTests(unittest.TestCase):
    def test_unit_reports_liveness_from_the_owner_sweep(self):
        self.assertEqual(unit_values("Type"), ["notify"])
        self.assertEqual(unit_values("NotifyAccess"), ["main"])
        self.assertEqual(unit_values("Restart"), ["on-failure"])
        self.assertEqual(unit_values("WatchdogSec"), ["%ds" % jobs.NATIVE_OWNER_WATCHDOG_SECONDS])
        self.assertGreater(jobs.NATIVE_OWNER_WATCHDOG_SECONDS, 2 * jobs.NATIVE_OWNER_SWEEP_SECONDS)
        self.assertIn("DRLINK_MCP_NATIVE_OWNER_UNIT=drlink-mcp-bridge.service", unit_values("Environment"))

    def test_control_socket_directory_is_private_and_recreated_on_every_start(self):
        directory = unit_values("RuntimeDirectory")
        self.assertEqual(len(directory), 1)
        self.assertEqual(unit_values("RuntimeDirectoryMode"), ["0700"])
        self.assertIn("DRLINK_MCP_CONTROL_SOCKET=/run/%s/mcp-control.sock" % directory[0], unit_values("Environment"))
        # Preserving it would keep the stale socket of a killed process.
        self.assertEqual(unit_values("RuntimeDirectoryPreserve"), ["no"])
        for other in (ROOT / "server").glob("*.service"):
            if other.name != "drlink-mcp-bridge.service":
                self.assertNotIn("RuntimeDirectory=" + directory[0], other.read_text(encoding="utf-8"), other.name)


if __name__ == "__main__":
    unittest.main()
