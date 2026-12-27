#!/usr/bin/env python3
"""MCP certificate renewal keeps a next run after every install, restart and update.

Found on two test servers: the timer was active but had no next run, because it only counted
from boot and from its last run. A server up for longer than five minutes never renewed.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_tls as tls  # noqa: E402


def shown(active, realtime, monotonic):
    text = "ActiveState=%s\nNextElapseUSecRealtime=%s\nNextElapseUSecMonotonic=%s\n" % (active, realtime, monotonic)
    return mock.patch.object(tls.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, text))


class RenewalScheduleTests(unittest.TestCase):
    def test_corrupt_active_mcp_cert_does_not_skip_web_renewal(self):
        import importlib.util
        path = ROOT / "lib/drlink_mcp_tls_renew.py"
        spec = importlib.util.spec_from_file_location("renew_entry_test", path)
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        fake_tls = mock.MagicMock()
        fake_tls.McpTlsError = RuntimeError
        fake_tls.renew_if_due.side_effect = ValueError("damaged active certificate")
        fake_tls.renew_remote_service_acme_if_due.return_value = {"renewed": 0, "failed": 0, "deferred": 0}
        fake_tls.wildcard_missing.return_value = False
        with mock.patch.object(entry, "_load", return_value=(fake_tls, lambda _root: mock.MagicMock())), \
             mock.patch("sys.stdout", new_callable=__import__("io").StringIO):
            self.assertEqual(entry.main(), 1)
        fake_tls.renew_remote_service_acme_if_due.assert_called_once()

    def test_timer_has_a_calendar_schedule_and_catches_up(self):
        lines = (ROOT / "server/drlink-mcp-tls-renew.timer").read_text(encoding="utf-8").splitlines()
        self.assertIn("OnCalendar=*-*-* 00/12:00:00", lines)
        self.assertIn("Persistent=true", lines)
        self.assertFalse([line for line in lines if line.startswith(("OnBootSec", "OnUnitActiveSec"))])

    def test_update_reschedules_an_enabled_timer_after_the_services(self):
        text = (ROOT / "lib/frp-server-upgrade.sh").read_text(encoding="utf-8")
        body = text.split("\nfrp_server_apply_project_upgrade() {", 1)[1]
        self.assertLess(body.index("frp_server_health_mcp_bridge"), body.index("frp_server_upgrade_schedule_renewal"))

    def test_the_function_restarts_an_enabled_timer_only(self):
        text = (ROOT / "lib/frp-server-upgrade.sh").read_text(encoding="utf-8")
        body = text.split("\nfrp_server_upgrade_schedule_renewal() {", 1)[1].split("\n}\n", 1)[0]
        for enabled, restart, wanted, warned in ((0, 0, ["daemon-reload", "restart drlink-mcp-tls-renew.timer"], False),
                                                 (0, 1, ["daemon-reload", "restart drlink-mcp-tls-renew.timer"], True),
                                                 (1, 0, [], False)):
            with self.subTest(enabled=enabled, restart=restart):
                script = """
frp_server_skip_systemd() { return 1; }
frp_server_systemctl() {
  case "$1" in
    is-enabled) [[ "$3" == drlink-mcp-tls-renew.timer ]] || return 9; return %d ;;
    restart) echo "$*"; return %d ;;
    *) echo "$*" ;;
  esac
}
schedule() {%s
}
schedule
""" % (enabled, restart, body)
                done = subprocess.run(["bash", "-c", script], text=True, capture_output=True, timeout=20)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(done.stdout.splitlines(), wanted)
                self.assertEqual("renewal is not scheduled" in done.stderr, warned)

    @unittest.skipUnless(Path("/run/systemd/system").is_dir(), "systemd host")
    def test_status_names_a_timer_without_a_next_run(self):
        for active, realtime, monotonic, scheduled in (
                ("active", "Wed 2026-12-23 00:00:00 UTC", "0", True),
                ("active", "", "2month 1w", True),
                ("active", "", "infinity", False),
                ("inactive", "", "infinity", False)):
            with self.subTest(active=active, monotonic=monotonic), shown(active, realtime, monotonic):
                self.assertIs(tls.renewal_scheduled("/"), scheduled)
                text = tls._auto_renewal_text(True, "/")
                self.assertEqual(text == "ENABLED", scheduled)
                if not scheduled:
                    self.assertIn("systemctl restart drlink-mcp-tls-renew.timer", text)
        with shown("inactive", "", "infinity"):
            self.assertEqual(tls._auto_renewal_text(False, "/"), "DISABLED")

    def test_other_roots_and_failed_observations_claim_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(tls.renewal_scheduled(tmp))
        with mock.patch.object(tls.subprocess, "run", side_effect=OSError("no systemctl")):
            self.assertIsNone(tls.renewal_scheduled("/"))
            self.assertEqual(tls._auto_renewal_text(True, "/"), "ENABLED")


if __name__ == "__main__":
    unittest.main()
