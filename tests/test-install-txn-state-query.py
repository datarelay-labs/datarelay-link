#!/usr/bin/env python3
"""Fail closed when installer rollback cannot observe systemd state."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_install_txn


class InstallTransactionStateQueryTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(
            os.environ, {"FRP_INSTALL_TXN_HOOK_SYSTEMCTL": "/fake/systemctl"}
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_unit_state_marks_each_failed_query_as_unknown(self):
        with mock.patch.object(frp_install_txn, "_run_systemctl_query", return_value=None):
            state = frp_install_txn._unit_state("drlink-server.service")
        self.assertEqual(state["query_errors"], ["load_state", "enabled", "active"])

    def test_an_absent_unit_is_known_when_systemd_names_it_only_on_standard_error(self):
        def before_253(args, **_kwargs):
            out = {"show": "not-found\n", "is-enabled": "", "is-active": "inactive\n"}[args[0]]
            return subprocess.CompletedProcess(args, 0 if args[0] == "show" else 1, out, "No such file or directory\n")

        with mock.patch.object(frp_install_txn, "_run_systemctl_query", side_effect=before_253):
            state = frp_install_txn._unit_state("drlink-server.service")
        self.assertEqual((state["query_errors"], state["enabled"], state["existed"]), ([], "not-found", False))

    def test_snapshot_rejects_unknown_state_before_writing_snapshot_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            dest = Path(tmp) / "snapshot"
            managed = root / "etc/systemd/system/drlink-server.service"
            managed.parent.mkdir(parents=True)
            managed.write_text("unit bytes\n", encoding="utf-8")
            with mock.patch.object(frp_install_txn, "_run_systemctl_query", return_value=None):
                with self.assertRaisesRegex(
                    frp_install_txn.ServiceStateQueryError,
                    r"drlink-server\.service.*load_state",
                ):
                    frp_install_txn.snapshot(root, dest)
            self.assertFalse(dest.exists())

    def test_apply_service_states_fails_before_mutating_services_when_state_is_unknown(self):
        calls = []
        meta = {
            "services": {
                "skipped": False,
                "units": [{
                    "unit": "drlink-server.service",
                    "existed": False,
                    "enabled": "not-found",
                    "active": "inactive",
                    "load_state": "not-found",
                }],
                "nginx": {
                    "unit": "nginx.service",
                    "existed": False,
                    "enabled": "not-found",
                    "active": "inactive",
                    "load_state": "not-found",
                },
            }
        }
        with mock.patch.object(frp_install_txn, "_run_systemctl_query", return_value=None), \
             mock.patch.object(frp_install_txn, "_systemctl", side_effect=lambda args, timeout=30: calls.append(args) or True):
            self.assertFalse(frp_install_txn.apply_service_states(meta))
        self.assertEqual(calls, [])

    def test_a_failed_installation_leaves_no_unit_running_or_enabled(self):
        # systemd 239 with SELinux says nothing about a running unit whose file is gone before a reload.
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "etc/systemd/system/multi-user.target.wants/drlink-mcp-bridge.service"
            link.parent.mkdir(parents=True)
            link.symlink_to("/etc/systemd/system/drlink-mcp-bridge.service")
            calls, active = [], ["activating"]

            def query(args, **_kwargs):
                def done(rc, out=""):
                    return subprocess.CompletedProcess(args, rc, out, "")
                if "Version" in args:
                    return done(0, "239\n")
                if ["daemon-reload"] not in calls:
                    return done(1)
                return {"show": done(0, "not-found\n"), "is-enabled": done(1),
                        "is-active": done(3, active[0] + "\n")}[args[0]]

            def change(args, timeout=30):
                calls.append(args)
                if args[0] == "stop":
                    active[0] = "inactive"
                return True

            unit = {"unit": "drlink-mcp-bridge.service", "existed": False, "enabled": "not-found",
                    "active": "inactive", "load_state": "not-found"}
            with mock.patch.object(frp_install_txn, "_run_systemctl_query", side_effect=query), \
                    mock.patch.object(frp_install_txn, "_systemctl", side_effect=change):
                self.assertTrue(frp_install_txn.apply_service_states(
                    {"services": {"skipped": False, "units": [unit]}}, root=tmp))
            self.assertIn(["stop", "drlink-mcp-bridge.service"], calls)
            self.assertFalse(link.is_symlink())

    def test_verify_service_states_rejects_unknown_state(self):
        meta = {
            "services": {
                "skipped": False,
                "units": [{
                    "unit": "drlink-server.service",
                    "existed": False,
                    "enabled": "not-found",
                    "active": "inactive",
                    "load_state": "not-found",
                }],
            }
        }
        with mock.patch.object(frp_install_txn, "_run_systemctl_query", return_value=None):
            self.assertFalse(frp_install_txn.verify_service_states(meta))


if __name__ == "__main__":
    unittest.main(verbosity=2)
