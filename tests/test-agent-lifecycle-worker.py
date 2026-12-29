#!/usr/bin/env python3
"""The Agent's worker says why it cannot work, starts nothing on a guess and bounds the logs of macOS."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_agent_lifecycle as lifecycle  # noqa: E402
import drlink_agent_payload as payload  # noqa: E402
import drlink_agent_residue as residue  # noqa: E402
import frp_support_bundle as bundle  # noqa: E402


class LifecycleWorker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="agent-worker-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        lifecycle._said.clear()

    def test_a_damaged_record_of_a_pause_starts_nothing(self):
        self.assertEqual(lifecycle.load_lifecycle_intent(self.root), "running")
        path = lifecycle.set_lifecycle_intent("paused", self.root)
        self.assertEqual(lifecycle.load_lifecycle_intent(self.root), "paused")
        for damage in ("", '{"intent"', "[]", '{"intent": "sleeping"}'):
            path.write_text(damage)
            with self.subTest(damage=damage), mock.patch.object(lifecycle, "_reconcile_once") as work:
                self.assertEqual(lifecycle.load_lifecycle_intent(self.root), "unknown")
                self.assertEqual(lifecycle.reconcile_once(self.root)["status"], "DEFERRED")
                work.assert_not_called()

    def test_a_lasting_problem_is_told_once_in_a_while(self):
        now = [1000.0]
        with mock.patch.object(lifecycle.time, "monotonic", lambda: now[0]), \
                self.assertLogs(lifecycle.__name__, "WARNING") as logs:
            for seconds in (0, 5, 60, 600, 5):
                now[0] += seconds
                lifecycle._say("TLS: certificate expired")
            lifecycle._say("refused")
        self.assertEqual([r.getMessage() for r in logs.records],
                         ["TLS: certificate expired", "TLS: certificate expired", "refused"])

    def test_a_marker_of_an_interrupted_change_is_told_with_its_recovery(self):
        from drlink_v24_runtime import _client_state_path
        for name, recovery in (("apply-pending.json", "system synchronize"), ("enroll-pending.json", "installation command")):
            marker = _client_state_path(self.root).with_name(name)
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text("{}")
            with self.subTest(marker=name), mock.patch.object(lifecycle, "_reconcile_once") as work, \
                    self.assertLogs(lifecycle.__name__, "WARNING") as logs:
                self.assertEqual(lifecycle.reconcile_once(self.root)["status"], "DEFERRED")
                work.assert_not_called()
            self.assertIn(name, logs.output[0])
            self.assertIn(recovery, logs.output[0])
            marker.unlink()

    def test_the_loop_reports_the_exception(self):
        class Stop(BaseException):
            pass
        with mock.patch.object(lifecycle, "reconcile_once", side_effect=PermissionError("rejected")), \
                mock.patch.object(lifecycle.time, "sleep", side_effect=Stop), \
                self.assertLogs(lifecycle.__name__, "WARNING") as logs, self.assertRaises(Stop):
            lifecycle._worker_loop(self.root)
        self.assertIn("PermissionError: rejected", logs.output[0])

    def test_macos_logs_are_cut_and_keep_their_file(self):
        log = Path(self.root, "logs/frpc.out.log")
        log.parent.mkdir()
        log.write_text("x" * 100)
        inode = log.stat().st_ino
        env = {"FRP_MACOS_STATE_ROOT": self.root, "FRP_MACOS_LOG_MAX_BYTES": "50", "FRP_MACOS_LOG_KEEP": "2"}
        with mock.patch.dict(os.environ, env):
            for _ in range(3):
                lifecycle.rotate_macos_logs()
                self.assertEqual((log.stat().st_size, log.stat().st_ino), (0, inode))
                log.write_text("y" * 60)
        self.assertEqual(sorted(p.name for p in log.parent.iterdir()),
                         ["frpc.out.log", "frpc.out.log.1", "frpc.out.log.2"])


class ResidueOfAnInstallation(unittest.TestCase):
    def test_the_native_directories_of_the_product_are_its_own(self):
        with tempfile.TemporaryDirectory(prefix="agent-residue-") as tmp:
            root = Path(tmp)
            lib = root / "usr/local/lib/drlink"
            for name in payload.AGENT_LIB_FILES:
                path = lib / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("frp_client_\n")
            paths = [root / "none" / str(n) for n in range(20)]
            paths[4] = lib
            plan = residue.plan(paths)
            self.assertIn(str(lib / "native/x86_64-unknown-linux-gnu/runtime-build.json"), plan["files"])
            (lib / "native/x86_64-unknown-linux-gnu/other").write_text("not ours")
            with self.assertRaises(residue.Protected):
                residue.plan(paths)


class SupportBundlePath(unittest.TestCase):
    def test_a_link_of_the_operating_system_is_followed_and_no_other(self):
        with tempfile.TemporaryDirectory(prefix="bundle-path-") as tmp:
            real = os.path.realpath
            with mock.patch.object(bundle, "_is_symlink", lambda p: str(p) == "/tmp"), \
                    mock.patch.object(bundle.os, "lstat", lambda p: mock.Mock(st_uid=0)), \
                    mock.patch.object(bundle.os.path, "realpath", lambda p: "/private/tmp" if str(p) == "/tmp" else real(p)):
                self.assertEqual(bundle.validate_output_path("/tmp/bundle.tgz"), Path("/private/tmp/bundle.tgz"))
            Path(tmp, "link").symlink_to(tmp)
            with self.assertRaises(SystemExit):
                bundle.validate_output_path(tmp + "/link/bundle.tgz")


if __name__ == "__main__":
    unittest.main()
