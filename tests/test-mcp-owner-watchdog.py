#!/usr/bin/env python3
"""The MCP service proves to systemd that withdrawals are still being enforced.

Killing a job after a withdrawal depends on one sweep in the control authority. If that
process hangs, the service must stop reporting itself healthy so systemd replaces it, and a
socket left behind by the killed process must not block the next start.
"""
import os
import platform
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_control as control  # noqa: E402
import drlink_mcp_full_control as full  # noqa: E402

BUILT = ROOT / "native/drlink-mcp-server/target/release/drlink-mcp-server"
BINARY = Path(os.environ.get("DRLINK_MCP_SERVER_BINARY", str(BUILT)))


def unit_values(name):
    text = (ROOT / "server/drlink-mcp-bridge.service").read_text(encoding="utf-8")
    return [line.split("=", 1)[1] for line in text.splitlines() if line.startswith(name + "=")]


class SweepTests(unittest.TestCase):
    def runtime(self):
        runtime = full.FullControlRuntime(policy_root="/nonexistent")
        self.addCleanup(runtime._monitor_stop.set)
        return runtime

    def test_service_without_jobs_is_current(self):
        self.assertTrue(self.runtime().sweep_is_current())

    def test_idle_sweep_stays_current_and_a_blocked_sweep_does_not(self):
        runtime = self.runtime()
        blocked, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def stuck():
            blocked.set()
            release.wait(30)
            raise OSError("released")

        with mock.patch.object(full, "SWEEP_STALE_SECONDS", 1.5), \
                mock.patch.object(runtime, "_policy_plane", side_effect=stuck), \
                mock.patch.object(runtime, "revoke") as revoke:
            runtime._ensure_monitor()
            time.sleep(2)
            self.assertTrue(runtime.sweep_is_current(), "an idle sweep must stay current")
            job = types.SimpleNamespace(revoked=False, done=threading.Event(), owner="o", identifier="sj_x")
            runtime.jobs["sj_x"] = job
            self.assertTrue(blocked.wait(5))
            time.sleep(1.7)
            self.assertFalse(runtime.sweep_is_current(), "a blocked sweep was reported as current")
            job.revoked = True
            release.set()
            deadline = time.monotonic() + 5
            while not runtime.sweep_is_current() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(runtime.sweep_is_current())
            revoke.assert_called_with("o", "sj_x")

    def test_a_dead_sweep_thread_is_not_current(self):
        runtime = self.runtime()
        runtime._monitor_thread = threading.Thread(target=lambda: None)
        runtime._monitor_thread.start()
        runtime._monitor_thread.join()
        self.assertFalse(runtime.sweep_is_current())

    def test_only_the_parent_service_may_ask(self):
        bridge = types.SimpleNamespace(_native_full=types.SimpleNamespace(sweep_is_current=lambda: False))
        self.assertEqual(control.owner_sweep(bridge, os.getpid()), {"ok": False, "kind": "invalid_request"})
        self.assertEqual(control.owner_sweep(bridge, os.getppid()), {"ok": True, "current": False})
        self.assertEqual(control.owner_sweep(types.SimpleNamespace(), os.getppid()), {"ok": True, "current": True})


class UnitTests(unittest.TestCase):
    def test_unit_reports_liveness_and_recreates_its_private_socket_directory(self):
        self.assertEqual(unit_values("Type"), ["notify"])
        self.assertEqual(unit_values("NotifyAccess"), ["main"])
        self.assertEqual(unit_values("Restart"), ["on-failure"])
        self.assertGreaterEqual(int(unit_values("WatchdogSec")[0]), 2 * full.SWEEP_STALE_SECONDS)
        directory = unit_values("RuntimeDirectory")
        self.assertEqual(unit_values("RuntimeDirectoryMode"), ["0700"])
        self.assertIn("DRLINK_MCP_CONTROL_SOCKET=/run/%s/mcp-control.sock" % directory[0], unit_values("Environment"))
        # Preserving it would keep the stale socket of a killed process.
        self.assertEqual(unit_values("RuntimeDirectoryPreserve"), [])
        # The directory is owned by this service alone; systemd removes it on stop.
        for other in (ROOT / "server").glob("*.service"):
            if other.name != "drlink-mcp-bridge.service":
                self.assertNotIn("RuntimeDirectory=" + directory[0], other.read_text(encoding="utf-8"), other.name)


@unittest.skipUnless(sys.platform == "linux" and BINARY.is_file() and platform.machine() in ("x86_64", "aarch64"),
                     "build the pinned Rust server before this test")
class LiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="mcp-wd-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def start(self, notify, **extra):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        env = {key: value for key, value in os.environ.items()
               if key not in ("NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID")}
        env.update({
            "DRLINK_TEST_ROOT": str(self.root), "DRLINK_MCP_ROOT": str(self.root),
            "DRLINK_MCP_LISTEN": "127.0.0.1", "DRLINK_MCP_PORT": str(self.port),
            "DRLINK_MCP_CONTROL_SOCKET": str(self.root / "control.sock"),
            "DRLINK_MCP_CONTROL_PROGRAM": str(ROOT / "lib/drlink_mcp_control.py"),
            "DRLINK_PYTHON": sys.executable, "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
            "DRLINK_MCP_NATIVE_PUBLIC_URL": "https://watchdog.example.invalid/mcp",
            "PYTHONDONTWRITEBYTECODE": "1", "NOTIFY_SOCKET": notify, **extra})
        self.log = open(self.root / "server.log", "w+b")
        self.addCleanup(self.log.close)
        proc = subprocess.Popen([str(BINARY)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=self.log)
        self.addCleanup(self.stop, proc)
        return proc

    def stop(self, proc):
        for pid in self.children(proc):
            try:
                os.kill(pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=15)

    @staticmethod
    def children(proc):
        found = subprocess.run(["ps", "-o", "pid=", "--ppid", str(proc.pid)], capture_output=True, text=True)
        return [int(pid) for pid in found.stdout.split()]

    @staticmethod
    def collect(listener, seconds):
        received, deadline = [], time.monotonic() + seconds
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            listener.settimeout(left)
            try:
                received.append(listener.recv(256))
            except socket.timeout:
                break
        return received

    def listener(self, address):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.addCleanup(listener.close)
        listener.bind(address)
        return listener

    def test_ready_then_watchdog_until_the_authority_hangs(self):
        name = "drlink-wd-%d" % os.getpid()
        listener = self.listener("\0" + name)
        proc = self.start("@" + name, WATCHDOG_USEC="15000000")
        listener.settimeout(30)
        self.assertEqual(listener.recv(256), b"READY=1\nWATCHDOG=1")
        with socket.create_connection(("127.0.0.1", self.port), timeout=5):
            pass  # Ready means the public listener already accepts connections.
        beats = self.collect(listener, 4)
        self.assertGreaterEqual(len(beats), 2)
        self.assertEqual(set(beats), {b"WATCHDOG=1"})
        (authority,) = self.children(proc)
        environment = Path("/proc/%d/environ" % authority).read_bytes()
        for leaked in (b"NOTIFY_SOCKET=", b"WATCHDOG_USEC=", b"WATCHDOG_PID="):
            self.assertNotIn(leaked, environment)
        os.kill(authority, signal.SIGSTOP)
        self.collect(listener, 1)
        self.assertEqual(self.collect(listener, 6), [], "a hung authority was still reported alive")
        self.assertIsNone(proc.poll())
        self.log.seek(0)
        self.assertIn(b"stopped confirming its grant sweep", self.log.read())
        os.kill(authority, signal.SIGCONT)
        self.assertIn(b"WATCHDOG=1", self.collect(listener, 6), "a recovered authority stayed unreported")

    def test_ready_only_without_a_watchdog_for_this_process(self):
        path = str(self.root / "notify.sock")
        listener = self.listener(path)
        self.start(path, WATCHDOG_USEC="15000000", WATCHDOG_PID="1")
        listener.settimeout(30)
        self.assertEqual(listener.recv(256), b"READY=1")
        self.assertEqual(self.collect(listener, 3), [])


if __name__ == "__main__":
    unittest.main()
