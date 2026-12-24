#!/usr/bin/env python3
"""A restored release must start even when its killed predecessor left a control socket."""
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_install_txn as txn

BRIDGE = "drlink-mcp-bridge.service"
ACTIVE = {"unit": BRIDGE, "existed": True, "enabled": "enabled", "active": "active", "load_state": "loaded"}


class FakeSystemd:
    """The bridge of an older release: exits at once while its control socket path exists."""

    def __init__(self, path, crash_loop=False):
        self.path, self.crash_loop = Path(path), crash_loop
        self.active, self.calls, self.invocation = "active", [], 1

    def run(self, args, timeout=30):
        self.calls.append(list(args))
        if args[0] == "stop":
            self.active = "inactive"
        if args[0] in ("start", "restart"):
            self.invocation += 1
            self.active = "activating" if os.path.lexists(self.path) else "active"
        return True

    def query(self, args, timeout=5):
        if "InvocationID" in args:
            if self.crash_loop:
                self.invocation += 1
            out = str(self.invocation)
        elif "Environment" in args:
            out = "DRLINK_MCP_PORT=6103 DRLINK_MCP_CONTROL_SOCKET=%s" % self.path
        elif "LoadState" in args:
            out = "loaded"
        else:
            out = "enabled" if args[0] == "is-enabled" else self.active
        return mock.Mock(stdout=out + "\n", returncode=0)


class StaleControlSocketTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "mcp-control.sock"
        for patch in (mock.patch.dict(os.environ, {"FRP_INSTALL_TXN_HOOK_SYSTEMCTL": "/fake/systemctl"}),
                      mock.patch.object(txn, "CONTROL_SOCKET_DIRS", (self.tmp.name,)),
                      mock.patch.object(txn, "SETTLE_SECONDS", 0),
                      mock.patch.object(txn, "BRIDGE_START_SECONDS", 0)):
            patch.start()
            self.addCleanup(patch.stop)

    def restore(self, fake):
        meta = {"services": {"skipped": False, "units": [dict(ACTIVE)]}}
        with mock.patch.object(txn, "_systemctl", side_effect=fake.run), \
             mock.patch.object(txn, "_run_systemctl_query", side_effect=fake.query):
            return txn.apply_service_states(meta), txn.verify_service_states(meta)

    def listener(self):
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(self.path))
        server.listen(1)
        return server

    def test_socket_left_by_a_killed_process_is_removed_after_the_stop(self):
        self.listener().close()
        self.assertTrue(self.path.is_socket())
        fake = FakeSystemd(self.path)
        self.assertEqual(self.restore(fake), (True, True))
        self.assertFalse(os.path.lexists(self.path))
        order = [c[0] for c in fake.calls if c[-1] == BRIDGE]
        self.assertLess(order.index("stop"), order.index("start"))

    def test_socket_with_a_listener_is_never_removed(self):
        server = self.listener()
        self.addCleanup(server.close)
        self.assertEqual(self.restore(FakeSystemd(self.path))[0], False)
        self.assertTrue(self.path.is_socket())

    def test_other_file_types_and_locations_are_left_alone(self):
        self.path.write_text("not a socket", encoding="utf-8")
        self.assertEqual(self.restore(FakeSystemd(self.path))[0], False)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "not a socket")
        self.path.unlink()
        self.listener().close()
        with mock.patch.object(txn, "CONTROL_SOCKET_DIRS", ("/run/drlink",)):
            self.assertEqual(self.restore(FakeSystemd(self.path))[0], False)
        self.assertTrue(self.path.is_socket())

    def test_service_that_keeps_restarting_is_not_reported_as_restored(self):
        fake = FakeSystemd(self.path, crash_loop=True)
        self.assertEqual(self.restore(fake), (False, False))
        self.assertEqual(sum(c == ["start", BRIDGE] for c in fake.calls), txn.BRIDGE_ATTEMPTS)

    def test_an_older_bridge_that_was_too_slow_is_started_again(self):
        """It opens a large control DB while the other services do, gives up after 5 s and leaves its socket."""
        fake = FakeSystemd(self.path)
        original, starts = fake.run, []

        def run(args, timeout=30):
            original(args, timeout)
            if args == ["start", BRIDGE]:
                starts.append(os.path.lexists(self.path))
                if len(starts) < 3:
                    self.listener().close()
                    fake.active = "failed"
            return True
        fake.run = run
        self.assertEqual(self.restore(fake), (True, True))
        self.assertEqual(starts, [False] * 3, "each start needs a free path")

    def test_the_bridge_stops_before_the_reload_and_starts_after_the_other_services(self):
        fake = FakeSystemd(self.path)
        meta = {"services": {"skipped": False, "units": [
            dict(ACTIVE), dict(ACTIVE, unit="drlink-allocator.service")]}}
        with mock.patch.object(txn, "_systemctl", side_effect=fake.run), \
             mock.patch.object(txn, "_run_systemctl_query", side_effect=fake.query):
            self.assertTrue(txn.apply_service_states(meta))
        calls = [" ".join(c) for c in fake.calls]
        self.assertLess(calls.index("stop " + BRIDGE), calls.index("daemon-reload"))
        self.assertLess(calls.index("restart drlink-allocator.service"), calls.index("start " + BRIDGE))


if __name__ == "__main__":
    unittest.main(verbosity=2)
