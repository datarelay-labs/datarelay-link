#!/usr/bin/env python3
"""Control Plane adapter result-wait fallback tests without a public HTTP server."""
from __future__ import annotations

import sys
import tempfile
import shutil
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_mcp_bridge  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402


HELD_CLIENT = "client-held-claim-xxxxxxxx"


class _SilentSubscription:
    """A subscription whose signal never arrives (lost signals): only the
    bounded fallback wait ends the sleep."""

    def clear(self):
        pass

    def wait(self, timeout):
        time.sleep(timeout)
        return False

    def close(self):
        pass


class _UnusedSubscription:
    """For a feed that is not ready: the caller must poll, never wait."""

    def clear(self):
        pass

    def wait(self, timeout):  # pragma: no cover - must not be used
        raise AssertionError("wait() must not be used when the feed is not ready")

    def close(self):
        pass


class BridgeHeldClaimTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-held-claim-adapter-")
        self.plane = ControlPlane(self.tmp)
        self.bridge = drlink_mcp_bridge.MCPBridge(root=self.tmp, plane=self.plane, auto_agents=False)

    def tearDown(self):
        self.bridge.close()
        self.plane.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_result_wait_still_returns_when_the_change_feed_is_silent(self):
        fallback_waits = []

        class SilentSubscription:
            def clear(self):
                pass

            def wait(self, timeout):
                fallback_waits.append(timeout)
                time.sleep(timeout)
                return False

            def close(self):
                pass

        class Silent:
            """A watcher that is ready but never signals (lost signals)."""

            ready = True

            def subscribe(self, kind, key):
                return SilentSubscription()

        with (
            mock.patch.object(drlink_mcp_bridge, "get_watcher", return_value=Silent()),
            mock.patch.object(
                self.bridge.plane,
                "get_ai_job",
                side_effect=[{"status": "queued"}, {"status": "done"}],
            ),
            mock.patch.object(
                self.bridge.plane,
                "consume_ai_job_result",
                return_value={"result": "ALLOW", "stdout": "fallback"},
            ),
        ):
            result = self.bridge._await_job_result(
                "job-fallback", HELD_CLIENT, "exec", {}, [], 30
            )
        self.assertEqual(result, {"result": "ALLOW", "stdout": "fallback"})
        self.assertTrue(fallback_waits)
        self.assertLessEqual(max(fallback_waits), 1.0)

    def test_result_wait_works_without_a_change_feed(self):
        class NotReady:
            ready = False
            generation = 0

            def wait(self, since, timeout):  # pragma: no cover - must not be used
                raise AssertionError("wait() must not be used when the feed is not ready")

            def subscribe(self, kind, key):
                return _UnusedSubscription()

        with (
            mock.patch.object(drlink_mcp_bridge, "get_watcher", return_value=NotReady()),
            mock.patch.object(self.plane, "get_ai_job", side_effect=[{"status": "queued"}, {"status": "done"}]),
            mock.patch.object(self.plane, "consume_ai_job_result", return_value={"result": "ALLOW", "stdout": "polled"}),
        ):
            result = self.bridge._await_job_result("job-poll", HELD_CLIENT, "exec", {}, [], 30)
        self.assertEqual(result, {"result": "ALLOW", "stdout": "polled"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
