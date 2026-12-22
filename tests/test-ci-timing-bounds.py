#!/usr/bin/env python3
"""Timing bounds that CI exposed as too tight (N-005 follow-up).

Both limits below failed intermittently on loaded GitHub runners while passing
in ~3 s locally, so they are pinned here to stop them from being tightened again:

* ``stop_endpoint_workers`` documents that an in-flight AgentLoop request can
  take up to urllib's 10 s timeout; a caller must not join for less than that.
* the headless Chromium run in the HSI isolation test needs head-room well
  above its 8 s virtual-time budget on a slow runner.
"""
import ast
import re
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
URLLIB_BOUND = 10.0
CHROMIUM_MIN_TIMEOUT = 90


def join_timeout_overrides(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", getattr(node.func, "attr", ""))
            if name == "stop_endpoint_workers":
                for kw in node.keywords:
                    if kw.arg == "join_timeout" and isinstance(kw.value, ast.Constant):
                        found.append((node.lineno, float(kw.value.value)))
    return found


class CiTimingBounds(unittest.TestCase):
    def test_detector_flags_a_short_override(self):
        tmp = TESTS / ".ci-timing-probe.tmp"
        try:
            tmp.write_text("stop_endpoint_workers(a, b, join_timeout=5.0)\n", encoding="utf-8")
            self.assertEqual(join_timeout_overrides(tmp), [(1, 5.0)])
        finally:
            tmp.unlink(missing_ok=True)

    def test_agent_worker_join_is_not_shorter_than_request_bound(self):
        for path in sorted(TESTS.glob("test-*.py")):
            if path.name == Path(__file__).name:
                continue
            for line, value in join_timeout_overrides(path):
                self.assertGreaterEqual(
                    value, URLLIB_BOUND,
                    "%s:%d joins AgentLoop workers for %.1fs, below the %.0fs request bound"
                    % (path.name, line, value, URLLIB_BOUND),
                )

    def test_chromium_run_has_runner_headroom(self):
        text = (TESTS / "test-hsi-browser-isolation.py").read_text(encoding="utf-8")
        values = [int(v) for v in re.findall(r"\btimeout=(\d+)\b", text)]
        self.assertIn("--dump-dom", text)
        self.assertTrue(values, "no explicit chromium timeout found")
        self.assertGreaterEqual(max(values), CHROMIUM_MIN_TIMEOUT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
