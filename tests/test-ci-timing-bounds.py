#!/usr/bin/env python3
"""Timing bounds that CI exposed as too tight (N-005 follow-up).

Both limits below failed intermittently on loaded GitHub runners while passing
in ~3 s locally, so they are pinned here to stop them from being tightened again:

* Surviving signed-management AgentLoop fixtures use non-held claims (8 s)
  and signed completion requests (15 s). Their teardown must allow at least
  the longer request bound. The retired Python public MCP fixtures are not
  the active test surface.
* the headless Chromium run in the HSI isolation test needs head-room well
  above its 8 s virtual-time budget on a slow runner.
"""
import ast
import re
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SIGNED_REQUEST_BOUND = 15.0
AGENT_FIXTURES = ("test-v24-ai-job-safety.py", "test-v24-real-managed-host-executor.py")
CHROMIUM_MIN_TIMEOUT = 90


def agent_teardown_joins(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found = []
    for teardown in ast.walk(tree):
        if not isinstance(teardown, ast.FunctionDef) or teardown.name != "tearDown":
            continue
        for loop in ast.walk(teardown):
            if (not isinstance(loop, ast.For) or not isinstance(loop.iter, ast.Attribute)
                    or loop.iter.attr != "_threads" or not isinstance(loop.iter.value, ast.Name)
                    or loop.iter.value.id != "self"):
                continue
            for node in ast.walk(loop):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if (node.func.attr == "join" and isinstance(node.func.value, ast.Name)
                        and isinstance(loop.target, ast.Name) and node.func.value.id == loop.target.id):
                    timeout = next((kw.value for kw in node.keywords if kw.arg == "timeout"), None)
                    found.append((node.lineno, timeout.value if isinstance(timeout, ast.Constant) else None))
    return found


class CiTimingBounds(unittest.TestCase):
    def test_detector_flags_a_short_override(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "fixture.py"
            tmp.write_text("def tearDown(self):\n    for thread in self._threads:\n        thread.join(timeout=5.0)\n", encoding="utf-8")
            self.assertEqual(agent_teardown_joins(tmp), [(3, 5.0)])

    def test_agent_worker_join_is_not_shorter_than_request_bound(self):
        for name in AGENT_FIXTURES:
            joins = agent_teardown_joins(TESTS / name)
            self.assertTrue(joins, "no signed AgentLoop teardown joins found: " + name)
            for line, value in joins:
                self.assertIsInstance(value, (int, float), "%s:%d missing explicit join timeout" % (name, line))
                self.assertGreaterEqual(
                    value, SIGNED_REQUEST_BOUND,
                    "%s:%d joins AgentLoop workers for %.1fs, below the %.0fs signed request bound"
                    % (name, line, value, SIGNED_REQUEST_BOUND),
                )

    def test_chromium_run_has_runner_headroom(self):
        text = (TESTS / "test-hsi-browser-isolation.py").read_text(encoding="utf-8")
        values = [int(v) for v in re.findall(r"\btimeout=(\d+)\b", text)]
        self.assertIn("--dump-dom", text)
        self.assertTrue(values, "no explicit chromium timeout found")
        self.assertGreaterEqual(max(values), CHROMIUM_MIN_TIMEOUT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
