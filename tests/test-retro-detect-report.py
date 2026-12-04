#!/usr/bin/env python3
"""Retro-detection diagnostics retain assertion context from both streams."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("retro_detect", ROOT / "tools" / "retro_detect.py")
retro_detect = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(retro_detect)


class RetroDetectionReportTests(unittest.TestCase):
    def test_failure_output_preserves_stderr_and_stdout(self):
        self.assertEqual(retro_detect.failure_output("setup warning\n", "ASSERT: expected state\n"),
                         "setup warning\nASSERT: expected state\n")

    def test_failure_output_strips_terminal_color(self):
        self.assertEqual(retro_detect.failure_output("\x1b[31merror\x1b[0m\n", ""), "error\n")

    def test_diagnostic_tail_keeps_assertion_before_later_output(self):
        lines = ["ASSERT: rollback left an unexpected file"] + ["routine output"] * 8
        result = {"ok": False, "kind": "FAILED", "test": "fixture.py",
                  "output": "\n".join(lines), "returncode": 1}
        report = retro_detect.tail(result)
        self.assertIn("ASSERT: rollback left an unexpected file", report)


if __name__ == "__main__":
    unittest.main()
