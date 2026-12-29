#!/usr/bin/env python3
"""Retro-detection diagnostics retain assertion context from both streams."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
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
        if "ASSERT: rollback left an unexpected file" not in report:
            self.fail("RETRO_ASSERT: diagnostic tail lost the invariant failure before routine output")

    def test_unrelated_assertion_does_not_prove_expected_invariant(self):
        result = {"ok": False, "kind": "FAILED", "output": "AssertionError: unrelated setup", "returncode": 1}
        self.assertEqual(retro_detect.classify_failure(result, "ASSERT: wrong authorization"),
                         "UNEXPECTED_FAILURE")

    def test_only_invariant_marker_is_credited(self):
        result = {"ok": False, "kind": "FAILED", "output": "ASSERT: stale group reference accepted", "returncode": 1}
        self.assertEqual(retro_detect.classify_failure(result, "ASSERT: stale group reference accepted"),
                         "INVARIANT")
        self.assertEqual(retro_detect.classify_failure(result, None), "UNEXPECTED_FAILURE")

    def test_every_expected_failure_is_required(self):
        expect = "FAIL: Example.test_one|FAIL: Example.test_two"
        result = {"kind": "FAILED", "output": "FAIL: test_one (Example)\nFAIL: test_two (Example)"}
        self.assertEqual(retro_detect.classify_failure(result, expect), "INVARIANT")
        result["output"] = "FAIL: test_one (Example)"
        self.assertEqual(retro_detect.classify_failure(result, expect), "UNEXPECTED_FAILURE")
        # An error is no assertion, and the output of a tool that is missing says nothing about the invariant.
        result["output"] = "FAIL: test_one (Example)\nERROR: test_two (Example)"
        self.assertEqual(retro_detect.classify_failure(result, expect), "UNEXPECTED_FAILURE")
        result["output"] = "sh: helper: command not found\nFAIL: test_one (Example)\nFAIL: test_two (Example)"
        self.assertEqual(retro_detect.classify_failure(result, expect), "INVARIANT")

    def test_a_failure_is_known_by_its_class_and_by_its_reason(self):
        expect = "FAIL: Example.test_one"
        line = "=" * 70 + "\nFAIL: test_one (%s)\n" + "-" * 70 + "\nTraceback (most recent call last):\n  File \"x\", line 1\n    run('/no/such')\nAssertionError: %s\n\n"
        for name, reason, result in (("__main__.Example.test_one", "1 != 2", "INVARIANT"), ("__main__.Example", "1 != 2", "INVARIANT"),
                                     ("__main__.Other.test_one", "1 != 2", "UNEXPECTED_FAILURE"), ("__main__.BigExample.test_one", "1 != 2", "UNEXPECTED_FAILURE"),
                                     ("__main__.Example.test_one", "127 != 0 : sh: tool: command not found", "VERIFIER_UNUSABLE")):
            with self.subTest(name=name, reason=reason):
                found = {"kind": "FAILED", "output": line % (name, reason)}
                self.assertEqual(retro_detect.classify_failure(found, expect), result)

    def test_the_output_of_every_failed_verifier_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("one", "two"):
                Path(tmp, name + ".sh").write_text("echo 'FAIL: test_%s (Example)'; exit 1\n" % name)
            result = retro_detect.run_tests(Path(tmp), ["one.sh", "two.sh"], 60)
        self.assertEqual(retro_detect.classify_failure(result, "FAIL: Example.test_one|FAIL: Example.test_two"), "INVARIANT")

    def test_manifest_rejects_an_expectation_that_one_failure_satisfies(self):
        path = "tests/test-retro-detect-report.py"
        defect = {"id": "LOCAL", "fix": retro_detect.git("rev-parse", "HEAD").strip(), "class": "C3", "tests": [path],
                  "selectors": {path: ["RetroDetectionReportTests.test_only_invariant_marker_is_credited"]}}
        for expect, said in (("FAIL: test_a|FAIL: test_b", "written as FAIL: Class.test"),
                             ("FAIL: RetroDetectionReportTests.test_gone", "is not a selected verifier")):
            with self.subTest(expect=expect):
                problems = retro_detect.verify_manifest([dict(defect, expect=expect)])
                self.assertTrue(any(said in problem for problem in problems), problems)

    def test_unusable_verifier_failure_is_never_credited_by_matching_expectation(self):
        result = {"ok": False, "kind": "FAILED",
                  "output": "ImportError: expected state could not be checked", "returncode": 1}
        self.assertEqual(retro_detect.classify_failure(result, "expected state"), "VERIFIER_UNUSABLE")

    def test_committed_manifest_selectors_exist(self):
        defects = json.loads((ROOT / ".engineering" / "retro-detection.json").read_text())["defects"]
        self.assertEqual(retro_detect.verify_manifest(defects), [])

    def test_manifest_rejects_removed_or_renamed_selector_locally(self):
        path = "tests/test-retro-detect-report.py"
        fix = retro_detect.git("rev-parse", "HEAD").strip()
        defects = [{
            "id": "LOCAL-SELECTOR-GUARD", "fix": fix, "class": "C3",
            "tests": [path], "selectors": {path: ["RetroDetectionReportTests.test_renamed_away"]},
            "expect": "FAIL: invariant-specific marker",
        }]
        problems = retro_detect.verify_manifest(defects)
        self.assertTrue(any("selected verifier" in problem and "missing at HEAD" in problem
                            for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
