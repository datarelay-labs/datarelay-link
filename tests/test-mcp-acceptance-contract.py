#!/usr/bin/env python3
"""The approved MCP limits are the same in the measurement and in every document, and hide nothing."""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPROVED = {"single": 1000, "initial": 3000, "normal": 2000, "objective": 550}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUN = load("mcp_acceptance_runner", "tests/run-mcp-acceptance.py")


def call(sent=0.0, ms=100.0, error=None):
    return {"sent": sent, "ms": ms, "ok": error is None, "error": error}


class ApprovedNumbersTests(unittest.TestCase):
    def test_the_contract_holds_the_approved_numbers(self):
        contract = json.loads((ROOT / "tests/mcp-performance-acceptance.json").read_text(encoding="utf-8"))
        mixed = contract["mixed_load"]
        self.assertEqual({"single": contract["single_light_command_p95_ms"], "initial": mixed["initial_phase_p95_ms"],
                          "normal": mixed["normal_phase_p95_ms"],
                          "objective": contract["long_term_objective_p95_ms"]}, APPROVED)
        self.assertEqual((mixed["connected_agents"], mixed["concurrent_ai_commands"],
                          mixed["initial_phase_seconds"]), (100, 30, 10))
        self.assertGreaterEqual(contract["minimum_repeated_runs"], 3)
        self.assertEqual(contract["soak_seconds"], 3600)

    def test_every_document_names_the_same_limits(self):
        for path in ("docs/performance/MCP_ACCEPTANCE.md", "docs/DATA_RELAY_ROADMAP.md",
                     "docs/FULL_USER_E2E_SCENARIOS.md"):
            text = " ".join((ROOT / path).read_text(encoding="utf-8").split())
            for words in ("p95 1 s", "p95 2 s", "p95 3 s", "550 ms", "MCP_ACCEPTANCE.md"):
                if path.endswith("MCP_ACCEPTANCE.md") and words.endswith(".md"):
                    continue
                self.assertIn(words, text, path)

    def test_the_older_records_point_to_the_contract_and_keep_their_verdict(self):
        for path in ("docs/performance/LPERF_20261123.md", "docs/performance/CONCURRENT_AI_CALLS_20261224.md",
                     "docs/MCP_BRIDGE_DISPATCH_DESIGN.md", "docs/NRA_FINAL_RUST_SOURCE_AUDIT_20261214.md",
                     "docs/E2E_EXECUTION_PROCEDURE.md", "docs/FULL_USER_E2E_APPLICATION_MATRIX_DRAFT.md",
                     "docs/RELEASE_CHECKLIST.md", "docs/DOCUMENTATION_INDEX.md"):
            self.assertIn("MCP_ACCEPTANCE.md", (ROOT / path).read_text(encoding="utf-8"), path)
        self.assertIn("**Not reached.**",
                      (ROOT / "docs/performance/CONCURRENT_AI_CALLS_20261224.md").read_text(encoding="utf-8"))
        self.assertIn("remain failures", " ".join(
            (ROOT / "docs/performance/LPERF_20261123.md").read_text(encoding="utf-8").split()))

    def test_the_identity_limit_is_the_one_of_the_server(self):
        source = (ROOT / "native/drlink-mcp-server/src/main.rs").read_text(encoding="utf-8")
        self.assertIn("const IDENTITY_LIMIT: u32 = %d;" % RUN.IDENTITY_LIMIT_PER_MINUTE, source)
        for path in ("docs/performance/MCP_ACCEPTANCE.md", "docs/AI_ACCESS_MCP.md"):
            self.assertIn("%d requests a minute" % RUN.IDENTITY_LIMIT_PER_MINUTE,
                          (ROOT / path).read_text(encoding="utf-8"), path)


class NothingIsHiddenTests(unittest.TestCase):
    def test_short_or_under_sampled_soak_and_dirty_source_fail_contract_gate(self):
        phase = {"soak": RUN.summarize([call()] * 20)}
        phase["soak"]["duration_seconds"] = 60
        self.assertEqual(RUN.acceptance_verdicts(phase, tree_clean=True, soak_requested=60,
                                                samples_count=5)["soak_contract"], "FAIL")
        phase["soak"]["duration_seconds"] = 3600
        self.assertEqual(RUN.acceptance_verdicts(phase, tree_clean=True, soak_requested=3600,
                                                samples_count=5)["soak_contract"], "FAIL")
        self.assertEqual(RUN.acceptance_verdicts(phase, tree_clean=False, soak_requested=3600,
                                                samples_count=10)["source_clean"], "FAIL")
        self.assertEqual(RUN.acceptance_verdicts(phase, tree_clean=True, soak_requested=3600,
                                                samples_count=10)["soak_contract"], "PASS")


    def test_a_call_belongs_to_the_phase_in_which_it_was_sent(self):
        slow_start = call(sent=9.9, ms=30000)
        early, late = RUN.split_phases([call(sent=0), slow_start, call(sent=10.0)], 0.0, 10)
        self.assertIn(slow_start, early)
        self.assertEqual([c["sent"] for c in late], [10.0])

    def test_slow_and_failed_calls_stay_in_the_percentiles(self):
        calls = [call(ms=100) for _ in range(90)] + [call(ms=9000, error="TimeoutError") for _ in range(10)]
        row = RUN.summarize(calls)
        self.assertEqual((row["calls"], row["failed"], row["errors"]), (100, 10, {"TimeoutError": 10}))
        self.assertEqual(row["max_ms"], 9000)
        self.assertGreater(row["p95_ms"], 8000)

    def test_one_failed_call_fails_a_fast_phase(self):
        for name in ("single_command", "initial", "normal", "sustained", "same_host", "recovery", "soak"):
            good = RUN.summarize([call()] * 50)
            self.assertEqual(RUN.verdicts({name: good}), {name: "PASS"})
            bad = RUN.summarize([call()] * 49 + [call(error="refused_busy")])
            self.assertEqual(RUN.verdicts({name: bad}), {name: "FAIL"})
            self.assertEqual(RUN.verdicts({name: RUN.summarize([])}), {name: "FAIL"})

    def test_the_limits_are_applied_as_approved(self):
        limits = {"single_command": APPROVED["single"], "initial": APPROVED["initial"], "normal": APPROVED["normal"],
                  "sustained": APPROVED["normal"], "same_host": APPROVED["normal"],
                  "recovery": APPROVED["normal"], "soak": APPROVED["normal"]}
        for name, limit in limits.items():
            self.assertEqual(RUN.verdicts({name: RUN.summarize([call(ms=limit)] * 20)})[name], "PASS")
            self.assertEqual(RUN.verdicts({name: RUN.summarize([call(ms=limit + 1)] * 20)})[name], "FAIL")

    def test_growth_of_a_service_is_seen(self):
        def usage(early, late):
            return {"mcp": {"pss_kib": {"early": early, "late": late, "max": late},
                            "fds": {"early": 50, "late": 50, "max": 60}}}
        self.assertEqual(RUN.grew(usage(100000, 110000)), [])
        self.assertTrue(RUN.grew(usage(100000, 200000)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
