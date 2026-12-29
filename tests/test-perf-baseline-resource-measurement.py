#!/usr/bin/env python3
"""OBS-019 regression: an unmeasured Server resource must never be reported as a measured 0.

Observed in the real-host qualification: ``SERVER_FD_PEAK=0`` was printed and the
baseline evidence recorded ``fd_count: 0`` although no file-descriptor sample had
been read (unreadable ``/proc/<pid>/fd``, ``systemctl show`` returning no MainPID, or an
empty resource time series).  A running Server always holds descriptors, so a peak of 0
means "not measured".  The aggregation must keep that as ``None`` and the validator must
fail the baseline instead of passing it with an invented 0.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests" / "run-prod-qual-extended.sh"
TEXT = HARNESS.read_text(encoding="utf-8")


def aggregation_snippet() -> str:
    start = TEXT.index("peak = {")
    end = TEXT.index("http_failure_rate = ", start)
    return TEXT[start:end]


def aggregate(samples):
    scope = {"samples": samples}
    exec(compile(aggregation_snippet(), "<aggregation>", "exec"), scope)
    return scope["peak"]


def validator_source() -> str:
    needle = "path, expected_head, out_root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])"
    idx = TEXT.index(needle)
    end = TEXT.index("raise SystemExit(0 if ok else 3)", idx)
    return "import json, sys\nfrom pathlib import Path\n" + TEXT[idx : end + len("raise SystemExit(0 if ok else 3)")] + "\n"


def sample(fds=None, rss="1000 kB", threads="4", **extra):
    unit = {"pid": 10, "VmRSS": rss, "Threads": threads}
    if fds is not None:
        unit["fds"] = fds
    unit.update(extra)
    return {"units": {"drlink-server": unit}}


def baseline_doc(head: str, peak: dict) -> dict:
    metrics = {
        "sample_count": 3, "attempt_count": 3, "success_count": 3,
        "failure_count": 0, "failure_rate": 0.0,
        "p50": 1.0, "p95": 2.0, "p99": 3.0,
    }
    egress = dict(metrics, connect_p50=1.0, connect_p95=2.0, connect_p99=3.0)
    egress["http"] = dict(metrics)
    return {
        "schema_version": 1, "timestamp": "2026-01-01T00:00:00Z", "git_head": head,
        "project_version": "2.4.0", "frp_version": "0.72.1",
        "environment": {"hostname": "t", "os": "Linux", "kernel": "x", "cpu": 1, "ram": None},
        "remote_access": dict(metrics, concurrency=None, throughput=None, latency={
            "sample_count": 3, "p50": 1.0, "p95": 2.0, "p99": 3.0}),
        "controlled_egress": egress,
        "fixed_tcp_remote_service": dict(metrics, setup_p50=1.0, setup_p95=2.0, setup_p99=3.0),
        "resources": {"server_peak": peak},
        "raw_evidence_paths": ["perf/raw/sample.txt"],
    }


class AggregationTests(unittest.TestCase):
    def test_no_samples_is_unmeasured_not_zero(self):
        peak = aggregate([])
        self.assertIsNone(peak["fds"])
        self.assertIsNone(peak["rss_kb"])
        self.assertIsNone(peak["threads"])

    def test_samples_without_fd_reading_stay_unmeasured(self):
        peak = aggregate([sample(err="Permission denied"), sample()])
        self.assertIsNone(peak["fds"])
        self.assertEqual(peak["rss_kb"], 1000)

    def test_unreadable_unit_does_not_hide_measured_units(self):
        peak = aggregate([sample(fds=7, rss="2048 kB", threads="9"), sample(), sample(fds=12)])
        self.assertEqual(peak["fds"], 12)
        self.assertEqual(peak["rss_kb"], 2048)
        self.assertEqual(peak["threads"], 9)


class ValidatorTests(unittest.TestCase):
    def run_validator(self, peak):
        head = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "perf" / "raw").mkdir(parents=True)
            (out / "perf" / "raw" / "sample.txt").write_text("x\n", encoding="utf-8")
            doc = out / "perf" / "baseline.json"
            doc.write_text(json.dumps(baseline_doc(head, peak)), encoding="utf-8")
            script = out / "validate.py"
            script.write_text(validator_source(), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(doc), head, str(out)],
                capture_output=True, text=True, timeout=60,
            )
        return proc.returncode, proc.stdout + proc.stderr

    def test_unmeasured_fd_peak_fails_the_baseline(self):
        for peak in ({"rss_kb": 5, "fds": None, "threads": 3}, {"rss_kb": 5, "fds": 0, "threads": 3}):
            rc, out = self.run_validator(peak)
            self.assertNotEqual(rc, 0, out)
            self.assertIn("PERF_BASELINE_SERVER_RESOURCES=FAIL", out)
            self.assertIn("fds", out)
            self.assertNotIn("SERVER_FD_PEAK=0", out)

    def test_measured_resources_pass(self):
        rc, out = self.run_validator({"rss_kb": 5, "fds": 7, "threads": 3})
        self.assertEqual(rc, 0, out)
        self.assertIn("PERF_BASELINE_SERVER_RESOURCES=PASS", out)
        self.assertIn("SERVER_FD_PEAK=7", out)

    def test_unmeasured_peak_is_labelled_not_printed_as_zero(self):
        rc, out = self.run_validator({"rss_kb": None, "fds": None, "threads": None})
        self.assertNotEqual(rc, 0, out)
        self.assertIn("SERVER_FD_PEAK=UNMEASURED", out)
        self.assertIn("SERVER_RSS_PEAK=UNMEASURED", out)
        self.assertIn("SERVER_THREAD_PEAK=UNMEASURED", out)


if __name__ == "__main__":
    unittest.main()
