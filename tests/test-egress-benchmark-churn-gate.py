from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("egress_benchmark_worker_gate", ROOT / "tests/run-egress-benchmark-worker.py")
worker = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(worker)


class EgressBenchmarkChurnGateTests(unittest.TestCase):
    def test_all_rejected_churn_fails_and_healthy_churn_passes(self):
        common = (0.0, [1.0, 2.0], 0, 0, True)
        self.assertTrue(worker.benchmark_passes(*common, 10, 10, 0))
        self.assertFalse(worker.benchmark_passes(*common, 10, 0, 10))
        self.assertFalse(worker.benchmark_passes(*common, 10, 95, 5))
        self.assertTrue(worker.benchmark_passes(*common, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
