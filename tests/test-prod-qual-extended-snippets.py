from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests/run-prod-qual-extended.sh"


class FixedTcpPoolSnippetTests(unittest.TestCase):
    def _snippet(self) -> str:
        lines = SCRIPT.read_text(encoding="utf-8").splitlines()
        start = next(i for i, line in enumerate(lines) if 'sudo python3 -" >>"$evidence"' in line)
        end = next(i for i in range(start + 1, len(lines)) if lines[i] == "PY")
        body = "\n".join(lines[start + 1 : end])
        return body.replace("$fixed_rs", "fixed-case").replace("$normal_rs", "normal-case")

    def _run(self, rows):
        class Cursor:
            def fetchall(self):
                return rows

        class Connection:
            def execute(self, _query, _args):
                return Cursor()

        with patch.object(sqlite3, "connect", return_value=Connection()):
            exec(compile(self._snippet(), str(SCRIPT), "exec"), {})

    def test_pool_separation_query_passes_and_rejects_bad_runtime_rows(self):
        self._run([("fixed-case", 24000, "fixed-tcp"), ("normal-case", 24001, "normal")])
        with self.assertRaises(AssertionError):
            self._run([("fixed-case", 24000, "normal"), ("normal-case", 24001, "normal")])


class PerformanceBaselineSnippetTests(unittest.TestCase):
    """The two Python parts of phase_performance_baseline, run on raw samples of a host."""

    def _heredoc(self, marker: str) -> str:
        lines = SCRIPT.read_text(encoding="utf-8").splitlines()
        start = next(i for i, line in enumerate(lines) if marker in line and "<<'PY'" in line)
        end = next(i for i in range(start + 1, len(lines)) if lines[i] == "PY")
        return "\n".join(lines[start + 1 : end])

    def _baseline(self, host: str, ssh: str):
        with tempfile.TemporaryDirectory() as work:
            out = Path(work)
            raw = out / "perf/raw"
            raw.mkdir(parents=True)
            (raw / "client.txt").write_text(host, encoding="utf-8")
            (raw / "ssh-lat.txt").write_text(ssh, encoding="utf-8")
            (out / "resources").mkdir()
            (out / "resources/timeseries.jsonl").write_text(json.dumps(
                {"units": {"drlink-server": {"VmRSS": "1000 kB", "fds": 20, "Threads": "4"}}}) + "\n", encoding="utf-8")
            baseline = out / "perf/baseline.json"
            made = subprocess.run([sys.executable, "-", str(raw), str(baseline), str(out / "resources"), "head", str(ROOT / "VERSION")],
                                  input=self._heredoc('"$tmp" "$baseline_out"'), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(made.returncode, 0, made.stdout)
            checked = subprocess.run([sys.executable, "-", str(baseline), "head", str(out)],
                                     input=self._heredoc('"$baseline_out" "$(pq_head_sha)" "$OUT"'), stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, universal_newlines=True)
            return checked, json.loads(baseline.read_text(encoding="utf-8"))

    HTTP = "%s_HTTP_1K code=%d ttfb=0.05 total=0.10 size=500\n"
    CONNECT = "CONNECT_SAMPLE_MS=12.5\nCONNECT_SAMPLE_MS=13.5\n"
    SSH = "SSH_LAT_1=0.40\nSSH_LAT_2=0.50\n"

    def test_a_healthy_run_passes(self):
        checked, doc = self._baseline(self.HTTP % ("DIRECT", 200) + self.HTTP % ("DRLINK", 200) + self.CONNECT, self.SSH)
        self.assertEqual(checked.returncode, 0, checked.stdout)
        self.assertEqual(doc["remote_access"]["failure_rate"], 0.0)

    def test_direct_requests_are_no_evidence_for_the_proxy(self):
        checked, _doc = self._baseline(self.HTTP % ("DIRECT", 200) * 3 + self.HTTP % ("DRLINK", 403) + self.CONNECT, self.SSH)
        self.assertNotEqual(checked.returncode, 0, checked.stdout)
        self.assertIn("PERF_BASELINE_HTTP_METRICS=FAIL", checked.stdout)

    def test_remote_access_needs_its_own_successful_logins(self):
        good = self.HTTP % ("DRLINK", 200) + self.CONNECT
        for ssh in ("OTHER\n", "SSH_FAIL_1\nSSH_FAIL_2\n", self.SSH + "SSH_FAIL_3\n"):
            with self.subTest(ssh=ssh):
                checked, _doc = self._baseline(good, ssh)
                self.assertNotEqual(checked.returncode, 0, checked.stdout)
                self.assertIn("PERF_BASELINE_REMOTE_ACCESS", checked.stdout)


class NetworkFlapTests(unittest.TestCase):
    def _online(self, host_id: str, shown: str) -> int:
        with tempfile.NamedTemporaryFile("w", suffix=".txt") as shown_file:
            shown_file.write(shown)
            shown_file.flush()
            return subprocess.run(["bash", "-c", 'source "$1"; pq_managed_host_is_online "$2" "$3"', "bash",
                                   str(ROOT / "tests/lib/prod-qual-common.sh"), host_id, shown_file.name]).returncode

    def test_only_this_host_shown_online_counts(self):
        shown = "Managed Host: recovery\nHost ID: %s\nHostname: recovery\nStatus: %s\n"
        self.assertEqual(self._online("a" * 32, shown % ("a" * 32, "ONLINE")), 0)
        self.assertNotEqual(self._online("a" * 32, shown % ("a" * 32, "OFFLINE")), 0)
        self.assertNotEqual(self._online("a" * 32, "ERROR: not found\n"), 0)
        self.assertNotEqual(self._online("a" * 32, shown % ("b" * 32, "ONLINE")), 0)  # another host
        self.assertNotEqual(self._online("", shown % ("a" * 32, "ONLINE")), 0)


if __name__ == "__main__":
    unittest.main()
