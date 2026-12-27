from __future__ import annotations

import re
import sqlite3
import unittest
from unittest.mock import patch
from pathlib import Path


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


if __name__ == "__main__":
    unittest.main()
