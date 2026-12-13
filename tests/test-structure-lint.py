#!/usr/bin/env python3
"""Structural-violation ratchet: each rule detects its shape, a clean shape passes,
and the repository matches its registered baseline (no new, no stale findings)."""
from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("structure_lint", ROOT / "tools" / "structure_lint.py")
sl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sl)


def scan(src: str, keep_s2: bool = False):
    """Rules found in `src`. S2 (write outside a writer scope) is tested on its own so that the
    S1/S3 shape tests stay about one rule each (rules-v2 covers S2 and S7 in detail)."""
    tree = ast.parse(src)
    s = sl.Scanner("sample.py", sl._writer_names(tree))
    s.visit(tree)
    return [f["rule"] for f in s.found if keep_s2 or f["rule"] != "S2"]


class StructureLintRules(unittest.TestCase):
    def test_s1_set_status_literal(self):
        self.assertEqual(scan("def f(c):\n c.execute(\"UPDATE t SET status = 'X' WHERE id = ?\", (1,))\n"), ["S1"])

    def test_s1_clean(self):
        self.assertEqual(scan("def f(c):\n c.execute('UPDATE t SET note = ? WHERE id = ?', (1, 2))\n"), [])

    def test_s2_module_level_write(self):
        self.assertEqual(scan("c.execute('INSERT INTO t(a) VALUES (1)')\n", keep_s2=True), ["S2"])

    def test_s3_guarded_update_discarded(self):
        src = "def f(c):\n c.execute(\"UPDATE t SET note = 1 WHERE id = ? AND status = 'A'\", (1,))\n"
        self.assertEqual(scan(src), ["S3"])

    def test_s3_rowcount_read_is_clean(self):
        src = ("def f(c):\n cur = c.execute(\"UPDATE t SET note = 1 WHERE id = ? AND status = 'A'\", (1,))\n"
               " return cur.rowcount\n")
        self.assertEqual(scan(src), [])

    def test_s4_manual_batch_mode(self):
        self.assertEqual(scan("def f(p):\n p._batch_mode = True\n"), ["S4"])

    def test_s4_init_default_is_allowed(self):
        self.assertEqual(scan("class C:\n def __init__(self):\n  self._batch_mode = False\n"), [])

    def test_s5_raw_commit_and_rollback(self):
        self.assertEqual(scan("def f(c):\n c.commit()\n c.rollback()\n"), ["S5", "S5"])

    def test_s6_swallowed_broad_except(self):
        self.assertEqual(scan("def f():\n try:\n  g()\n except Exception:\n  pass\n"), ["S6"])

    def test_s6_narrow_swallowed_exception_is_a_finding(self):
        self.assertEqual(scan("def f():\n try:\n  g()\n except ValueError:\n  pass\n"), ["S6"])

    def test_s6_handled_exception_is_clean(self):
        self.assertEqual(scan("def f():\n try:\n  g()\n except ValueError:\n  raise\n"), [])
        self.assertEqual(scan("def f():\n try:\n  g()\n except Exception:\n  log()\n"), [])

    def test_s6_broad_handler_must_not_report_success_after_failure(self):
        src = ("def f():\n try:\n  g()\n except Exception:\n"
               "  log.warning('operation failed')\n  return True\n")
        self.assertEqual(scan(src), ["S6"])

    def test_s6_fail_closed_true_after_debug_is_not_success(self):
        src = ("def allowed():\n try:\n  return check()\n except Exception:\n"
               "  log.debug('check unavailable')\n  return True\n")
        self.assertEqual(scan(src), [])

    def test_keys_are_stable_ordinals(self):
        s = sl.Scanner("x.py")
        s.visit(ast.parse("def f(c):\n c.commit()\n c.commit()\n"))
        self.assertEqual([f["key"] for f in s.found], ["S5:x.py:f:0", "S5:x.py:f:1"])


class StructureLintRepository(unittest.TestCase):
    def test_repository_matches_baseline(self):
        proc = subprocess.run([sys.executable, str(ROOT / "tools" / "structure_lint.py"), "--check"],
                              capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_baseline_entries_carry_location_and_cause_when_present(self):
        base = sl.load_baseline()
        for key, e in base["entries"].items():
            self.assertTrue(e["line"] > 0 and e["cause"] and e["detail"] and e["step"], key)


if __name__ == "__main__":
    unittest.main()
