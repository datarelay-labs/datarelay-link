#!/usr/bin/env python3
"""The structure lint must see the defect shapes it claims to see (not only pass on clean code)."""
from __future__ import annotations

import ast
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("structure_lint", ROOT / "tools" / "structure_lint.py")
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)


def findings(source: str, rel: str = "lib/example.py") -> dict[str, int]:
    tree = ast.parse(source)
    s = lint.Scanner(rel, lint._writer_names(tree))
    s.visit(tree)
    out: dict[str, int] = {}
    for f in s.found:
        out[f["rule"]] = out.get(f["rule"], 0) + 1
    return out


class StructureLintDetects(unittest.TestCase):
    def test_s2_write_outside_writer_scope(self):
        self.assertEqual(findings('def f(db):\n    db.execute("UPDATE clients SET name = ?", (1,))\n').get("S2"), 1)

    def test_s2_dynamic_sql_is_not_invisible(self):
        src = 'def f(db, col):\n    db.execute(f"UPDATE clients SET {col} = ?", (1,))\n'
        self.assertEqual(findings(src).get("S2"), 1)
        src = 'def f(db, col):\n    db.execute("UPDATE clients SET " + col + " = ?", (1,))\n'
        self.assertEqual(findings(src).get("S2"), 1)
        src = 'def f(db):\n    db.executescript("DELETE FROM clients;")\n'
        self.assertEqual(findings(src).get("S2"), 1)

    def test_s2_allows_writer_scopes(self):
        batch = 'def f(plane):\n    with plane.batch():\n        plane.conn.execute("UPDATE clients SET name = ?", (1,))\n'
        self.assertIsNone(findings(batch).get("S2"))
        mutate = ('def f(plane):\n    def write():\n        plane.conn.execute("DELETE FROM clients")\n'
                  '    plane._mutate("x", "y", write)\n')
        self.assertIsNone(findings(mutate).get("S2"))
        owner = 'def f(db):\n    db.execute("UPDATE clients SET name = ?", (1,))\n'
        self.assertIsNone(findings(owner, "lib/drlink_control_plane.py").get("S2"))

    def test_s7_unread_write_result(self):
        src = 'def f(db):\n    cur = db.execute("UPDATE t SET a = 1 WHERE id = ?", (1,))\n    return 1\n'
        self.assertEqual(findings(src).get("S7"), 1)
        used = ('def f(db):\n    cur = db.execute("UPDATE t SET a = 1 WHERE id = ?", (1,))\n'
                '    return cur.rowcount\n')
        self.assertIsNone(findings(used).get("S7"))

    def test_s3_guarded_update_with_discarded_result(self):
        src = 'def f(db):\n    db.execute("UPDATE t SET a = 1 WHERE id = ? AND status = ?", (1, "x"))\n'
        self.assertEqual(findings(src).get("S3"), 1)

    def test_s5_sql_transaction_boundary_outside_owner(self):
        src = ('def f(db):\n    db.execute("COMMIT")\n'
               '    db.execute("ROLLBACK")\n    db.execute("ROLLBACK TO SAVEPOINT nested")\n')
        self.assertEqual(findings(src).get("S5"), 2)

    def test_s5_sql_boundary_in_a_named_owner(self):
        src = 'def apply_change_plan(db):\n    db.execute("COMMIT")\n'
        self.assertIsNone(findings(src, "lib/drlink_configuration_bundle.py").get("S5"))

    def test_s1_status_set_outside_transition(self):
        self.assertEqual(findings('def f(db):\n    db.execute("UPDATE r SET status = ?", ("DONE",))\n').get("S1"), 1)

    def test_s1_status_after_other_set_assignments_is_detected(self):
        src = 'def f(db):\n    db.execute("UPDATE r SET updated_at = ?, status = ? WHERE id = ?", (1, 2, 3))\n'
        self.assertEqual(findings(src).get("S1"), 1)

    def test_s1_status_inside_case_expression_does_not_match_a_column_name(self):
        src = 'def f(db):\n    db.execute("UPDATE r SET note = CASE WHEN x = ? THEN status ELSE note END WHERE id = ?", (1, 2))\n'
        self.assertIsNone(findings(src).get("S1"))

    def test_s6_swallowed_failure(self):
        src = 'def f():\n    try:\n        x()\n    except Exception:\n        pass\n'
        self.assertEqual(findings(src).get("S6"), 1)

    def test_s6_detects_narrow_exception_swallowed_by_noop(self):
        src = ('def f():\n    try:\n        x()\n'
               '    except (OSError, ValueError):\n        continue\n')
        self.assertEqual(findings(src).get("S6"), 1)

    def test_s6_detects_warning_then_affirmative_success(self):
        src = ('def f():\n    try:\n        x()\n'
               '    except Exception as exc:\n'
               '        log.warning("operation failed: %s", exc)\n'
               '        return True\n')
        self.assertEqual(findings(src).get("S6"), 1)

    def test_s6_sees_noop_branches_inside_control_flow(self):
        src = ('def f():\n    for item in items:\n        try:\n            x()\n'
               '        except Exception:\n            if retryable():\n                continue\n')
        self.assertEqual(findings(src).get("S6"), 1)
        src = ('def f():\n    for item in items:\n        try:\n            x()\n'
               '        except (ValueError, Exception):\n            continue\n')
        self.assertEqual(findings(src).get("S6"), 1)
        src = ('def f():\n    for item in items:\n        try:\n            x()\n'
               '        except Exception:\n            match item:\n'
               '                case _:\n                    continue\n')
        self.assertEqual(findings(src).get("S6"), 1)
        src = ('def f():\n    for item in items:\n        try:\n            x()\n'
               '        except Exception:\n            if retryable():\n                pass\n'
               '            else:\n                continue\n')
        self.assertEqual(findings(src).get("S6"), 1)

    def test_s6_does_not_flag_control_flow_that_reports_or_raises(self):
        src = ('def f():\n    try:\n        x()\n    except Exception as exc:\n'
               '        if retryable():\n            raise\n        else:\n            log(exc)\n')
        self.assertIsNone(findings(src).get("S6"))


class ClosureNeedsBehaviouralEvidence(unittest.TestCase):
    def test_python_discovery_fails_closed_when_script_is_unreadable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / "tools"
            tools.mkdir()
            target = tools / "entrypoint"
            target.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            original = Path.read_text

            def read_text(path, *args, **kwargs):
                if path == target:
                    raise PermissionError("fixture denied")
                return original(path, *args, **kwargs)

            with mock.patch.object(lint, "ROOT", root), mock.patch.object(Path, "read_text", read_text):
                with self.assertRaisesRegex(SystemExit, r"cannot inspect tools/entrypoint: fixture denied"):
                    lint._python_files()

    def test_closed_rule_without_evidence_fails(self):
        problems = lint._closure_problems({"closed_rules": ["S4"], "closure_evidence": {}}, {})
        self.assertTrue(problems and "S4" in problems[0], problems)

    def test_closed_rule_with_unknown_evidence_id_fails(self):
        problems = lint._closure_problems({"closed_rules": ["S4"], "closure_evidence": {"S4": ["NOPE-1"]}}, {})
        self.assertTrue(any("NOPE-1" in p for p in problems), problems)

    def test_committed_baseline_closure_is_backed_by_retro_detection(self):
        base = json.loads((ROOT / ".engineering" / "structure-baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(lint._closure_problems(base, {}), [])


if __name__ == "__main__":
    unittest.main()
