#!/usr/bin/env python3
"""OBS-013: enrollment help must say which STATE values are "active".

`show enrollments` prints STATE as pending/bound/completed/expired/revoked while the
lifecycle help only said "Active enrollment". The terminal side already lists its
states, so the active side must list `pending` and `bound` too.
"""
from __future__ import annotations

import ast
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_enrollment_lifecycle as lifecycle

HEADING = "Active enrollment (pending or bound)"


def _function_source(path: Path, name: str) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(path.read_text(encoding="utf-8"), node)
    raise AssertionError("function not found: %s" % name)


class EnrollmentActiveStateWording(unittest.TestCase):
    def test_help_wording_matches_state_values(self):
        self.assertEqual(set(lifecycle.ACTIVE_STATES), {"pending", "bound"})

    def test_catalog_details_name_the_active_states(self):
        data = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
        text = json.dumps(data)
        self.assertNotIn("Active enrollment:", text)
        self.assertEqual(text.count(HEADING), 2)

    def test_create_client_hints_name_the_active_states(self):
        env = {"os": __import__("os")}
        exec(_function_source(ROOT / "tools/frp-create-client", "_enrollment_track_hints"), env)
        hint = env["_enrollment_track_hints"]("ENR-1")
        lines = hint if isinstance(hint, list) else str(hint).splitlines()
        joined = "\n".join(lines)
        self.assertIn(HEADING + ":", joined)
        self.assertNotIn("Active enrollment:", joined)

    def test_enrollments_tool_prints_the_active_states(self):
        source = (ROOT / "tools/frp-enrollments").read_text(encoding="utf-8")
        self.assertIn("print('%s:')" % HEADING, source)
        self.assertNotIn("print('Active enrollment:')", source)


if __name__ == "__main__":
    unittest.main()
