#!/usr/bin/env python3
"""Focused operator workflow regressions (F10, enrollment TTL)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, rel: str):
    path = ROOT / rel
    spec = importlib.util.spec_from_loader(
        name, loader=importlib.machinery.SourceFileLoader(name, str(path))
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


GRAMMAR = load_module("frp_ctl_grammar", "lib/frp_ctl_grammar.py")
CREATE = load_module("frp_create_client", "tools/frp-create-client")


class GrammarEmptyDescriptionTests(unittest.TestCase):
    def test_f10_empty_description_token_tokenize_and_match(self):
        line = 'set managed-host-group edge description ""'
        tokens = GRAMMAR.tokenize(line)
        self.assertEqual(tokens, ["set", "managed-host-group", "edge", "description", ""])

        result = GRAMMAR.match(tokens, "server")
        self.assertEqual(result.get("status"), "ok")
        self.assertEqual(result.get("action"), "set_group")
        self.assertEqual(result.get("group"), "edge")
        self.assertEqual(result.get("property"), "description")
        self.assertEqual(result.get("value"), "")


class EnrollmentTtlWorkflowTests(unittest.TestCase):
    def test_enrollment_ttl_parses_4h(self):
        self.assertEqual(CREATE.parse_enrollment_ttl("4h"), 4 * 3600)


if __name__ == "__main__":
    unittest.main()
