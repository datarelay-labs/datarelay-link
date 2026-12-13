#!/usr/bin/env python3
"""Shipped Python must parse on the oldest supported interpreter (3.7).

Amazon Linux 2 (python 3.7) is the oldest supported native interpreter.
A 3.8+ construct such as the walrus operator in lib/ only fails on that
interpreter, so this guards it on every host by parsing with feature_version=(3, 7).
It checks syntax only; stdlib APIs newer than 3.7 need real-host qualification
on Amazon Linux 2.
"""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FLOOR = (3, 7)


def shipped_python_files():
    out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True)
    for rel in out.splitlines():
        if rel.startswith("tests/"):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        if rel.endswith(".py"):
            yield rel
            continue
        try:
            with path.open("rb") as handle:
                first = handle.readline(200)
        except OSError:
            continue
        if first.startswith(b"#!") and b"python" in first:
            yield rel


def parse_errors(sources):
    errors = []
    for rel in sources:
        text = (ROOT / rel).read_text(encoding="utf-8")
        try:
            ast.parse(text, rel, feature_version=FLOOR)
        except SyntaxError as exc:
            errors.append("%s:%s %s" % (rel, exc.lineno, exc.msg))
    return errors


class PythonSyntaxFloor(unittest.TestCase):
    def test_floor_detects_walrus(self):
        self.assertTrue(parse_errors_for_text("x = [y for v in z if (y := v)]"))

    def test_shipped_files_parse_on_floor(self):
        files = sorted(shipped_python_files())
        self.assertGreater(len(files), 50, "file discovery returned too few files")
        self.assertEqual([], parse_errors(files))


def parse_errors_for_text(text):
    try:
        ast.parse(text, "<probe>", feature_version=FLOOR)
    except SyntaxError as exc:
        return [exc.msg]
    return []


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v"])
