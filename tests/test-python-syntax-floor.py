#!/usr/bin/env python3
"""Shipped Python must parse on the oldest supported interpreter (3.7).

Amazon Linux 2 (python 3.7) is the oldest supported native interpreter.
A 3.8+ construct such as the walrus operator in lib/ only fails on that
interpreter, so this guards it on every host by parsing with feature_version=(3, 7).
From Python 3.12 on the parser applies that version no longer to what stands inside an
f-string, so those rules are checked here on the tokens. Python inside the shipped shell
scripts is checked the same way.
It checks syntax only; stdlib APIs newer than 3.7 need real-host qualification
on Amazon Linux 2.
"""
import ast
import io
import re
import subprocess
import sys
import tokenize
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


def shell_python_programs():
    """(name, text) of every Python program in a shipped shell script."""
    out = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True)
    for rel in out.splitlines():
        path = ROOT / rel
        if rel.startswith(("tests/", "dist/", "third_party/")) or not path.is_file():
            continue
        with path.open("rb") as handle:
            first = handle.readline(200)
        if not (rel.endswith(".sh") or first.startswith(b"#!") and b"sh" in first and b"python" not in first):
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"<<'(PY\w*)'[^\n]*\n(.*?)^\1$", text, re.S | re.M):
            yield "%s:%d" % (rel, text.count("\n", 0, match.start()) + 1), match.group(2)
        for match in re.finditer(r"python3 (?:-I )?-c '([^']+)'", text):
            yield "%s:%d" % (rel, text.count("\n", 0, match.start()) + 1), match.group(1)


def fstring_errors(text):
    """What 3.7 refuses inside an f-string and a newer parser lets pass."""
    if not hasattr(tokenize, "FSTRING_START"):
        return []  # before 3.12 the parser itself refuses these
    errors, open_quotes, previous = [], [], None
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        kind, value = token.type, token.string
        if kind == tokenize.FSTRING_END:
            open_quotes.pop()
        own_text = kind in (tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END)
        for quote in open_quotes[:-1] if kind == tokenize.FSTRING_MIDDLE else open_quotes:
            if quote in value:
                errors.append((token.start[0], "f-string: the same quotes inside an expression"))
            if "\\" in value or token.start[0] > previous.end[0] and previous.type not in (tokenize.NL, tokenize.COMMENT):
                errors.append((token.start[0], "f-string: a backslash inside an expression"))
            if kind == tokenize.COMMENT or kind == tokenize.NL and len(quote) == 1:
                errors.append((token.start[0], "f-string: a comment or line end inside an expression"))
        if (open_quotes and not own_text and previous.string == "=" and previous.type == tokenize.OP
                and value in ("}", "!", ":")):
            errors.append((token.start[0], "f-string: '=' after an expression needs 3.8"))
        if kind == tokenize.FSTRING_START:
            open_quotes.append(value.lstrip("rRfF"))
        previous = token
    return errors


def source_errors(name, text):
    try:
        ast.parse(text, name, feature_version=FLOOR)
    except SyntaxError as exc:
        return ["%s:%s %s" % (name, exc.lineno, exc.msg)]
    return ["%s:%s %s" % (name, line, message) for line, message in fstring_errors(text)]


def parse_errors(sources):
    errors = []
    for rel in sources:
        errors += source_errors(rel, (ROOT / rel).read_text(encoding="utf-8"))
    return errors


class PythonSyntaxFloor(unittest.TestCase):
    def test_floor_detects_walrus(self):
        self.assertTrue(source_errors("<probe>", "x = [y for v in z if (y := v)]"))

    def test_floor_detects_newer_fstrings(self):
        for text in ("f'{a['b']}'", "f'{a=}'", "f'{a = !r}'", "f'{\"\\n\".join(a)}'", "f'{f'{a}'}'",
                     "f'{a[\n0]}'", "f'''{a # x\n}'''", "f'''{a + \\\n b}'''", "f'{f\"{a['b']}\"}'"):
            with self.subTest(text=text):
                self.assertTrue(source_errors("<probe>", text))
        for text in ("f'{a[\"b\"]}\\n'", "f'{f(x=1)}'", "f'{a == 1}'", "f'''{a['b']}'''", "f'{a:>{b}}'",
                     "f'{{a=}}'", "f'{f\"{a}\"}'", "f'''{a[\n0]}\n'''", "f'{a!r:>4}' f\"{b}'\"", "x = f'{a}' + \\\n b"):
            with self.subTest(text=text):
                self.assertEqual(source_errors("<probe>", text), [])

    def test_shipped_files_parse_on_floor(self):
        files = sorted(shipped_python_files())
        self.assertGreater(len(files), 50, "file discovery returned too few files")
        self.assertEqual([], parse_errors(files))

    def test_python_in_shipped_shell_scripts_parses_on_floor(self):
        programs = list(shell_python_programs())
        self.assertGreater(len(programs), 200, "too few programs found in the shell scripts")
        self.assertEqual([], [error for name, text in programs for error in source_errors(name, text)])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "-v"])
