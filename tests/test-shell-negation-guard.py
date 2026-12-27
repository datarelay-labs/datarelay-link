#!/usr/bin/env python3
"""A bare `! command` never stops a `set -e` script, so as a check it cannot fail (CA-242).

Every such statement in tests/**/*.sh must say what happens when the command
succeeds: `! command || fail "..."`, or `if command; then fail ...; fi`.
Allowed without it: the last statement of a function or a subshell, whose
status the caller sees.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUOTED = re.compile(r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"", re.S)
TEST = re.compile(r"\[\[ .*? \]\]")
HEREDOC = re.compile(r"(?<!<)<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z_0-9]*)\2")
CONDITION = re.compile(r"(?:^|[;{(]|\b(?:then|do|else)\b)\s*(?:if|elif|while|until)\s[^;]*$")
NEGATION = re.compile(r"(?:^|&&|\|\||[;{]|\b(?:then|do|else)\b)\s*!\s")


def statements(text):
    """(line number, logical line without quoted text) of every shell line outside here-documents."""
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        first, joined, pending = index, "", []
        while index < len(lines):
            line = lines[index]
            index += 1
            if not joined and line.lstrip().startswith("#"):
                break
            pending += [(m.group(3), m.group(1)) for m in HEREDOC.finditer(line)]
            joined += line
            if joined.endswith("\\"):
                joined = joined[:-1] + " "
            elif not re.search(r"(?:&&|\|\|?)\s*$", joined):
                break
        for word, dash in pending:
            while index < len(lines) and (lines[index].lstrip("\t") if dash else lines[index]) != word:
                index += 1
            index += 1
        yield first + 1, re.sub(r"\s#.*", "", TEST.sub("T", QUOTED.sub("Q", joined))).strip()


def unchecked(text):
    found = []
    rows = [row for row in statements(text) if row[1]]
    for position, (number, line) in enumerate(rows):
        following = rows[position + 1][1] if position + 1 < len(rows) else ""
        for match in NEGATION.finditer(line):
            if CONDITION.search(line[:match.end()].rstrip("! \t")):
                continue
            rest = re.split(r";", line[match.end():], 1)
            handler = re.search(r"\|\|\s*(\S+)", rest[0])
            if handler:
                if handler.group(1) in ("true", ":"):
                    found.append(number)
                continue
            after = rest[1].strip() if len(rest) > 1 else following
            if not re.match(r"[})]", after):
                found.append(number)
    return found


class NegationGuard(unittest.TestCase):
    maxDiff = None

    def test_no_test_script_has_an_unchecked_negation(self):
        scripts = sorted((ROOT / "tests").rglob("*.sh"))
        self.assertGreater(len(scripts), 100)
        found = ["%s:%d" % (path.relative_to(ROOT), number)
                 for path in scripts for number in unchecked(path.read_text(encoding="utf-8"))]
        self.assertEqual(found, [], "add `|| fail \"...\"`: under set -e a bare `! command` cannot fail")

    def test_the_pattern_is_found(self):
        for sample in (
            "! grep -q secret out",
            "for f in a b; do\n  ! grep -q secret \"$f\"\ndone",
            "for f in a b; do ! grep -q secret \"$f\"; done",
            "! grep -q 'a || b' out",
            "! grep -q secret out \\\n  || true",
            "! tool create x >/dev/null 2>&1 # refused",
            "grep -q ok out && ! grep -q bad out",
            "cat <<'EOF' >x\n! text\nEOF\n! tool",
            "if a; then ! tool; b; fi",
            "! grep -q a out |\n  grep b",
            "! [[ -e x ]]",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(len(unchecked(sample + "\necho PASS\n")), 1)

    def test_checked_and_unrelated_forms_are_not(self):
        for sample in (
            "! grep -q secret out || fail 'leak'",
            "! grep -q secret out \\\n  || fail 'leak'",
            "! grep -q secret out || { echo FAIL; exit 1; }",
            "if ! tool; then fail; fi",
            "if a && ! tool; then fail; fi",
            "if a &&\n  ! tool; then fail; fi",
            "while ! tool; do sleep 1; done",
            "[[ ! -e x && ! -e y ]] || fail",
            "[[ ! -e x && ! -e y ]]",
            "absent() { ! grep -q \"$1\" out; }",
            "absent() {\n  ! grep -q \"$1\" out\n}",
            "cat <<'EOF'\n! text\nEOF",
            "# ! grep",
            "python3 - <<PY\n! text\nPY",
        ):
            with self.subTest(sample=sample):
                self.assertEqual(unchecked(sample + "\necho PASS\n"), [])


if __name__ == "__main__":
    unittest.main()
