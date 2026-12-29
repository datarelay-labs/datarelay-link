#!/usr/bin/env python3
"""`set` never edits an existing item through another spelling of its name, and every
example the help prints is a command line, not syntax notation."""
from __future__ import annotations

import io
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog
import drlink_control_cli as cli
from drlink_control_plane import ControlPlane


def run(plane, root, *words):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            rc = cli.dispatch(list(words), root=root, plane=plane)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else 1
            err.write("" if isinstance(exc.code, int) or exc.code is None else str(exc.code))
    return rc, out.getvalue() + err.getvalue()


class NameSpelling(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="drlink-name-spelling-")
        self.root = self._tmp.name
        settings = Path(self.root, "etc/drlink")
        settings.mkdir(parents=True)
        (settings / "config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.root)

    def tearDown(self):
        self.plane.close()
        self._tmp.cleanup()

    CASES = (
        ("network-object", ("type", "ip", "value", "203.0.113.11"), ("type", "ip", "value", "203.0.113.12")),
        ("service-object", ("type", "tcp", "port", "5432"), ("type", "tcp", "port", "5433")),
        ("permission-object", ("permissions", "host-info"), ("permissions", "host-info,file-read")),
    )

    def test_other_spelling_is_refused_and_changes_nothing(self):
        for resource, first, second in self.CASES:
            with self.subTest(resource=resource):
                rc, text = run(self.plane, self.root, "set", resource, "dupx", *first)
                self.assertEqual(rc, 0, text)
                before = "\n".join(self.plane.conn.iterdump())
                rc, text = run(self.plane, self.root, "set", resource, "DUPX", *second)
                self.assertNotEqual(rc, 0, text)
                self.assertIn("'dupx' already exists", text)
                self.assertIn("set %s dupx" % resource, text)
                self.assertEqual("\n".join(self.plane.conn.iterdump()), before)

    def test_stored_spelling_still_edits(self):
        rc, text = run(self.plane, self.root, "set", "network-object", "MixedCase", "type", "ip", "value", "203.0.113.11")
        self.assertEqual(rc, 0, text)
        rc, text = run(self.plane, self.root, "set", "network-object", "MixedCase", "type", "ip", "value", "203.0.113.12")
        self.assertEqual(rc, 0, text)
        self.assertIn("updated", text)
        rc, text = run(self.plane, self.root, "show", "network-object", "mixedcase")
        self.assertEqual(rc, 0, text)
        self.assertIn("203.0.113.12", text)

    def test_group_spelling(self):
        run(self.plane, self.root, "set", "network-object", "a1", "type", "ip", "value", "203.0.113.11")
        rc, text = run(self.plane, self.root, "set", "network-group", "grp", "members", "a1")
        self.assertEqual(rc, 0, text)
        before = "\n".join(self.plane.conn.iterdump())
        rc, text = run(self.plane, self.root, "set", "network-group", "GRP", "members", "a1")
        self.assertNotEqual(rc, 0, text)
        self.assertIn("'grp' already exists", text)
        self.assertEqual("\n".join(self.plane.conn.iterdump()), before)

    def test_ai_access_rule_accepts_impact_like_the_other_policies(self):
        rc, text = run(self.plane, self.root, "show", "ai-access", "no-such-rule", "impact")
        self.assertNotIn("Usage:", text)
        self.assertIn("not found", text)
        rc, text = run(self.plane, self.root, "show", "ai-access", "no-such-rule", "other")
        self.assertIn("Usage: show ai-access [RULE [impact]]", text)


class Examples(unittest.TestCase):
    def test_examples_are_command_lines(self):
        bad = [
            "%s: %s" % (" ".join(command["path"]), example)
            for command in catalog.PUBLIC_COMMANDS
            for example in command.get("examples", ())
            if re.search(r"[\[\]|]", example)
        ]
        self.assertFalse(bad, "\n" + "\n".join(bad))

    def test_no_example_gives_an_expiry_to_a_blacklist_rule(self):
        bad = [
            example
            for command in catalog.PUBLIC_COMMANDS
            for example in command.get("examples", ())
            if " expires " in example + " " and " mode blacklist " in example
        ]
        self.assertFalse(bad, "\n" + "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
