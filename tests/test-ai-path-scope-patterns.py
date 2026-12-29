#!/usr/bin/env python3
"""A path scope is one path or a directory with everything below it, and the Server and a Managed
Host read it the same way (audit N-02)."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli
import drlink_control_plane as cp
import product_fixtures  # noqa: E402,F401
import ai_rule_fixtures
import drlink_v24 as v24
import drlink_v24_bundle as bundle

REFUSED = ("/app/*.log", "/app/*", "/*", "/app/a.lo?", "/app/[ab]", "/a/**/b", "/a/../b", "/a/./b", "/a/../**",
           "relative/x", "app/**", "**", "/app/", "//app", "/a%2e%2e/b", "/a\\b", "/a\nb", "/app\\**",
           "C:/Data/*", "C:/Data/../x", "C:", "C:relative", "D:/a*/**")
ACCEPTED = ("/**", "/app/a.log", "/app/**", "/", "C:/Data/**", "c:\\Data\\a.txt", "D:/**", "C:\\Data\\**")


class Patterns(unittest.TestCase):
    def test_what_a_scope_may_be(self):
        for text in REFUSED:
            with self.subTest(text=text), self.assertRaises(cp.ControlPlaneError) as caught:
                cp.canonical_path_scope(text)
            self.assertIn("Use an exact path", str(caught.exception))
        for text in ACCEPTED:
            with self.subTest(text=text):
                self.assertEqual(cp.canonical_path_scope(text), text)

    def test_server_and_host_decide_alike(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.realpath(tmp)
            for name in ("a.log", "deep/keys/x.log", "a[1].log"):
                Path(base, name).parent.mkdir(parents=True, exist_ok=True)
                Path(base, name).touch()
            for pattern in ("/*.log", "/*", "/a.lo?", "/a.log", "/deep/**", "/**", "/deep", "/deep/../a.log"):
                for operand in ("a.log", "deep/keys/x.log", "a[1].log", "deep", "deepest"):
                    with self.subTest(pattern=pattern, operand=operand):
                        path, scopes = "%s/%s" % (base, operand), [base + pattern]
                        self.assertEqual(cp.path_allowed(path, scopes), cp.posix_execution_path_allowed(path, scopes))
            self.assertFalse(cp.path_allowed(base + "/deep/keys/x.log", [base + "/*"]))
            self.assertTrue(cp.path_allowed(base + "/deep/keys/x.log", [base + "/deep/**"]))
            self.assertTrue(cp.path_allowed(base + "/a[1].log", [base + "/**"]))


class Stored(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="drlink-scope-")
        self.root = self._tmp.name
        settings = Path(self.root, "etc/drlink")
        settings.mkdir(parents=True)
        (settings / "config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = cp.ControlPlane(self.root)
        self.plane.set_ai_principal("bot", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status = 'verified'")
        self.plane.conn.commit()
        self.plane.upsert_client("a" * 32, label="target", hostname="target", connected=True)
        v24.set_permission_object(self.plane, "files", permissions=["file-read"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "logs", source="bot", destination="target", permission="files",
                               paths=["/app/**", "/APP/**"], enabled=True, oneshot=True, confirm=True)

    def tearDown(self):
        self.plane.close()
        self._tmp.cleanup()

    def scopes(self):
        return v24.list_ai_policy_path_scopes(self.plane, "logs")

    def test_a_refused_scope_changes_nothing(self):
        before = self.scopes()
        self.assertEqual(sorted(before), ["/APP/**", "/app/**"], "paths that differ in case are different paths")
        for text in ("/app/*.log", "relative/x", "/a/../b"):
            out = io.StringIO()
            with self.subTest(text=text), redirect_stdout(out), redirect_stderr(out):
                try:
                    code = cli.dispatch(["set", "ai-access", "logs", "paths", text], root=self.root, plane=self.plane)
                except (SystemExit, cp.ControlPlaneError) as exc:
                    code = str(exc) or 1
                    out.write(str(exc))
            self.assertNotEqual(code, 0)
            self.assertIn("was not accepted", out.getvalue())
            with self.assertRaises(cp.ControlPlaneError):
                ai_rule_fixtures.set_ai_policy_path_scopes(self.plane, "logs", ["/ok/**", text])
            for value in (text, ["/ok/**", text]):
                with self.assertRaisesRegex(cp.ControlPlaneError, "was not accepted"):
                    bundle._validate_access_rule({"name": "logs", "source": "bot", "destination": "target",
                                                  "permission": "files", "paths": value}, family="ai")
            self.assertEqual(self.scopes(), before)

    def test_a_scope_of_an_older_release_opens_nothing_and_is_reported(self):
        self.assertEqual(v24.unusable_path_scopes(self.plane), [])
        self.plane.conn.execute("INSERT INTO ai_policy_path_scopes SELECT id, '/app/*.log' FROM ai_policy_rules")
        self.assertEqual(v24.unusable_path_scopes(self.plane), [("logs", "/app/*.log")])


if __name__ == "__main__":
    unittest.main()
