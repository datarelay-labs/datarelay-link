#!/usr/bin/env python3
"""`system backup help` must show usage; it must never create a backup artifact.

Regression for Full User E2E finding OBS-009: the token ``help`` was passed to
frp-backup as the OUTPUT path and a secret-bearing archive named ``help`` was
written into the invoking user's working directory.
"""
from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402
import frp_cli_catalog as catalog  # noqa: E402


class SystemBackupHelp(unittest.TestCase):
    def _run(self, rest):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "_server_dr_backup") as backup, patch.object(
            cli, "_server_dr_validate"
        ) as validate, redirect_stdout(out), redirect_stderr(err):
            try:
                rc = cli._system(MagicMock(), rest)
            except SystemExit as exc:
                rc = exc.code
                if isinstance(rc, str):  # SystemExit("message") exits 1 and prints it
                    err.write(rc)
                    rc = 1
        return rc, out.getvalue() + err.getvalue(), backup, validate

    def test_help_tokens_print_usage_and_create_nothing(self):
        for token in ("help", "-h", "--help"):
            with self.subTest(token=token):
                rc, text, backup, validate = self._run(["backup", token])
                backup.assert_not_called()
                validate.assert_not_called()
                self.assertEqual(rc, 0)
                self.assertIn("Usage: system backup", text)
                self.assertIn("validate", text)

    def test_validate_help_does_not_validate_a_file_named_help(self):
        for token in ("help", "-h", "--help"):
            with self.subTest(token=token):
                rc, text, backup, validate = self._run(["backup", "validate", token])
                backup.assert_not_called()
                validate.assert_not_called()
                self.assertEqual(rc, 0)
                self.assertIn("Usage: system backup", text)

    def test_option_like_or_extra_arguments_are_rejected_without_backup(self):
        for rest in (["backup", "-x"], ["backup", "--output=/tmp/x"], ["backup", "a", "b"]):
            with self.subTest(rest=rest):
                rc, text, backup, validate = self._run(rest)
                backup.assert_not_called()
                self.assertNotEqual(rc, 0)
                self.assertIn("Usage: system backup", text)

    def test_plain_path_and_default_still_create_backup(self):
        rc, _t, backup, _v = self._run(["backup", "/var/tmp/x.tar.gz"])
        backup.assert_called_once_with("/var/tmp/x.tar.gz", False)
        rc, _t, backup, _v = self._run(["backup"])
        backup.assert_called_once_with("", False)
        rc, _t, backup, _v = self._run(["backup", "/var/tmp/x.sealed", "encrypted"])
        backup.assert_called_once_with("/var/tmp/x.sealed", True)

    def test_restore_help_prints_usage_and_never_restores(self):
        for token in ("help", "-h", "--help"):
            with self.subTest(token=token):
                out = io.StringIO()
                with patch.object(cli, "_server_dr_restore") as restore, redirect_stdout(out):
                    rc = cli._system(MagicMock(), ["restore", token])
                restore.assert_not_called()
                self.assertEqual(rc, 0)
                self.assertIn("Usage: system restore", out.getvalue())


class SupportBundleHelp(unittest.TestCase):
    def test_help_tokens_are_never_used_as_the_bundle_output_path(self):
        for token in ("help", "-h", "--help"):
            with self.subTest(token=token):
                argv = catalog.to_internal(["system", "support-bundle", token])
                self.assertEqual(argv, ["support-bundle", "--help"])

    def test_explicit_output_path_is_preserved(self):
        self.assertEqual(
            catalog.to_internal(["system", "support-bundle", "/tmp/b.tgz"]),
            ["support-bundle", "--output", "/tmp/b.tgz"],
        )
        self.assertEqual(catalog.to_internal(["system", "support-bundle"]), ["support-bundle"])


if __name__ == "__main__":
    unittest.main()
