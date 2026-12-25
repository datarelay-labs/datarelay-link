#!/usr/bin/env python3
"""Regressions from live U-013 and S-024 operator mistake E2E."""
from __future__ import annotations
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent


class ZeroTouchUsernameRemoval(unittest.TestCase):
    def validate(self, user):
        src = (ROOT / "tools/frpctl").read_text(encoding="utf-8")
        start = src.index("frpctl_zt_validate_field() {")
        end = src.index("\n}\n", start) + len("\n}\n")
        fn = src[start:end]
        return subprocess.run(["bash", "-c", fn + "\nfrpctl_zt_validate_field ssh_user \"$1\"", "--", user], capture_output=True, text=True)

    def test_removed_ssh_username_field_is_rejected_even_when_blank(self):
        # SSH login is client-owned; neither blank nor explicit names are
        # supported enrollment fields following PR #300.
        for value in ("", "ubuntu", "invalid user", "a" * 33, "root;id"):
            with self.subTest(value=value):
                result = self.validate(value)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unknown validation kind", result.stderr)


if __name__ == "__main__":
    unittest.main()
