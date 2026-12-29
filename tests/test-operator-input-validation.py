#!/usr/bin/env python3
"""Regressions from live U-013 and S-024 operator mistake E2E."""
from __future__ import annotations
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent


class ZeroTouchUsernameRemoval(unittest.TestCase):
    def test_an_enrollment_neither_asks_for_nor_accepts_a_login_name(self):
        # SSH login is client-owned; neither blank nor explicit names are
        # supported enrollment fields following PR #300.
        sys.path.insert(0, str(ROOT / "lib"))
        import drlink_server_setup as setup
        import drlink_v24_wizard as wizard
        import drlink_web_enrollment as enrollment
        io = wizard.ScriptedIO([""])
        service = setup._new_service(io, "SSH", set())
        self.assertNotIn("user", "".join(io.out).lower())
        self.assertFalse([key for key in service if "user" in key])
        web = {"name": "https", "application": "https", "local_ip": "127.0.0.1", "local_port": 443, "public_scheme": "https",
               "tls_mode": "passthrough", "hostname": "a.example.com", "hostname_intent": "explicit"}
        self.assertEqual(len(enrollment.normalize([web])), 1)
        for value in ("", "ubuntu", "invalid user", "a" * 33, "root;id"):
            with self.subTest(value=value), self.assertRaisesRegex(enrollment.WebEnrollmentError, "unknown settings"):
                enrollment.normalize([{**web, "ssh_user": value}])


if __name__ == "__main__":
    unittest.main()
