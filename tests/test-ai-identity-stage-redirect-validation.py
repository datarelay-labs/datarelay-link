#!/usr/bin/env python3
"""AI Identity OAuth staging must validate redirect_uri like every other registration path.

stage_ai_identity_oauth() appends the supplied redirect_uri to a newline-joined list in
ai_oauth_clients.redirect_uris. Without validation, an embedded newline registers extra
allowed redirect URIs (smuggled entries) and non-loopback http / wildcard values bypass
the checks that ControlPlane.add_oauth_redirect_uri enforces.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import drlink_v24_ai_identity as ident  # noqa: E402

BAD = {
    "newline-smuggled-entry": "http://127.0.0.1:8765/cb\nhttps://evil.example/cb",
    "carriage-return": "http://127.0.0.1:8765/cb\rhttps://evil.example/cb",
    "non-loopback-http": "http://evil.example/cb",
    "wildcard": "https://*.example.com/cb",
    "fragment": "https://client.example/cb#frag",
    "javascript-scheme": "javascript:alert(1)",
}


class StageRedirectValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ident-redir-")
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)

    def _stored(self, name):
        row = self.plane.conn.execute(
            "SELECT redirect_uris FROM ai_oauth_clients WHERE client_id = ?", (name,)
        ).fetchone()
        return None if row is None else [p for p in str(row["redirect_uris"]).split("\n") if p]

    def test_default_loopback_redirect_is_accepted(self):
        ident.stage_ai_identity_oauth(self.plane, "ok-default")
        self.assertEqual(self._stored("ok-default"), [ident.DEFAULT_REDIRECT])

    def test_https_redirect_is_accepted(self):
        ident.stage_ai_identity_oauth(self.plane, "ok-https", redirect_uri="https://client.example/cb")
        self.assertEqual(self._stored("ok-https"), ["https://client.example/cb"])

    def test_invalid_redirects_are_rejected_without_staging_rows(self):
        for label, uri in BAD.items():
            with self.subTest(label):
                name = "bad-" + label
                with self.assertRaises(ControlPlaneError):
                    ident.stage_ai_identity_oauth(self.plane, name, redirect_uri=uri)
                self.assertIsNone(self.plane.get_principal(name))
                self.assertIsNone(self._stored(name))

    def test_begin_authorization_code_rejects_before_creating_pending(self):
        before = self.plane.conn.execute("SELECT COUNT(*) AS n FROM ai_oauth_pending").fetchone()["n"]
        with self.assertRaises(ControlPlaneError):
            ident.begin_authorization_code(
                self.plane, "begin-bad", redirect_uri=BAD["newline-smuggled-entry"]
            )
        after = self.plane.conn.execute("SELECT COUNT(*) AS n FROM ai_oauth_pending").fetchone()["n"]
        self.assertEqual(before, after)
        self.assertIsNone(self.plane.get_principal("begin-bad"))

    def test_existing_client_list_is_not_polluted_by_rejected_redirect(self):
        ident.stage_ai_identity_oauth(self.plane, "keep", redirect_uri="https://client.example/cb")
        with self.assertRaises(ControlPlaneError):
            ident.stage_ai_identity_oauth(self.plane, "keep", redirect_uri=BAD["newline-smuggled-entry"])
        self.assertEqual(self._stored("keep"), ["https://client.example/cb"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
