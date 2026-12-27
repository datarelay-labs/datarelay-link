#!/usr/bin/env python3
"""OAuth refresh tokens are single use, also when two requests redeem one at the same time."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401


class OAuthRefreshTokenRaceTests(unittest.TestCase):
    """Two requests redeeming one refresh token at once must not both succeed."""

    def test_retry_exception_is_documented(self):
        text = (ROOT / "docs/MCP_BRIDGE_DISPATCH_DESIGN.md").read_text(encoding="utf-8")
        self.assertIn("within 60 seconds", text)
        self.assertIn("Of two concurrent requests both can therefore succeed", text)
        self.assertIn("only the tokens of the later one work", text)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-oauth-race-")
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        self.plane = ControlPlane(self.tmp)
        self.plane.set_ai_principal("race-id", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = 'race-id'"
        )
        self.plane.conn.commit()
        self.principal_id = self.plane.get_principal("race-id")["id"]

    def tearDown(self):
        self.plane.close()
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def issue_refresh(self):
        issued = self.plane.issue_oauth_access_token(
            principal_id=self.principal_id,
            client_id="race-client",
            resource="https://example.invalid/mcp",
            include_refresh=True,
            scope="drlink.ai offline_access",
        )
        return issued["refresh_token"]

    def test_sequential_reuse_is_refused(self):
        refresh = self.issue_refresh()
        first = self.plane.exchange_refresh_token(
            refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
        self.assertIsNotNone(first)
        again = self.plane.exchange_refresh_token(
            refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
        self.assertIsNone(again)

    def test_statements_run_on_the_oldest_supported_sqlite(self):
        # Enterprise Linux 8 has SQLite 3.26 and 9 has 3.34; there a sign-in must not
        # end in a syntax error. RETURNING needs 3.35, UPDATE ... FROM needs 3.33.
        source = "".join(Path(ROOT, "lib", name).read_text(encoding="utf-8") for name in (
            "drlink_control_plane.py", "drlink_control_db.py", "drlink_mcp_bridge.py", "drlink_mcp_control.py"))
        self.assertNotRegex(source, r'"[^"\n]*\bRETURNING [a-z_]')

    def test_concurrent_redemption_succeeds_exactly_once(self):
        refresh = self.issue_refresh()
        results = []
        guard = threading.Lock()
        barrier = threading.Barrier(4)

        def widen_the_window(statement):
            # The statement that follows the validating SELECT starts here; holding it back
            # lets every racing request finish its SELECT first, which is the interleaving
            # that two processes can produce at any time.
            if statement.lstrip().startswith(("BEGIN IMMEDIATE", "UPDATE ai_oauth_tokens SET revoked_at")):
                time.sleep(0.3)

        def redeem():
            with self.plane.request_scope():
                connection = self.plane.conn
                connection.set_trace_callback(widen_the_window)
                try:
                    barrier.wait(timeout=10)
                    outcome = self.plane.exchange_refresh_token(
                        refresh_token=refresh, client_id="race-client", resource="https://example.invalid/mcp")
                finally:
                    connection.set_trace_callback(None)
            with guard:
                results.append(outcome)

        threads = [threading.Thread(target=redeem) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(results), 4)
        self.assertEqual(sum(1 for item in results if item is not None), 1, "refresh token redeemed more than once")




if __name__ == "__main__":
    unittest.main()
