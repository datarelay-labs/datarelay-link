#!/usr/bin/env python3
"""IA-32 / AUD-18: support-bundle logs must not carry secrets, whatever their shape.

Only synthetic marker values are used. Each marker stands for a secret that a
log line could carry in a different shape: a JSON field, a nested header, a
key=value assignment, a multi-line private key, a private key whose BEGIN line
fell outside the 100 KB tail window, and a key embedded in an escaped JSON string.
The staged bundle must contain none of the markers and must keep the non-secret
context that makes the log useful for support.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["FRP_SKIP_SYSTEMD"] = "1"

import frp_support_bundle as sb  # noqa: E402

M = {
    "json_secret": "SYNTHMARKER_JSON_CLIENT_SECRET_01",
    "nested_bearer": "SYNTHMARKER_NESTED_BEARER_TOKEN_02",
    "assign_refresh": "SYNTHMARKER_ASSIGN_REFRESH_03",
    "pem_body": "SYNTHMARKER_PEM_BODY_LINE_04",
    "pem_tail": "SYNTHMARKER_PEM_TAIL_LINE_05",
    "escaped_pem": "SYNTHMARKER_ESCAPED_PEM_BODY_06",
    "header_bearer": "SYNTHMARKER_HEADER_BEARER_TOKEN_07",
    "quoted_assign": "SYNTHMARKER_QUOTED_ASSIGN_08",
}

JSONL = "\n".join(
    [
        '{"ts":"2026-12-03T00:00:00Z","event":"oauth-token","client_secret":"%(json_secret)s","status":"ok"}',
        '{"ts":"2026-12-03T00:00:01Z","event":"proxy","request":{"headers":{"Authorization":"Bearer %(nested_bearer)s"},"path":"/mcp"}}',
        '{"ts":"2026-12-03T00:00:02Z","event":"note","message":"-----BEGIN PRIV' 'ATE KEY-----\\n%(escaped_pem)s\\n-----END PRIVATE KEY-----","status":"warn"}',
        "plain log line: frps started on port 7000",
        "refresh_token=%(assign_refresh)s grant=refresh result=ok",
        'password: "%(quoted_assign)s" user=svc',
        "-----BEGIN PRIV" "ATE KEY-----",
        "%(pem_body)s",
        "-----END PRIVATE KEY-----",
        "%(pem_tail)s",
        "-----END RSA PRIVATE KEY-----",
        "Authorization: Bearer %(header_bearer)s",
    ]
) % M


class SupportBundleLogSanitation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        log_dir = self.root / "var" / "log" / "drlink"
        log_dir.mkdir(parents=True)
        (log_dir / "audit.jsonl").write_text(JSONL + "\n", encoding="utf-8")
        self.stage = Path(self.tmp.name) / "stage"
        self.stage.mkdir()

    def _builder(self):
        builder = sb.BundleBuilder(self.root)
        builder.stage = self.stage
        return builder

    def _staged_log(self):
        builder = self._builder()
        builder._write_logs()
        staged = (self.stage / "logs" / "audit.jsonl").read_text(encoding="utf-8")
        return staged

    def test_no_marker_survives_in_staged_log(self):
        staged = self._staged_log()
        leaked = [name for name, value in M.items() if value in staged]
        self.assertEqual(leaked, [], "secret markers leaked into the staged log")

    def test_non_secret_context_is_preserved(self):
        staged = self._staged_log()
        for keep in (
            "oauth-token",
            '"status":"ok"',
            "/mcp",
            "frps started on port 7000",
            "grant=refresh result=ok",
            "user=svc",
        ):
            self.assertIn(keep, staged.replace(": ", ":").replace(", ", ","), keep)

    def test_journal_text_goes_through_the_same_sanitation(self):
        builder = self._builder()
        builder.stage_write("logs/journal.txt", JSONL)
        staged = (self.stage / "logs" / "journal.txt").read_text(encoding="utf-8")
        leaked = [name for name, value in M.items() if value in staged]
        self.assertEqual(leaked, [])

    def test_shared_redact_covers_doctor_output(self):
        doctor = sb._doctor()
        out = doctor.redact(JSONL)
        leaked = [name for name, value in M.items() if value in out]
        self.assertEqual(leaked, [])


if __name__ == "__main__":
    unittest.main()
