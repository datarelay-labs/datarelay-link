#!/usr/bin/env python3
"""Regression: AI Identity OAuth approve/deny failures name the next action instead of a bare error.

``set ai-identity <NAME> approve|deny <PENDING-ID>`` used to print only the backend sentence ("OAuth request not
found") and the interactive CLI then added a second "Command failed with exit code 1." block.

Contract proven here:

* the backend names a failure only when it can tell the cause apart (completed / denied / expired / bound to
  another AI Identity / already approved); a missing ID stays "not found" and never claims why it is missing,
  because expired and completed rows are deleted;
* every failure keeps return code 1 and writes nothing to stdout;
* the guidance only names commands that exist (``show ai-identity``, ``system diagnostics mcp``,
  ``set ai-identity <NAME> approve <PENDING-ID>``) and never invents a pending-request listing command;
* a failure that already printed its guidance leaves a marker for the interactive CLI so the generic
  "Command failed with exit code N." block is not printed again; other failures keep that block.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_cli as cli  # noqa: E402
from drlink_control_plane import ConfirmationRequired, ControlPlane, ControlPlaneError, OAuthRequestError  # noqa: E402

NAME = "agent-claude"
OTHER = "other-claude"
NOTE_ENV = "FRP_CTL_REPL_FAILURE_NOTE"


def _load_repl():
    spec = importlib.util.spec_from_file_location("frp_ctl_repl", str(ROOT / "lib/frp_ctl_repl.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")


class OAuthApprovalFailureGuidance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-oauth-fail-")
        _server_root(self.tmp)
        self.saved = {k: os.environ.get(k) for k in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_SKIP_ACTIVATION", NOTE_ENV)}
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ.pop(NOTE_ENV, None)
        self.plane = ControlPlane(self.tmp)
        self.conn = self.plane.conn
        with self.conn:
            for pid, name in (("aip_name", NAME), ("aip_other", OTHER)):
                self.conn.execute(
                    "INSERT INTO ai_principals(id, name, description, provider, enabled, credential_status, "
                    "auth_mode, oauth_issuer, oauth_subject, row_version, created_at, updated_at) "
                    "VALUES (?, ?, '', '', 1, 'verified', 'oauth', '', '', 1, '2026-12-21T00:00:00Z', "
                    "'2026-12-21T00:00:00Z')",
                    (pid, name),
                )

    def tearDown(self):
        self.plane.close()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _pending(self, pid, *, principal="aip_name", status="pending", expires="2099-01-01T00:00:00Z",
                 consumed=""):
        with self.conn:
            self.conn.execute(
                "INSERT INTO ai_oauth_pending(id, principal_id, client_id, redirect_uri, code_challenge, resource, "
                "scope, state, created_at, completion_token, status, expires_at, decision_at, consumed_at, "
                "code_plain, source_addr) VALUES (?, ?, 'https://client.example/meta', "
                "'https://client.example/cb', 'chal', 'https://mcp.example/mcp', 'drlink.ai', 'st', "
                "'2026-12-21T00:00:00Z', ?, ?, ?, '', ?, '', '')",
                (pid, principal, "tok-" + pid, status, expires, consumed),
            )

    def _run(self, *tokens):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.dispatch(list(tokens), plane=self.plane)
        return rc, out.getvalue(), err.getvalue()

    def _approve(self, pid, name=NAME):
        return self._run("set", "ai-identity", name, "approve", pid)

    def _assert_failed_cleanly(self, rc, out, err):
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("ERROR:\n"), err)
        self.assertTrue(err.rstrip().endswith("No changes were applied."), err)
        # Guidance may only point at commands this version really has.
        for invented in ("show oauth", "list oauth", "show pending", "show ai-requests"):
            self.assertNotIn(invented, err)

    def test_not_found_does_not_guess_why(self):
        rc, out, err = self._approve("oap_missing0000")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("No OAuth request with ID oap_missing0000 was found on this server.", err)
        self.assertIn("does not show why", err)
        self.assertIn("system diagnostics mcp", err)
        self.assertIn("set ai-identity %s approve <NEW-PENDING-ID>" % NAME, err)
        # Not-found is ambiguous, so no single cause may be asserted as the reason.
        for claim in ("was denied", "was already completed", "has expired"):
            self.assertNotIn(claim, err)

    def test_expired_names_the_cause_and_next_step(self):
        self._pending("oap_expired0001", expires="2020-01-01T00:00:00Z")
        rc, out, err = self._approve("oap_expired0001")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("OAuth request oap_expired0001 has expired.", err)
        self.assertIn("Expired requests cannot be approved", err)
        self.assertIn("set ai-identity %s approve <NEW-PENDING-ID>" % NAME, err)

    def test_completed_points_to_identity_state(self):
        self._pending("oap_done00001", consumed="2026-12-21T00:01:00Z")
        rc, out, err = self._approve("oap_done00001")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("OAuth request oap_done00001 was already completed", err)
        self.assertIn("show ai-identity %s" % NAME, err)

    def test_denied_cannot_be_approved(self):
        self._pending("oap_denied0001", status="denied")
        rc, out, err = self._approve("oap_denied0001")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("OAuth request oap_denied0001 was denied", err)
        self.assertIn("cannot be approved", err)

    def test_other_identity_names_the_bound_identity(self):
        self._pending("oap_bound00001", principal="aip_other")
        rc, out, err = self._approve("oap_bound00001")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("is bound to AI Identity '%s', not '%s'" % (OTHER, NAME), err)
        self.assertIn("set ai-identity %s approve oap_bound00001" % OTHER, err)

    def test_deny_after_approval_is_explained(self):
        self._pending("oap_appr000001", status="approved")
        rc, out, err = self._run("set", "ai-identity", NAME, "deny", "oap_appr000001")
        self._assert_failed_cleanly(rc, out, err)
        self.assertIn("OAuth request oap_appr000001 was already approved", err)
        self.assertIn("cannot be denied", err)
        self.assertIn("show ai-identity %s" % NAME, err)

    def test_backend_error_kind_and_text_stay_compatible(self):
        with self.assertRaises(OAuthRequestError) as ctx:
            self.plane.approve_oauth_pending("oap_missing0000", NAME)
        self.assertIsInstance(ctx.exception, ControlPlaneError)
        self.assertEqual(ctx.exception.reason, "not_found")
        self.assertEqual(str(ctx.exception), "OAuth request not found")
        self._pending("oap_bound00002", principal="aip_other")
        with self.assertRaises(OAuthRequestError) as ctx:
            self.plane.approve_oauth_pending("oap_bound00002", NAME)
        self.assertEqual(ctx.exception.reason, "wrong_identity")
        self.assertEqual(ctx.exception.bound_identity, OTHER)
        self.assertEqual(str(ctx.exception), "pending OAuth request is bound to a different AI Identity")

    def test_failure_marker_only_for_reported_oauth_failures(self):
        note = Path(self.tmp, "failure-note")
        os.environ[NOTE_ENV] = str(note)
        note.write_text("", encoding="utf-8")
        rc, _out, _err = self._approve("oap_missing0000")
        self.assertEqual(rc, 1)
        self.assertGreater(note.stat().st_size, 0)
        # An unrelated failure keeps the generic interactive failure line.
        note.write_text("", encoding="utf-8")
        rc, _out, err = self._run("show", "ai-identity", "no-such-identity")
        self.assertNotEqual(rc, 0, err)
        self.assertEqual(note.stat().st_size, 0)

    def test_the_internal_owner_of_new_requests_is_no_identity_of_the_operator(self):
        self.plane._ensure_oauth_unbound_principal()
        rc, out, err = self._run("show", "ai-identities")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("oauth_unbound", out)

    def test_successful_commands_do_not_leave_a_marker(self):
        note = Path(self.tmp, "failure-note")
        os.environ[NOTE_ENV] = str(note)
        note.write_text("", encoding="utf-8")
        rc, _out, _err = self._run("show", "ai-identities")
        self.assertEqual(rc, 0)
        self.assertEqual(note.stat().st_size, 0)


class ReplFailureLine(unittest.TestCase):
    def setUp(self):
        self.repl = _load_repl()

    def test_generic_line_is_skipped_only_when_the_backend_already_explained(self):
        needed = self.repl._needs_generic_failure_line
        self.assertTrue(needed(1, ["set", "ai-identity", "x", "approve", "oap_1"], reported=False))
        self.assertFalse(needed(1, ["set", "ai-identity", "x", "approve", "oap_1"], reported=True))
        self.assertFalse(needed(0, ["show", "status"], reported=False))
        self.assertFalse(needed(130, ["show", "status"], reported=False))
        self.assertFalse(needed(2, ["help", "clients"], reported=False))
        self.assertTrue(needed(2, ["show", "bogus"], reported=False))

    def test_note_file_round_trip(self):
        path = self.repl._new_failure_note()
        try:
            self.assertFalse(self.repl._failure_note_reported(path))
            Path(path).write_text("1", encoding="utf-8")
            self.assertTrue(self.repl._failure_note_reported(path))
        finally:
            self.repl._drop_failure_note(path)
        self.assertFalse(os.path.exists(path))
        self.assertFalse(self.repl._failure_note_reported(path))

    def test_no_command_says_cancelled_without_telling_the_repl(self):
        """One helper says that a question was answered with no: a second spelling would bring the generic failure back."""
        for name in ("drlink_control_cli.py", "drlink_v24_cli.py"):
            lines = (ROOT / "lib" / name).read_text(encoding="utf-8").splitlines()
            for number, line in enumerate(lines):
                if '"Cancelled.' in line and "return 1" in " ".join(lines[number + 1:number + 3]):
                    self.fail("%s:%d writes its own cancellation: %s" % (name, number + 1, line.strip()))

    def test_cancelled_confirmation_marks_its_explanation_for_the_repl(self):
        path = Path(tempfile.mktemp(prefix="drlink-cancel-note-"))
        plane = mock.Mock()
        plane.current_revision.return_value = "rev-1"
        def needs_confirmation(_plane):
            raise ConfirmationRequired("Delete this? [y/N]", {})
        with mock.patch.dict(os.environ, {NOTE_ENV: str(path)}), \
                mock.patch.object(cli, "_confirm_from_stdin", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            result = cli._run(needs_confirmation, plane)
        self.assertEqual(result, {"cancelled": True})
        self.assertTrue(self.repl._failure_note_reported(str(path)))
        self.assertFalse(self.repl._needs_generic_failure_line(1, ["unset", "network-group", "ng1"], reported=True))

    def test_note_helpers_report_whether_they_worked(self):
        """The helpers never swallow an OS error: the caller can tell written/removed from not."""
        path = self.repl._new_failure_note()
        try:
            self.assertTrue(self.repl._drop_failure_note(path))
            self.assertFalse(self.repl._drop_failure_note(path), "already gone: nothing was removed")
            self.assertFalse(self.repl._drop_failure_note(""))
        finally:
            self.repl._drop_failure_note(path)

    def test_cli_note_writer_reports_written_or_not(self):
        reported = type("Reported", (Exception,), {"failure_reported": True})()
        unreported = Exception("plain")
        path = self.repl._new_failure_note()
        try:
            with mock.patch.dict(os.environ, {NOTE_ENV: path}):
                self.assertFalse(cli._note_reported_failure(unreported))
                self.assertFalse(self.repl._failure_note_reported(path))
                self.assertTrue(cli._note_reported_failure(reported))
                self.assertTrue(self.repl._failure_note_reported(path))
            with mock.patch.dict(os.environ, {NOTE_ENV: os.path.join(path, "no", "such", "dir")}):
                self.assertFalse(cli._note_reported_failure(reported))
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(NOTE_ENV, None)
                self.assertFalse(cli._note_reported_failure(reported))
        finally:
            self.repl._drop_failure_note(path)


if __name__ == "__main__":
    unittest.main()
