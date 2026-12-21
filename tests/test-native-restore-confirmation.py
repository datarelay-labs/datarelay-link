#!/usr/bin/env python3
"""Exercise the native restore approval boundary; every restore helper is a stub.

Only the current confirmation function and restore dispatcher arm are extracted.
No installed CLI, archive, backup tool, or real restore helper can run here.
"""
from pathlib import Path
import os
import pty
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_ctl_grammar as grammar  # noqa: E402


def extract_function(source, name):
    """Return the real shell function `name` from tools/frpctl (not a stub)."""
    head = name + "() {"
    return head + source.split(head, 1)[1].split("\n}\n", 1)[0] + "\n}\n"


class NativeRestoreConfirmation(unittest.TestCase):
    def run_boundary(self, answer="", *, tty=False, preflight=0, bypass=False, withdraw=False,
                     action="restore_backup", read_fail=False, eof=False):
        source = (ROOT / "tools/frpctl").read_text()
        function = "frpctl_confirm_restore() {" + source.split(
            "frpctl_confirm_restore() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
        # U-013: the confirmation now reads through the Wizard step helpers. Extract the
        # real helpers so this boundary test exercises production `?`/`0`/EOF handling
        # on top of the stubbed raw reader below.
        helpers = "".join(extract_function(source, name) for name in (
            "frpctl_step_label", "frpctl_step_help", "frpctl_read_step",
            "frpctl_read_abort"))
        # Select the canonical dispatch arm, not the guided-menu workflow arm.
        dispatch = source.split('action="$(frpctl_json_get "$result" action)"', 1)[1]
        arm = dispatch.split("    restore_backup)\n", 1)[1].split(
            "    doctor)\n", 1)[0]
        self.assertTrue(arm.rstrip().endswith(";;"))
        with tempfile.TemporaryDirectory(prefix="drlink-restore-gate-") as tmp:
            marker = Path(tmp) / "calls"
            script = Path(tmp) / "boundary.sh"
            script.write_text("""#!/bin/bash
frpctl_restore_preflight() { printf 'preflight\\n' >> "$CALLS"; return "$PREFLIGHT_RC"; }
frpctl_require_server() { return 0; }
frpctl_load_passthrough() { :; }
frpctl_json_get() {
  if [[ "$2" == withdraw_execution ]]; then printf '%s' "$WITHDRAW"; else printf '/fixture/not-an-archive'; fi
}
frpctl_read() {
  printf '%s' "$1" >&2
  if [[ "${READ_FAIL:-0}" == 1 ]]; then return 5; fi
  if [[ -n "${FRP_CTL_TEST_INPUT:-}" ]]; then printf y; return 0; fi
  # Like the real frpctl_read: end of input is a failure (status 1), never the default answer.
  local answer; IFS= read -r answer || return 1; printf '%s' "${answer:-$2}"
}
# This invoker records arguments; it never resolves or executes any tool.
frpctl_run() { printf 'mock-invocation:%s\\n' "$*" >> "$CALLS"; return 0; }
_frpctl_pt=()
if [[ "$BYPASS" == 1 ]]; then _frpctl_pt=(--yes); fi
""" + helpers + function + """
boundary_dispatch() {
  local result='fixture'
  _FRP_CTL_RC=0
  case "$ACTION" in
    restore_backup)
""" + arm + """    *) printf 'not-restore:%s\\n' "$ACTION" >> "$CALLS" ;;
  esac
}
boundary_dispatch
dispatch_rc=$?
if [[ "$dispatch_rc" != 0 ]]; then exit "$dispatch_rc"; fi
exit "$_FRP_CTL_RC"
""")
            env = dict(os.environ, CALLS=str(marker), PREFLIGHT_RC=str(preflight),
                       BYPASS="1" if bypass else "0",WITHDRAW="1" if withdraw else "0",
                       ACTION=action, READ_FAIL="1" if read_fail else "0")
            # Test-only automation knobs must not substitute for an actual TTY.
            if bypass:
                env.update(FRP_CTL_TEST_INPUT="y", FRP_RESTORE_YES="1",
                           DRLINK_CONFIRM="yes")
            if tty:
                master, slave = pty.openpty()
                try:
                    proc = subprocess.Popen(["bash", str(script)], stdin=slave,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            env=env, text=True)
                    os.close(slave)
                    slave = None
                    # eof: type the answer (if any) and then Ctrl-D at the start of a line.
                    payload = (answer + "\n").encode() if (answer or not eof) else b""
                    os.write(master, payload + (b"\x04" if eof else b""))
                    stdout, stderr = proc.communicate(timeout=10)
                    result = subprocess.CompletedProcess(proc.args, proc.returncode,
                                                         stdout, stderr)
                finally:
                    os.close(master)
                    if slave is not None:
                        os.close(slave)
            else:
                result = subprocess.run(["bash", str(script)], input=answer + "\n",
                                        env=env, capture_output=True, text=True, timeout=10)
            calls = marker.read_text().splitlines() if marker.exists() else []
            return result, calls

    def test_non_tty_refuses_before_preflight_or_mock_invocation(self):
        for bypass in (False, True):
            with self.subTest(automation_knobs=bypass):
                result, calls = self.run_boundary("y", bypass=bypass)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(calls, [])
                self.assertIn("confirmation", result.stdout + result.stderr)
                self.assertIn("No changes were applied", result.stdout + result.stderr)

    def test_actual_tty_yes_invokes_only_stub_once_after_preflight(self):
        result, calls = self.run_boundary("yes", tty=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ["preflight",
                                "mock-invocation:frp-restore --yes /fixture/not-an-archive"])

    def test_execution_withdrawal_requires_same_interactive_boundary(self):
        result,calls=self.run_boundary("yes",tty=True,withdraw=True)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(calls,["preflight","mock-invocation:frp-restore --yes --withdraw-execution /fixture/not-an-archive"])
        result,calls=self.run_boundary("yes",withdraw=True,bypass=True)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(calls,[])

    def test_actual_tty_no_and_default_cancel_without_mock_invocation(self):
        for answer in ("n", ""):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertIn("Cancelled", result.stdout + result.stderr)

    def test_preflight_failures_preserve_exit_status_without_mock_invocation(self):
        for code in (1, 2):
            with self.subTest(code=code):
                result, calls = self.run_boundary("y", tty=True, preflight=code)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])

    def test_actual_tty_no_cannot_be_overridden_by_automation_knobs(self):
        result, calls = self.run_boundary("n", tty=True, bypass=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, ["preflight"])
        self.assertIn("Cancelled", result.stdout + result.stderr)

    @staticmethod
    def restore_invocations(calls):
        """Calls that reached the (recording stub of the) restore handler."""
        return [c for c in calls if c.startswith("mock-invocation:frp-restore")]

    def test_only_an_explicit_yes_restores_and_only_once(self):
        expected = ["preflight", "mock-invocation:frp-restore --yes /fixture/not-an-archive"]
        for answer in ("y", "Y", "yes", "YES", "?\ny", "maybe\nyes"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.restore_invocations(calls),
                                 expected[1:], result.stdout + result.stderr)
                self.assertEqual(calls, expected)

    def test_cancel_zero_is_not_approval(self):
        # The shared frpctl_read_abort reports a user cancel (step status 3) as 0 so wizards can
        # `return $?`. The restore boundary must not hand that 0 to its caller as consent.
        for answer in ("0", "?\n0", "maybe\n0"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Cancelled", result.stdout + result.stderr)
                self.assertIn("No changes were applied", result.stdout + result.stderr)

    def test_refusal_is_not_approval(self):
        for answer in ("n", "N", "no", "NO", "", "?\nn", "maybe\nn"):
            with self.subTest(answer=answer):
                result, calls = self.run_boundary(answer, tty=True)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Cancelled", result.stdout + result.stderr)

    def test_end_of_input_and_read_errors_are_not_approval(self):
        cases = (
            ("end of input", "", {"eof": True}),
            ("invalid answer then end of input", "maybe", {"eof": True}),
            ("read error", "", {"read_fail": True}),
        )
        for label, answer, kwargs in cases:
            with self.subTest(case=label):
                result, calls = self.run_boundary(answer, tty=True, **kwargs)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("no changes were applied",
                              (result.stdout + result.stderr).lower())

    def test_withdraw_execution_follows_the_same_cancel_and_eof_rules(self):
        for label, answer, kwargs in (("cancel", "0", {}), ("end of input", "", {"eof": True})):
            with self.subTest(case=label):
                result, calls = self.run_boundary(answer, tty=True, withdraw=True, **kwargs)
                self.assertEqual(self.restore_invocations(calls), [], result.stdout + result.stderr)
                self.assertEqual(calls, ["preflight"])

    def test_help_forms_never_reach_the_restore_handler(self):
        # The real grammar picks the action; the real dispatcher arm runs only for restore_backup.
        for tokens in (["--help"], ["-h"], ["?"], ["/var/tmp/x.tar.gz", "--help"]):
            with self.subTest(tokens=tokens):
                parsed = grammar.match(["system", "restore"] + tokens, role="server")
                self.assertEqual(parsed.get("status"), "ok", parsed)
                self.assertNotEqual(parsed.get("action"), "restore_backup", parsed)
                for answer in ("y", "yes"):
                    result, calls = self.run_boundary(answer, tty=True, action=parsed.get("action"))
                    self.assertEqual(self.restore_invocations(calls), [])
                    self.assertEqual(calls, ["not-restore:%s" % parsed.get("action")])

    def test_grammar_routes_a_real_restore_to_the_guarded_arm(self):
        parsed = grammar.match(["system", "restore", "/var/tmp/x.tar.gz"], role="server")
        self.assertEqual(parsed.get("action"), "restore_backup", parsed)
        self.assertEqual(parsed.get("path"), "/var/tmp/x.tar.gz")


if __name__ == "__main__":
    unittest.main()
