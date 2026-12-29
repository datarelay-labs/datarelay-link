from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/human-ux-e2e"))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "lib"))
from framework.session import CliSession  # noqa: E402
from framework.types import ExecutionContext  # noqa: E402
from framework.harness import create_server_only  # noqa: E402

# Stands for ssh: a command that needs an answer gets a terminal, like `ssh -tt`.
RUNNER = """
import os, subprocess, sys
sys.path.insert(0, %(framework)r)
from framework.session import _run_confirmed_cli
argv = ["bash", "-c", sys.argv[2]]
if sys.argv[1] == "confirm":
    done = _run_confirmed_cli(argv, dict(os.environ))
    sys.stdout.write(done.stdout or "")
else:
    done = subprocess.run(argv, stdin=subprocess.DEVNULL)
raise SystemExit(done.returncode)
"""

SHELL = """set -euo pipefail
source "$ROOT/tests/lib/access-control-e2e.sh"
sshx(){ shift; "$PY" "$RUNNER" plain "$@"; }
sshx_confirm_yes(){ shift; "$PY" "$RUNNER" confirm "$@"; }
access_control_capture server "$OUT_DIR" run1
%s
echo STEPS_DONE
access_control_restore server "$OUT_DIR" run1
echo RESTORED
"""


class AccessControlE2EGateTests(unittest.TestCase):
    def _run_script_steps(self, harness, work, extra=":"):
        """The Remote Access steps of run-access-control-e2e.sh, against the public CLI of a test root."""
        script = (ROOT / "tests/run-access-control-e2e.sh").read_text(encoding="utf-8")
        steps = [line for line in script.splitlines()
                 if "sudo drlink set " in line or "sudo drlink unset remote-access policy" in line]
        self.assertEqual(len(steps), 6, steps)
        bin_dir = Path(work) / "bin"
        bin_dir.mkdir()
        (bin_dir / "sudo").write_text('#!/bin/sh\nexec "$@"\n')
        (bin_dir / "drlink").write_text('#!/bin/sh\n%s\nexec "%s" "$@"\n' % (extra, ROOT / "tools/drlink"))
        for name in ("sudo", "drlink"):
            (bin_dir / name).chmod(0o755)
        runner = Path(work) / "runner.py"
        runner.write_text(RUNNER % {"framework": str(ROOT / "tests/human-ux-e2e")})
        out = Path(work) / "out"
        out.mkdir()
        env = dict(os.environ, ROOT=str(ROOT), PY=sys.executable, RUNNER=str(runner), OUT_DIR=str(out), SERVER="server",
                   FRP_DEPLOY_TEST_ROOT=str(harness.server_root), PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
                   SRC_A="e2e-a", SRC_B="e2e-b", RULE="e2e-rule", SOURCE_A_IP="198.51.100.10", SOURCE_B_IP="198.51.100.11",
                   HOST_NAME="target-host", SERVICE_OBJECT="ssh")
        env.pop("DRLINK_CONFIRM", None)
        return subprocess.run(["bash", "-c", SHELL % "\n".join(steps)], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, universal_newlines=True, timeout=240)

    def _server(self, prior):
        import drlink_v24 as v24

        harness = create_server_only()
        self.addCleanup(harness.close)
        v24.set_network_object(harness.server_plane, "target-host", type="ip", value="203.0.113.10", oneshot=True)
        if prior:
            v24.set_network_object(harness.server_plane, "office", type="ip", value="198.51.100.77", oneshot=True)
            v24.set_access_rule(harness.server_plane, "remote", "office-ssh", mode="whitelist", source="office",
                                destination="target-host", service="ssh", enabled=True, oneshot=True)
        if prior == "bypassed":
            v24.set_policy_enforcement(harness.server_plane, "remote", "bypassed", confirm=True)
        return harness

    def _policy(self, harness):
        return CliSession(root=harness.server_root, context=ExecutionContext.DRLINK_SERVER).run("show", "remote-access").combined

    def test_the_steps_run_and_the_earlier_policy_comes_back(self):
        for prior in (True, False, "bypassed"):
            with self.subTest(prior_policy=prior), tempfile.TemporaryDirectory() as work:
                harness = self._server(prior)
                before = self._policy(harness)
                done = self._run_script_steps(harness, work)
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertIn("RESTORED", done.stdout)
                self.assertEqual(self._policy(harness), before)
                self.assertNotIn("e2e-rule", self._policy(harness))
                self.assertIsNone(harness.server_plane.get_object("e2e-a"))

    def test_a_restore_that_changes_nothing_or_fails_is_reported(self):
        for name, extra in (("no effect", '[ "$2" != rollback ] || exit 0'), ("fails", '[ "$2" != rollback ] || exit 1')):
            with self.subTest(rollback=name), tempfile.TemporaryDirectory() as work:
                done = self._run_script_steps(self._server(True), work, extra)
                self.assertIn("STEPS_DONE", done.stdout)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertNotIn("RESTORED", done.stdout)
                self.assertRegex(done.stdout, "RESTORE_(FAILED|COMPARISON_FAILED)")

    def test_restore_comparison_requires_exact_policy_and_rule_list(self):
        with tempfile.TemporaryDirectory() as temp:
            before = Path(temp) / "before.yaml"
            after = Path(temp) / "after.yaml"
            before.write_text("configurationBundle:\n  context: server\n  remoteAccess:\n    mode: whitelist\n    rules: []\n", encoding="utf-8")
            after.write_text(before.read_text(encoding="utf-8"), encoding="utf-8")
            helper = ROOT / "tests/lib/access-control-e2e.sh"
            result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                     "bash", str(helper), str(before), str(after)])
            self.assertEqual(result.returncode, 0)
            after.write_text("configurationBundle:\n  context: server\n  remoteAccess:\n    mode: blacklist\n    rules: []\n", encoding="utf-8")
            result = subprocess.run(["bash", "-c", 'source "$1"; access_control_policy_lists_match "$2" "$3"',
                                     "bash", str(helper), str(before), str(after)])
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
