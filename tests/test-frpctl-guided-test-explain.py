#!/usr/bin/env python3
"""The Test / Explain navigation actions ask for operands and dispatch one read-only evaluation."""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_menu(command, answers):
    script = r'''
export FRP_CTL_SOURCED=1
source "$1/tools/frpctl"
frpctl_nav_prompt_id() {
  [[ "${GUIDED_CANCEL:-0}" != 1 ]] || { printf ''; return; }
  case "$1" in
    *Source*) printf 'source-net' ;;
    *Service*) printf 'ssh' ;;
    *Identity*) printf 'bot' ;;
    *Permission*) printf 'command-exec' ;;
    *Destination\ Network*) printf 'destination-net' ;;
    *Destination*) printf 'host-a' ;;
    *) printf 'host-a' ;;
  esac
}
frpctl_dispatch() { printf 'DISPATCH'; printf ' <%s>' "$@"; printf '\n'; }
frpctl_nav_dispatch_command "$2"
'''
    env = {"GUIDED_CANCEL": "1" if answers == [""] else "0"}
    return subprocess.run(["bash", "-c", script, "guided-test", str(ROOT), command], env=env,
                          capture_output=True, text=True, check=False)


class GuidedTestExplain(unittest.TestCase):
    def test_remote_and_internet_tests_prompt_and_dispatch(self):
        for plane in ("remote-access", "internet-access"):
            with self.subTest(plane=plane):
                result = run_menu("test " + plane, ["source-net", "destination-net", "ssh"])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("DISPATCH <test> <%s> <source> <source-net> <destination> <destination-net> <service> <ssh>" % plane,
                              result.stdout)

    def test_ai_test_prompts_and_dispatches(self):
        result = run_menu("test ai-access", ["bot", "host-a", "command-exec"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("DISPATCH <test> <ai-access> <source> <bot> <destination> <host-a> <permission> <command-exec>",
                      result.stdout)

    def test_empty_answer_cancels_without_evaluation(self):
        result = run_menu("test remote-access", [""])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Cancelled.", result.stdout)
        self.assertNotIn("DISPATCH <test>", result.stdout)


if __name__ == "__main__":
    unittest.main()
