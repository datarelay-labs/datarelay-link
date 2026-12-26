#!/usr/bin/env python3
"""Regression: a read-only query must never reach, or advise running, a state-changing command.

Audit finding (P0): ``system update product --help`` and ``system update engine --help`` failed with
"Data Relay Link commands do not use --options. Run: system update product", which pointed the operator
at the very command that replaces the installed software and restarts services.

Contract proven here for every public command whose catalog entry is state-changing (risk outage /
irreversible / security_change / security_widening) on both roles:

* ``<command> --help``, ``<command> -h`` and ``<command> ?`` resolve to help only (status ok, action
  ``context_help``); none of them yields an executable action, so no mutating handler can run;
* ``help <command>`` is help only as well;
* a wrong option (``<command> --bogus``) is rejected with exit code 2 and points to ``help <command>``;
  it never prints the state-changing command itself as the thing to "Run";
* documented read-only behaviour is unchanged (``show status --help`` is help, ``system uninstall --help``
  still reaches its own documented help).
"""
from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_cli  # noqa: E402
import drlink_control_cli  # noqa: E402
import frp_ctl_grammar as g  # noqa: E402

CATALOG = g.CATALOG
HELP_ACTIONS = {"context_help", "help"}
ROLES = ("server", "client")
# Documented exception: the uninstaller owns its own --help (see _public_input_option_error).
HELP_FLAG_EXEMPT = {("system", "uninstall")}


def state_changing_paths(role):
    seen = []
    for cmd in CATALOG.COMMANDS:
        # ``internal`` is the backend token mapping of a public command (for example
        # ``system update product`` -> ``update product``); it must stay covered.
        if cmd.get("hidden"):
            continue
        if not (
            str(cmd.get("risk") or "none") != "none"
            or cmd.get("destructive")
            or str(cmd.get("confirmation") or "none") != "none"
        ):
            continue
        if not CATALOG.role_allows(cmd["roles"], role):
            continue
        path = tuple(cmd["path"])
        if path not in seen:
            seen.append(path)
    return seen


class ReadOnlyQueriesNeverMutate(unittest.TestCase):
    def assert_help_only(self, result, tokens, role):
        label = "%s %r" % (role, tokens)
        self.assertEqual(result.get("status"), "ok", label + " -> " + repr(result)[:200])
        self.assertIn(result.get("action"), HELP_ACTIONS, label + " -> " + repr(result)[:200])
        # Help results carry text only; they never carry handler arguments to execute.
        self.assertNotIn("passthrough", result, label)

    def test_catalog_has_state_changing_commands_to_check(self):
        for role in ROLES:
            self.assertGreaterEqual(len(state_changing_paths(role)), 5, role)
        paths = state_changing_paths("server")
        self.assertIn(("system", "restore"), paths)
        self.assertIn(("system", "update", "product"), paths)

    def test_help_flags_and_question_mark_are_help_only_for_every_state_changing_command(self):
        checked = 0
        for role in ROLES:
            for path in state_changing_paths(role):
                for suffix in (["?"], ["--help"], ["-h"]):
                    if suffix != ["?"] and path in HELP_FLAG_EXEMPT:
                        continue
                    tokens = list(path) + suffix
                    with self.subTest(role=role, tokens=tokens):
                        self.assert_help_only(g.match(tokens, role), tokens, role)
                        checked += 1
        self.assertGreater(checked, 40)

    def test_help_command_is_help_only_for_every_state_changing_command(self):
        for role in ROLES:
            for path in state_changing_paths(role):
                tokens = ["help"] + list(path)
                with self.subTest(role=role, tokens=tokens):
                    result = g.match(tokens, role)
                    self.assertNotEqual(result.get("status"), "shell", tokens)
                    if result.get("status") == "ok":
                        self.assertIn(result.get("action"), HELP_ACTIONS, tokens)

    def test_audit_examples_show_help_instead_of_failing(self):
        for role in ROLES:
            for tokens in (["system", "update", "product", "--help"],
                           ["system", "update", "engine", "--help"],
                           ["system", "update", "product", "-h"]):
                with self.subTest(role=role, tokens=tokens):
                    result = g.match(tokens, role)
                    self.assert_help_only(result, tokens, role)
                    text = result["message"]
                    self.assertIn("system update", text)
                    self.assertNotIn("do not use --options", text)

    def test_wrong_option_points_to_help_not_to_the_state_changing_command(self):
        checked = 0
        for role in ROLES:
            for path in state_changing_paths(role):
                tokens = list(path) + ["--bogus"]
                command = " ".join(path)
                with self.subTest(role=role, tokens=tokens):
                    result = g.match(tokens, role)
                    self.assertEqual(result.get("status"), "error", repr(result)[:200])
                    self.assertEqual(result.get("exit_code"), 2)
                    message = result["message"]
                    self.assertIn("Unknown input: --bogus", message)
                    self.assertIn("help " + command, message)
                    self.assertNotIn("Run:\n  %s\n" % command, message)
                    self.assertIn("Nothing was changed.", message)
                    checked += 1
        self.assertGreater(checked, 20)

    def test_a_help_request_reaches_no_handler(self):
        """Every command enters through drlink_cli: a help request ends there, before the shell or the control plane."""
        commands = (
            ("system", "update", "product"),
            ("system", "update", "engine"),
            ("system", "restore"),
            ("system", "pause"),
            ("system", "restart"),
            ("system", "resume"),
            ("system", "synchronize"),
            ("system", "rollback"),
            ("system", "apply", "configuration"),
            ("set", "remote-access", "disabled"),
            ("set", "ai-access", "disabled"),
            ("unset", "ai-identity"),
            ("unset", "managed-host"),
        )
        reached = AssertionError("a help request reached a handler")
        for role in ROLES:
            for path in commands:
                cmd = CATALOG.find(list(path))
                self.assertIsNotNone(cmd, path)
                for flag in ("--help", "-h"):
                    with self.subTest(role=role, path=path, flag=flag), \
                            mock.patch.object(drlink_cli, "read_role", return_value=role), \
                            mock.patch.object(drlink_cli, "read_inventory", return_value={}), \
                            mock.patch.object(drlink_cli.os, "execvp", side_effect=reached), \
                            mock.patch.object(drlink_control_cli, "main", side_effect=reached), \
                            contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                        code = drlink_cli.main(["frpctl", *path, flag])
                        if CATALOG.role_allows(cmd["roles"], role):
                            self.assertEqual(code, 0, err.getvalue())
                            self.assertIn("Usage:", out.getvalue())
                            self.assertIn(" ".join(path), out.getvalue())
                        else:
                            # Other role's command: ownership guidance, still no handler.
                            self.assertEqual(code, 1)
                            self.assertTrue(err.getvalue().strip())

    def test_read_only_commands_keep_a_plain_rejection_and_gain_help(self):
        # show status is not state changing: --help is help, a wrong option still names the command to run.
        for role in ROLES:
            result = g.match(["show", "status", "--help"], role)
            self.assert_help_only(result, ["show", "status", "--help"], role)
            wrong = g.match(["show", "status", "--bogus"], role)
            self.assertEqual(wrong.get("status"), "error")
            self.assertIn("Run:\n  show status", wrong["message"])

    def test_help_command_accepts_its_own_help_flag(self):
        # `help --help` / `help -h` is a help request, not an "unknown --option" error.
        for role in ROLES:
            question = g.match(["help", "?"], role)
            for flag in ("--help", "-h"):
                with self.subTest(role=role, flag=flag):
                    result = g.match(["help", flag], role)
                    self.assertEqual(result.get("status"), "ok", result)
                    self.assertEqual(result.get("action"), "context_help", result)
                    self.assertEqual(result.get("message"), question.get("message"))
                    self.assertNotIn("do not use --options", result.get("message", ""))

    def test_root_help_flag_and_uninstall_help_are_unchanged(self):
        self.assertEqual(g.match(["--help"], "server").get("status"), "unknown")
        self.assertEqual(g.match(["-h"], "client").get("status"), "unknown")
        result = g.match(["system", "uninstall", "--help"], "server")
        # Not rewritten into context help: the uninstaller's documented help path is preserved.
        self.assertNotEqual(result.get("message", "").count("do not use --options"), 1, result)


if __name__ == "__main__":
    unittest.main()
