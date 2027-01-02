#!/usr/bin/env python3
"""U-013: consistent CLI navigation / help / destructive-label semantics.

Contract (general CLI UX standard):
  * `?`  shows context help for the current prompt and keeps the current step.
  * `0`  goes back to the previous menu (submenus) and never silently exits;
         at a top-level menu there is no previous menu, so the prompt stays and
         says which number exits.
  * "This command is destructive." is printed only for commands that really
    destroy or irreversibly remove state; every other state-changing command
    prints an exact "Impact:" description instead.
  * Error guidance is context aware: top menu names Exit, submenus name Back/0,
    Wizards name Cancel/0, and nothing tells an operator to "Choose Back/Cancel"
    at a prompt that has neither.
Uses isolated fixtures only; never mutates a live host.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog  # noqa: E402
import drlink_v24_wizard as wiz  # noqa: E402
from frp_ctl_grammar import (  # noqa: E402
    ParseError,
    _catalog_next_path_tokens,
    _role_argument_completion,
    completion_candidates,
    context_help,
    match,
    tokenize,
)

CTL = ROOT / "tools" / "frpctl"

# Besides every `irreversible` command, these delete/overwrite state too:
# policy resets remove all rules; restore replaces the whole server state.
REAL_DESTRUCTIVE_EXTRA = {
    ("unset", "remote-access", "policy"),
    ("unset", "internet-access", "policy"),
    ("unset", "ai-access", "policy"),
    ("system", "restore"),
}


def _cmd(*path):
    for row in catalog.COMMANDS:
        if tuple(row["path"]) == tuple(path):
            return row
    raise AssertionError("missing command %r" % (path,))


class DestructiveLabel(unittest.TestCase):
    def test_setting_change_is_not_called_destructive(self):
        text = catalog.command_help(_cmd("set", "network-object"))
        self.assertNotIn("This command is destructive.", text)
        self.assertIn("Impact:", text)

    def test_only_real_destructive_commands_carry_label_others_get_impact(self):
        for row in catalog.COMMANDS:
            text = catalog.command_help(row)
            really = (row["risk"] == "irreversible"
                      or tuple(row["path"]) in REAL_DESTRUCTIVE_EXTRA)
            if really:
                self.assertIn("This command is destructive.", text, row["path"])
            else:
                self.assertNotIn("This command is destructive.", text, row["path"])
            if row["destructive"] and not really:
                self.assertIn("Impact:", text, row["path"])

    def test_real_destructive_commands_keep_label(self):
        for path in (("unset", "network-object"), ("unset", "managed-host"),
                     ("system", "uninstall"), ("unset", "ai-identity")):
            self.assertIn("This command is destructive.",
                          catalog.command_help(_cmd(*path)), path)

    def test_impact_text_is_specific_not_generic_boilerplate(self):
        impacts = set()
        for path in (("set", "network-object"), ("set", "internet-access"),
                     ("system", "restart"), ("system", "update", "product")):
            text = catalog.command_help(_cmd(*path))
            m = re.search(r"^Impact: (.+)$", text, re.M)
            self.assertIsNotNone(m, path)
            self.assertGreater(len(m.group(1)), 20, path)
            impacts.add(m.group(1))
        self.assertGreaterEqual(len(impacts), 3)

    def test_root_help_leaves_the_destructive_label_to_each_command(self):
        # The list that was here named commands that only change a setting. It is gone; the help of
        # each command says it (the tests above).
        for role in ("server", "client"):
            text = catalog.root_help(role)
            self.assertIn("unset", text)
            self.assertNotRegex(text, r"(?i)destructive")


class NavigationSemantics(unittest.TestCase):
    def test_classify_question_mark_is_help_everywhere(self):
        for key in ("client", "server", "server.system", "client.agent"):
            kind, _entry = catalog.navigation_classify(key, "?")
            self.assertEqual(kind, "help", key)

    def test_zero_is_back_in_submenus(self):
        for key in ("server.system", "client.agent", "server.hosts"):
            kind, entry = catalog.navigation_classify(key, "0")
            self.assertEqual(kind, "back", key)
            self.assertIsNotNone(entry, key)
            self.assertEqual(entry[3], "back", key)

    def test_zero_is_not_exit_at_top_menu(self):
        for key in ("client", "server"):
            kind, entry = catalog.navigation_classify(key, "0")
            self.assertEqual(kind, "top", key)
            self.assertIsNone(entry, key)
        self.assertEqual(catalog.navigation_classify("both", "0"), ("invalid", None))

    def test_digits_and_garbage(self):
        kind, entry = catalog.navigation_classify("server", "7")
        self.assertEqual((kind, entry[0]), ("select", "server_system"))
        self.assertEqual(catalog.navigation_classify("server", "99")[0], "invalid")
        self.assertEqual(catalog.navigation_classify("server", "abc")[0], "invalid")
        self.assertEqual(catalog.navigation_classify("server", "")[0], "invalid")

    def test_help_and_zero_are_no_menu_entries(self):
        self.assertIsNone(catalog.navigation_resolve("server", "?"))
        self.assertIsNone(catalog.navigation_resolve("server", "0"))

    def test_menus_advertise_help_and_back(self):
        top = catalog.render_navigation_menu("server")
        sub = catalog.render_navigation_menu("server.system")
        self.assertIn("? Help", top)
        self.assertNotIn("0 Back", top)
        self.assertIn("? Help", sub)
        self.assertIn("0 Back", sub)

    def test_help_text_is_context_specific(self):
        top = catalog.navigation_help("server")
        sub = catalog.navigation_help("server.system")
        self.assertIn("?", top)
        self.assertIn("9", top)  # Exit number of the server top menu
        self.assertNotIn("0 returns", top.replace("0 does not", ""))
        self.assertIn("0", sub)
        self.assertIn("previous menu", sub)
        self.assertIn("Uninstall Data Relay Link", sub)

    def test_invalid_message_is_context_aware(self):
        top = catalog.navigation_invalid_message("server", "zzz")
        self.assertIn("1-9", top)
        self.assertIn("Exit", top)
        self.assertNotIn("Back/Cancel", top)
        sub = catalog.navigation_invalid_message("server.system", "zzz")
        self.assertIn("1-%d" % len(catalog.NAVIGATION_TREE["server.system"]), sub)
        self.assertIn("0", sub)
        self.assertNotIn("Back/Cancel", sub)

    def test_command_paste_message_is_context_aware(self):
        top = catalog.navigation_invalid_message("server", "show status")
        self.assertIn("looks like a DRLink command", top)
        self.assertIn("Exit", top)
        self.assertNotIn("Back/Cancel", top)
        sub = catalog.navigation_invalid_message("server.system", "show status")
        self.assertIn("0", sub)
        self.assertNotIn("Back/Cancel", sub)


class PublicCommandInventory(unittest.TestCase):
    def test_help_commands_matches_role_and_hidden_catalog_inventory(self):
        for role in ("server", "client"):
            text = catalog.commands_help(role)
            for row in catalog.COMMANDS:
                usage = catalog.usage_line(row)
                with self.subTest(role=role, path=row["path"]):
                    allowed = catalog.role_allows(row["roles"], role)
                    advertised = usage in text
                    self.assertEqual(
                        advertised,
                        allowed and not row.get("hidden"),
                        "role-visible help mismatch for %s: %s" % (role, usage),
                    )

    def test_every_public_command_path_token_is_reachable_by_tab_for_its_role(self):
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden"):
                continue
            path = row["path"]
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                for index, token in enumerate(path):
                    prefix = " ".join(path[:index]) + (" " if index else "")
                    candidates = completion_candidates(
                        prefix, role, [], {}, [], trailing=True
                    )
                    checked += 1
                    with self.subTest(role=role, path=path, stage=index):
                        self.assertIn(token, candidates, prefix)
        self.assertEqual(checked, 370)

    def test_question_help_exposes_every_public_path_and_role_argument_choice(self):
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden"):
                continue
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                path = row["path"]
                for index in range(1, len(path) + 1):
                    prefix = path[:index]
                    rendered = context_help(prefix, role, [], {})
                    if index < len(path):
                        expected = _catalog_next_path_tokens(prefix, role)
                    else:
                        expected = []
                        if row.get("args"):
                            choices = _role_argument_completion(row, row["args"][0], role)
                            if isinstance(choices, (list, tuple)):
                                expected.extend(str(choice) for choice in choices)
                    with self.subTest(role=role, path=path, stage=index):
                        self.assertTrue(
                            rendered.strip(),
                            "empty ? help at %s" % " ".join(prefix),
                        )
                        for choice in expected:
                            self.assertIn(choice, rendered, (role, prefix, choice))
                    checked += 1
        self.assertEqual(checked, 370)

    def test_question_help_exposes_every_tail_field_and_enum_for_role(self):
        sample = {
            "ai-access-rules": "sample-ai-rule",
            "ai-principals": "sample-identity",
            "clients": "sample-host",
            "groups": "sample-group",
            "local-services": "sample-service",
            "object-groups": "sample-object-group",
            "objects": "sample-object",
            "service-object-names": "sample-service-object",
            "service-groups": "sample-service-group",
            "permission-objects": "sample-permission-object",
            "permission-groups": "sample-permission-group",
        }
        services = {sample["clients"]: ["sample-client-service"]}
        clients = [{"id": sample["clients"], "hostname": "host.invalid"}]
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden") or not row.get("tail_fields"):
                continue
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                tokens = list(row["path"])
                for arg in row.get("args", ()):
                    choices = _role_argument_completion(row, arg, role)
                    if choices == "path":
                        break
                    if isinstance(choices, (list, tuple)):
                        value = choices[0]
                    elif choices == catalog.C_CLIENT:
                        value = sample["clients"]
                    elif choices == catalog.C_CLIENT_SERVICE:
                        value = services[sample["clients"]][0]
                    elif choices in sample:
                        value = sample[choices]
                    else:
                        value = "fresh-selector"
                    tokens.append(value)
                else:
                    rendered = context_help(tokens, role, [sample["clients"]], clients)
                    for field, values in row["tail_fields"].items():
                        with self.subTest(role=role, path=row["path"], field=field):
                            self.assertIn(field, rendered)
                            if isinstance(values, list):
                                for value in values:
                                    self.assertIn(str(value), rendered)
                        checked += 1
        self.assertEqual(checked, 46)

    def test_question_help_exposes_every_positional_argument_stage(self):
        sample = {
            "ai-access-rules": "sample-ai-rule",
            "ai-principals": "sample-identity",
            "clients": "sample-host",
            "groups": "sample-group",
            "local-services": "sample-service",
            "object-groups": "sample-object-group",
            "objects": "sample-object",
        }
        clients = [{"id": sample["clients"], "hostname": "host.invalid"}]
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden"):
                continue
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                tokens = list(row["path"])
                for arg in row.get("args", ()):
                    choices = _role_argument_completion(row, arg, role)
                    rendered = context_help(tokens, role, [sample["clients"]], clients)
                    with self.subTest(role=role, path=row["path"], arg=arg["name"]):
                        self.assertTrue(rendered.strip())
                        if isinstance(choices, (list, tuple)):
                            for choice in choices:
                                self.assertIn(str(choice), rendered)
                        elif choices == catalog.C_CLIENT:
                            self.assertIn(sample["clients"], rendered)
                        else:
                            self.assertTrue(
                                "Usage:" in rendered or "Additional form:" in rendered,
                                rendered,
                            )
                    checked += 1
                    if choices == "path":
                        break
                    if isinstance(choices, (list, tuple)):
                        value = choices[0]
                    elif choices == catalog.C_CLIENT:
                        value = sample["clients"]
                    elif choices == catalog.C_CLIENT_SERVICE:
                        value = "sample-client-service"
                    elif choices in sample:
                        value = sample[choices]
                    else:
                        value = "fresh-selector"
                    tokens.append(value)
        self.assertEqual(checked, 101)

    def test_public_positional_selector_candidates_match_role_and_acceptance(self):
        sample = {
            "ai-access-rules": "sample-ai-rule",
            "ai-principals": "sample-identity",
            "clients": "sample-host",
            "groups": "sample-group",
            "local-services": "sample-service",
            "object-groups": "sample-object-group",
            "objects": "sample-object",
            "service-object-names": "sample-service-object",
            "service-groups": "sample-service-group",
            "permission-objects": "sample-permission-object",
            "permission-groups": "sample-permission-group",
            "remote-access-rules": "sample-remote-rule",
            "internet-access-rules": "sample-internet-rule",
        }
        inventory = {
            catalog.C_REMOTE_RULE: [sample["remote-access-rules"]],
            catalog.C_INTERNET_RULE: [sample["internet-access-rules"]],
            catalog.C_AI_RULE: [sample["ai-access-rules"]],
            catalog.C_AI_PRINCIPAL: [sample["ai-principals"]],
            catalog.C_OBJECT: [sample["objects"]],
            catalog.C_OBJECT_GROUP: [sample["object-groups"]],
            catalog.C_SERVICE_OBJECT: [sample["service-object-names"]],
            catalog.C_SERVICE_GROUP: [sample["service-groups"]],
            catalog.C_PERMISSION_OBJECT: [sample["permission-objects"]],
            catalog.C_PERMISSION_GROUP: [sample["permission-groups"]],
        }
        services = {sample["clients"]: ["sample-client-service"]}
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden"):
                continue
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                prefix_tokens = list(row["path"])
                for index, arg in enumerate(row.get("args", ())):
                    choices = _role_argument_completion(row, arg, role)
                    if choices == "path":
                        # Path candidates are filesystem-dependent and have their
                        # own completion behavior; do not manufacture file state here.
                        break
                    if isinstance(choices, (list, tuple)):
                        expected = choices[0]
                    elif choices == catalog.C_CLIENT_SERVICE:
                        expected = services[sample["clients"]][0]
                    elif choices in sample:
                        expected = sample[choices]
                    else:
                        expected = "fresh-selector"
                    line = " ".join(prefix_tokens) + " "
                    candidates = completion_candidates(
                        line,
                        role,
                        [sample["clients"]],
                        services,
                        [sample["local-services"]],
                        trailing=True,
                        groups=[sample["groups"]],
                        inventory=inventory,
                    )
                    tokens = prefix_tokens + [expected]
                    with self.subTest(role=role, path=row["path"], arg=index):
                        if choices is not None:
                            self.assertIn(expected, candidates, line)
                        parsed = match(tokens, role)
                        self.assertNotEqual(parsed.get("status"), "error", parsed)
                    checked += 1
                    prefix_tokens.append(expected)
        self.assertGreater(checked, 25)

    def test_tail_fields_and_enumerated_values_are_reachable_by_tab(self):
        sample = {
            "ai-access-rules": "sample-ai-rule",
            "ai-principals": "sample-identity",
            "clients": "sample-host",
            "groups": "sample-group",
            "local-services": "sample-service",
            "object-groups": "sample-object-group",
            "objects": "sample-object",
        }
        inventory = {
            catalog.C_AI_RULE: [sample["ai-access-rules"]],
            catalog.C_AI_PRINCIPAL: [sample["ai-principals"]],
            catalog.C_OBJECT: [sample["objects"]],
            catalog.C_OBJECT_GROUP: [sample["object-groups"]],
        }
        names = [sample["clients"]]
        services = {sample["clients"]: ["sample-client-service"]}
        checked = 0
        for row in catalog.COMMANDS:
            if row.get("hidden") or not row.get("tail_fields"):
                continue
            for role in ("server", "client"):
                if not catalog.role_allows(row["roles"], role):
                    continue
                prefix = list(row["path"])
                for arg in row.get("args", ()):
                    choices = _role_argument_completion(row, arg, role)
                    if choices == "path":
                        break
                    if isinstance(choices, (list, tuple)):
                        value = choices[0]
                    elif choices == catalog.C_CLIENT_SERVICE:
                        value = services[names[0]][0]
                    elif choices in sample:
                        value = sample[choices]
                    else:
                        value = "fresh-selector"
                    prefix.append(value)
                else:
                    line = " ".join(prefix)
                    fields = completion_candidates(
                        line + " ", role, names, services, [sample["local-services"]],
                        trailing=True, groups=[sample["groups"]], inventory=inventory,
                    )
                    for field, values in row["tail_fields"].items():
                        with self.subTest(role=role, path=row["path"], field=field):
                            self.assertIn(field, fields, line)
                            checked += 1
                            if isinstance(values, list):
                                enum = completion_candidates(
                                    line + " " + field + " ", role, names, services,
                                    [sample["local-services"]], trailing=True,
                                    groups=[sample["groups"]], inventory=inventory,
                                )
                                for value in values:
                                    self.assertIn(value, enum, (line, field))
        self.assertEqual(checked, 46)

    def test_quoted_paths_with_spaces_remain_one_argument_and_bad_quotes_fail_closed(self):
        cases = (
            ('test configuration "Bundle Drafts/current bundle.json"', "server"),
            ('system apply configuration "Bundle Drafts/current bundle.json"', "client"),
            ('system backup "Backup Files/nightly copy.tar.gz"', "server"),
        )
        for line, role in cases:
            with self.subTest(line=line):
                tokens = tokenize(line)
                self.assertEqual(tokens[-1], line.split('"', 1)[1].rsplit('"', 1)[0])
                self.assertNotEqual(match(tokens, role).get("status"), "error")
        with self.assertRaises(ParseError):
            tokenize('test configuration "Bundle Drafts/current bundle.json')


class WizardSemantics(unittest.TestCase):
    def _io(self, answers):
        out = []
        return wiz.ScriptedIO(answers, out=out), out

    def test_choice_question_mark_helps_and_stays(self):
        io, out = self._io(["?", "2"])
        picked = wiz._ask_choice(io, "Pick one", ["alpha", "beta"])
        self.assertEqual(picked, "beta")
        text = "".join(out)
        self.assertIn("Wizard help", text)
        self.assertEqual(len(re.findall(r"^\s*1\) alpha$", text, re.M)), 2, text)  # menu re-rendered, step kept

    def test_choice_zero_and_c_cancel(self):
        for token in ("0", "c", "cancel"):
            io, out = self._io([token])
            with self.assertRaises(wiz.WizardCancelled):
                wiz._ask_choice(io, "Pick one", ["alpha", "beta"])

    def test_choice_menu_advertises_help_and_cancel(self):
        io, out = self._io(["1"])
        wiz._ask_choice(io, "Pick one", ["alpha", "beta"])
        text = "".join(out)
        self.assertIn("? Help", text)
        self.assertIn("0) Cancel", text)

    def test_text_question_mark_helps_and_stays(self):
        io, out = self._io(["?", "value1"])
        got = wiz._ask_text(io, "Name", help_text="Use letters and digits only.")
        self.assertEqual(got, "value1")
        text = "".join(out)
        self.assertIn("Use letters and digits only.", text)
        self.assertEqual(text.count("Name: "), 2)

    def test_text_question_mark_without_custom_help_still_helps(self):
        io, out = self._io(["?", "x"])
        wiz._ask_text(io, "Name")
        self.assertIn("Wizard help", "".join(out))

    def test_text_zero_cancels_only_when_not_a_valid_value_context(self):
        io, _ = self._io(["0"])
        with self.assertRaises(wiz.WizardCancelled):
            wiz._ask_text(io, "Name")

    def test_yes_no_question_mark_helps_and_stays(self):
        io, out = self._io(["?", "y"])
        self.assertTrue(wiz._ask_yes_no(io, "Apply"))
        self.assertIn("Wizard help", "".join(out))

    def test_yes_no_zero_is_cancel_not_no(self):
        io, _ = self._io(["0"])
        with self.assertRaises(wiz.WizardCancelled):
            wiz._ask_yes_no(io, "Apply")

    def test_command_paste_message_does_not_name_missing_back(self):
        io, out = self._io(["show status", "1"])
        wiz._ask_choice(io, "Pick one", ["alpha", "beta"])
        text = "".join(out)
        self.assertIn("looks like a DRLink command", text)
        self.assertNotIn("Choose Back/Cancel", text)
        self.assertIn("Cancel", text)
        self.assertIn("No changes were applied.", text)


def _make_trees(base: Path):
    client = base / "client"
    server = base / "server"
    (client / "etc/frp").mkdir(parents=True)
    (client / "etc/drlink").mkdir(parents=True)
    (client / "etc/frp/client-state.json").write_text(
        '{"schema_version":1,"allocator_url":"https://127.0.0.1:9/enroll",'
        '"frp_server":"203.0.113.10","frp_server_port":443,"hostname":"ctl-client",'
        '"machine_id":"00112233445566778899aabbccddeeff","host_id":"ctl-client-00112233",'
        '"services":{}}\n')
    (client / "etc/drlink/version").write_text("PROJECT_VERSION=1.4.0\nFRP_VERSION=0.72.1\n")
    (server / "etc/drlink").mkdir(parents=True)
    (server / "var/lib/drlink").mkdir(parents=True)
    (server / "etc/drlink/config.json").write_text(
        '{"public_ip":"203.0.113.10","public_host":"203.0.113.10","control_port":443,'
        '"port_start":6000,"port_end":6098,"listen_port":6099,'
        '"allocator_public_url":"https://203.0.113.10:6099/enroll",'
        '"registry_file":"/var/lib/drlink/registry.json"}\n')
    (server / "var/lib/drlink/registry.json").write_text(
        '{"schema_version":2,"reserved":[],"clients":{}}\n')
    (server / "etc/drlink/version").write_text("PROJECT_VERSION=1.4.0\nFRP_VERSION=0.72.1\n")
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from drlink_control_plane import ControlPlane;"
        "p = ControlPlane(sys.argv[2]); p.close()"
    )
    subprocess.run([sys.executable, "-c", code, str(ROOT / "lib"), str(server)], check=True)
    return client, server


def _run_repl(tree: Path, lines, home: Path):
    env = dict(os.environ)
    for key in [k for k in env if k.startswith("FRP_CTL_TEST") or k.startswith("FRP_CLIENT_TEST")]:
        env.pop(key)
    env.update({
        "FRP_CTL_FORCE_DRLINK": "1",
        "FRP_CTL_CMD_NAME": "drlink",
        "FRP_CTL_BIN_DIR": str(ROOT / "tools"),
        "FRP_CLIENT_LIB": str(ROOT / "lib/frp-client-common.sh"),
        "FRP_SKIP_SYSTEMD": "1",
        "HOME": str(home),
        "FRP_CTL_TEST_ROOT": str(tree),
        "FRP_DEPLOY_TEST_ROOT": str(tree),
        "FRP_CLIENT_TEST_ROOT": str(tree),
        "FRP_CTL_TEST_INPUT": "\n".join(lines) + "\n",
        "FRP_CTL_DRY_RUN": "1",
    })
    proc = subprocess.run([str(CTL)], env=env, capture_output=True, text=True, timeout=120)
    return proc.returncode, proc.stdout + proc.stderr


class FrpctlMenuBehaviour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        base = Path(cls._tmp.name)
        (base / "home").mkdir()
        cls.home = base / "home"
        cls.client, cls.server = _make_trees(base)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_top_menu_question_mark_shows_help_and_stays(self):
        rc, out = _run_repl(self.server, ["menu", "?", "9", "exit"], self.home)
        self.assertIn("Menu help", out)
        self.assertEqual(len(re.findall(r"^1\) Managed Hosts$", out, re.M)), 2, out)  # menu re-rendered (help text lists items indented, not counted)
        self.assertNotIn("ERROR: select a valid menu number", out)

    def test_top_menu_zero_stays_and_names_exit(self):
        rc, out = _run_repl(self.server, ["menu", "0", "9", "exit"], self.home)
        self.assertIn("top menu", out.lower())
        self.assertRegex(out, r"(?i)enter 9 to exit")
        self.assertEqual(out.count("1) Managed Hosts"), 2, out)

    def test_submenu_zero_goes_back_to_previous_menu(self):
        rc, out = _run_repl(self.server, ["menu", "7", "0", "9", "exit"], self.home)
        # System submenu rendered once, then the top menu again after `0`.
        self.assertEqual(out.count("Uninstall Data Relay Link"), 1, out)
        self.assertEqual(out.count("1) Managed Hosts"), 2, out)

    def test_submenu_question_mark_stays_in_submenu(self):
        rc, out = _run_repl(self.server, ["menu", "7", "?", "0", "9", "exit"], self.home)
        self.assertIn("Menu help", out)
        self.assertEqual(out.count("Uninstall Data Relay Link"), 3, out)  # menu+help+menu

    def test_submenu_error_guidance_names_zero_not_back_cancel(self):
        rc, out = _run_repl(self.server, ["menu", "7", "show status", "0", "9", "exit"], self.home)
        self.assertIn("looks like a DRLink command", out)
        self.assertNotIn("Choose Back/Cancel", out)
        self.assertRegex(out, r"(?i)0 .*previous menu|previous menu.*0")

    def test_top_error_guidance_names_exit(self):
        rc, out = _run_repl(self.server, ["menu", "zzz", "9", "exit"], self.home)
        self.assertRegex(out, r"(?i)select 1-9")
        self.assertIn("Exit", out)

    def test_client_menu_uses_same_semantics(self):
        rc, out = _run_repl(self.client, ["menu", "1", "0", "?", "6", "exit"], self.home)
        self.assertIn("Menu help", out)
        self.assertIn("Choose a service or enter a new name; the Review comes before Apply.", out)
        self.assertIn("Choose a service of this Agent and delete it after confirmation.", out)
        self.assertEqual(len(re.findall(r"^1\) Remote Services$", out, re.M)), 3, out)  # initial, after 0 (back), after ? (stay)

    def test_remote_services_menu_explains_create_and_manage_choices(self):
        text = catalog.render_navigation_menu("client.remote_services")
        self.assertIn("View configured services and their activation status", text)
        self.assertIn("Choose a service or enter a new name; the Review comes before Apply.", text)
        self.assertIn("Choose a service of this Agent and delete it after confirmation.", text)

    def test_every_menu_is_reached_and_every_kind_can_be_deleted(self):
        reached, todo = set(), ["client", "server"]
        while todo:
            key = todo.pop()
            if key not in reached:
                reached.add(key)
                todo += [entry[4] for entry in catalog.NAVIGATION_TREE[key] if entry[3] == "submenu"]
        self.assertEqual(set(catalog.NAVIGATION_TREE), reached)
        offered = {entry[4] for rows in catalog.NAVIGATION_TREE.values() for entry in rows if entry[3] == "command"}
        for kind in ("network-object", "network-group", "service-object", "service-group", "permission-object",
                     "permission-group", "remote-access", "internet-access", "ai-access", "ai-identity"):
            self.assertIn("unset " + kind, offered)
        self.assertLessEqual({"set proxy", "unset proxy", "show proxy", "system execution",
                              "system update rollback", "system update check-rollback"}, offered)
        for role in ("client", "server"):
            text = catalog.domain_help("system", role)
            for command in ("system execution", "system history", "system clear"):
                self.assertIn("  " + command + "\n", text)

    def test_a_menu_deletion_goes_to_the_command_that_lists_the_names(self):
        source = (ROOT / "tools/frpctl").read_text(encoding="utf-8")
        start = source.index("frpctl_nav_dispatch_command() {")
        script = ('frpctl_dispatch() { echo "DISPATCH $*"; }; frpctl_read_text() { echo ASKED >&2; return 1; }\n'
                  + source[start:source.index("\n}\n", start) + 3] + 'frpctl_nav_dispatch_command "$1"\n')
        for verb in ("set", "unset"):
            for kind in ("remote-access", "internet-access", "ai-access", "ai-identity", "network-object", "permission-group"):
                done = subprocess.run(["bash", "-c", script, "menu", "%s %s" % (verb, kind)], text=True, capture_output=True,
                                      stdin=subprocess.DEVNULL)
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "DISPATCH %s %s\n" % (verb, kind), ""))
        # A word that would reset the whole policy is no name: the list holds stored names only.
        import drlink_v24_wizard as wizard
        with mock.patch.object(wizard, "_stored_names", return_value=["one", "two"]), \
                mock.patch.object(wizard, "_WIZARD_IO", wizard.ScriptedIO(["policy", "2"])):
            self.assertEqual(wizard.choose_existing(None, "ai-access"), "two")

    def test_agent_and_system_menus_explain_lifecycle_and_diagnostic_actions(self):
        agent = catalog.render_navigation_menu("client.agent")
        system = catalog.render_navigation_menu("client.system")
        for phrase in (
            "Show Agent state and version",
            "Pause the Agent runtime",
            "Restore automatic startup and start the Agent",
            "Restart the Agent runtime",
            "Enable or disable Agent startup after the next boot",
            "Bring this Agent and the Server to the same state",
        ):
            self.assertIn(phrase, agent)
        for phrase in (
            "Show overall product and connection state",
            "Show the configured Server endpoint and connection details",
            "Diagnose local configuration and service health",
            "Collect diagnostic information for support",
            "Show installed product and Relay Engine versions",
            "Update Data Relay Link or Relay Engine",
            "Remove Data Relay Link from this host",
        ):
            self.assertIn(phrase, system)

    def test_autostart_menu_explains_next_boot_effect_without_stopping_runtime(self):
        text = catalog.render_navigation_menu("client.agent.autostart")
        self.assertIn("Show the current startup setting", text)
        self.assertIn("Start the Agent automatically after the next boot", text)
        self.assertIn("Prevent automatic startup after the next boot; the current runtime keeps running", text)

    def test_configuration_menu_explains_bundle_review_apply_and_export(self):
        text = catalog.render_navigation_menu("client.configuration")
        for phrase in (
            "Validate a ConfigurationBundle without applying it",
            "Compare a bundle with the current Agent configuration",
            "Review and apply a validated ConfigurationBundle",
            "Export the current configuration as a ConfigurationBundle",
        ):
            self.assertIn(phrase, text)

    def test_server_access_menus_distinguish_rule_edits_from_global_enforcement(self):
        cases = (
            ("server.remote", "Stop Remote Access; this means DENY ALL", "Create or edit one Remote Access Rule"),
            ("server.internet", "Stop Internet Access; this means DENY ALL", "Create or edit one Internet Access Rule"),
            ("server.ai", "Stop AI Access; this means DENY ALL", "Create or edit one AI Access Rule"),
        )
        for key, global_scope, rule_scope in cases:
            with self.subTest(menu=key):
                text = catalog.render_navigation_menu(key)
                self.assertIn(global_scope, text)
                self.assertIn(rule_scope, text)

    def test_server_inventory_and_system_menus_describe_every_action(self):
        for key in ("server.hosts", "server.network_objects", "server.service_objects", "server.system"):
            with self.subTest(menu=key):
                for _action, label, description, kind, _target in catalog.navigation_entries(key):
                    if kind in ("back", "help", "exit"):
                        continue
                    self.assertTrue(description.strip(), "%s: %s lacks menu guidance" % (key, label))

    def test_server_lifecycle_and_recovery_child_menus_describe_every_action(self):
        for key in (
            "server.hosts.groups", "server.clients.enrollments",
            "server.system.backup", "server.system.updates", "server.system.diagnostics",
            "server.system.revisions",
        ):
            with self.subTest(menu=key):
                for _action, label, description, kind, _target in catalog.navigation_entries(key):
                    if kind in ("back", "help", "exit"):
                        continue
                    self.assertTrue(description.strip(), "%s: %s lacks menu guidance" % (key, label))

    def test_every_navigation_action_has_a_purpose_description(self):
        for key in catalog.NAVIGATION_TREE:
            with self.subTest(menu=key):
                for _action, label, description, kind, _target in catalog.navigation_entries(key):
                    if kind in ("back", "help", "exit"):
                        continue
                    self.assertTrue(description.strip(), "%s: %s lacks menu guidance" % (key, label))

    def test_the_policy_has_the_same_names_in_both_menus(self):
        import drlink_server_setup as setup
        rows = {target: label for _a, label, _d, kind, target in catalog.navigation_entries("server.remote") if kind == "command"}
        states = dict(setup.REMOTE_STATES)
        self.assertEqual({target: rows.get(target) for target in ("set remote-access enabled", "set remote-access disabled", "set remote-access enforcement bypass")},
                         {"set remote-access enabled": states["enabled"], "set remote-access disabled": states["disabled"],
                          "set remote-access enforcement bypass": states["bypassed"]})
        self.assertNotIn("set remote-access enforcement enforce", rows, "the same as applying the rules, under another name")

    def test_a_menu_that_also_edits_says_so(self):
        edits = {"set network-object", "set network-group", "set service-object", "set service-group", "set permission-object", "set permission-group",
                 "set remote-access", "set internet-access", "set ai-access"}
        found = {}
        for rows in catalog.NAVIGATION_TREE.values():
            found.update({target: label for _a, label, _d, kind, target in rows if kind == "command" and target in edits})
        self.assertEqual(set(found), edits)
        for target, label in found.items():
            self.assertRegex(label, r"^Create or edit ", target)

    def test_the_agent_menu_names_each_action_on_ai_execution(self):
        rows = {label: target for _a, label, _d, kind, target in catalog.navigation_entries("client.system.execution") if kind == "command"}
        self.assertEqual(list(rows.values()), ["system execution status", "system execution withdraw", "system execution configure"])
        self.assertIn("client.system.execution", [target for *_row, target in catalog.navigation_entries("client.system")])

    def test_a_backup_is_validated_from_the_menu_and_before_it_is_restored(self):
        rows = [(label, target) for _a, label, _d, _k, target in catalog.navigation_entries("server.system.backup")]
        self.assertEqual([target for _label, target in rows], ["system backup", "validate_backup", "restore_backup", None])

    def test_help_sends_a_server_operator_to_the_server_first(self):
        text = catalog.domain_help("remote-services", "server")
        self.assertLess(text.index("set managed-host <HOST>\n"), text.index("On an Agent Host"))
        self.assertNotIn("Remote Services are owned by Agent Hosts", text)
        connect = next(row for row in catalog.WORKFLOWS if row[0] == "Connect a Managed Host")
        self.assertNotIn("are created on the Agent Host", connect[2])
        text = catalog.domain_help("mcp-server", "server")
        for command in ("system diagnostics mcp", "system certificate status"):
            self.assertIn(command, text)
        bundle = next(row for row in catalog.WORKFLOWS if row[0] == "ConfigurationBundle")
        self.assertEqual([step.split(" drlink")[0] for step in bundle[1]],
                         ["system export configuration", "test configuration", "system apply configuration"])
        self.assertIn("system diff configuration", bundle[2])

    def test_navigation_commands_and_workflows_resolve_to_implementations(self):
        dispatcher = (ROOT / "tools" / "frpctl").read_text()
        for key, rows in catalog.NAVIGATION_TREE.items():
            role = "client" if key.startswith("client") else "server"
            for _action, label, _description, kind, target in rows:
                with self.subTest(menu=key, label=label):
                    if kind == "command":
                        self.assertIsNotNone(catalog.find(target.split(), role), target)
                    elif kind == "workflow":
                        self.assertRegex(dispatcher, r"(?m)^\s*(?:\w+ \| )*%s(?: \| \w+)*\)" % re.escape(target))

    def test_ai_access_help_distinguishes_policy_evaluation_from_live_execution(self):
        impact = catalog._IMPACT_BY_PATH[("system", "execution")]
        workflow = next(row for row in catalog.WORKFLOWS if row[0] == "AI Access lifecycle")
        self.assertIn("does not run an OS operation", impact)
        self.assertIn("set managed-host", workflow[2])
        self.assertIn("authenticated MCP operation", workflow[2])
        self.assertIn("Managed Host Group", workflow[2])

    def test_text_step_help_names_current_step_and_zero_cancels(self):
        rc, out = _run_repl(self.server, ["menu", "1", "5", "2", "?", "0", "0", "0", "9", "exit"], self.home)
        self.assertIn("Input help", out)
        self.assertIn("Current step: New Managed Host Group name", out)
        self.assertIn("stay on this step", out.lower())
        self.assertIn("Cancelled.", out)
        self.assertNotIn("ERROR", out)

    def test_end_of_input_leaves_menu_instead_of_looping(self):
        # No exit command: stdin ends inside a submenu. Must terminate, not spin.
        rc, out = _run_repl(self.server, ["menu", "1"], self.home)
        self.assertLess(out.count("ERROR"), 3, out[-800:])

    def test_scripted_end_of_input_still_leaves_menu_cleanly(self):
        # Input that simply ends (user finished typing) is a normal way to leave.
        rc, out = _run_repl(self.server, ["menu", "1"], self.home)
        self.assertEqual(rc, 0, out[-800:])
        self.assertIn("End of input. Leaving the menu.", out)

    def test_non_tty_menu_without_input_fails_closed(self):
        # stdin is not a TTY and no scripted input exists: nothing can be answered, so a
        # guided/menu command must fail (rc != 0) instead of reporting a clean exit.
        env = dict(os.environ)
        for key in [k for k in env if k.startswith("FRP_CTL_TEST") or k.startswith("FRP_CLIENT_TEST")]:
            env.pop(key)
        env.update({
            "FRP_CTL_FORCE_DRLINK": "1", "FRP_CTL_CMD_NAME": "drlink",
            "FRP_CTL_BIN_DIR": str(ROOT / "tools"),
            "FRP_CLIENT_LIB": str(ROOT / "lib/frp-client-common.sh"),
            "FRP_SKIP_SYSTEMD": "1", "HOME": str(self.home),
            "FRP_CTL_TEST_ROOT": str(self.server), "FRP_DEPLOY_TEST_ROOT": str(self.server),
            "FRP_CLIENT_TEST_ROOT": str(self.server), "FRP_CTL_DRY_RUN": "1",
        })
        for args in (["menu"], ["set", "enrollment", "zero-touch"]):
            proc = subprocess.run([str(CTL)] + args, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=120)
            out = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, "%s: %s" % (args, out[-600:]))
            self.assertIn("no TTY for interactive menu", out)
            self.assertNotIn("End of input. Leaving the menu.", out)

    def test_end_of_input_is_announced_once_and_is_a_normal_exit(self):
        # Ctrl-D / exhausted input at a menu is a normal way to leave (like a shell):
        # say so once, exit 0, never exit silently with a failure status.
        for lines in (["menu"], ["menu", "1"], ["menu", "1", "?"]):
            with self.subTest(lines=lines):
                rc, out = _run_repl(self.server, lines, self.home)
                self.assertEqual(out.count("End of input. Leaving the menu."), 1, out[-800:])
                self.assertEqual(rc, 0, out[-800:])

    def test_no_legacy_valid_menu_number_wording_in_code_paths(self):
        text = (ROOT / "tools/frpctl").read_text(encoding="utf-8")
        self.assertNotIn("select a valid menu number", text)



def _source_frpctl(script: str, lines):
    """Run a snippet with tools/frpctl sourced (functions only) and scripted input."""
    env = dict(os.environ)
    for key in [k for k in env if k.startswith("FRP_CTL_TEST") or k.startswith("FRP_CLIENT_TEST")]:
        env.pop(key)
    env.update({
        "FRP_CTL_SOURCED": "1",
        "FRP_CTL_CMD_NAME": "drlink",
        "FRP_CTL_BIN_DIR": str(ROOT / "tools"),
        "FRP_CTL_TEST_INPUT": "\n".join(lines) + "\n",
    })
    body = 'source "$1"\nfrpctl_invoke() { echo "INVOKED $*"; }\n' + script
    # The scripted-input spool is keyed by PPID (this python process), so give every
    # case its own TMPDIR or a later case would resume a previous case's read offset.
    with tempfile.TemporaryDirectory(prefix="u013-wiz-") as tmp:
        env["TMPDIR"] = tmp
        proc = subprocess.run(["bash", "-c", body, "u013", str(CTL)], env=env,
                              capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout + proc.stderr


class FrpctlWizardPrompts(unittest.TestCase):
    """The Zero-Touch Wizard follows the same ?/0 contract as the menus, driven through the real command."""

    START = ["1", "test-host", "", "", ""]      # Linux, name, no description, no proxy, 1h

    def zero_touch(self, *lines):
        """(exit code, output, the services of the ticket it would issue or None)"""
        with tempfile.TemporaryDirectory(prefix="u013-wiz-") as tmp:
            base = Path(tmp)
            (base / "home").mkdir()
            _client, server = _make_trees(base)
            rc, out = _run_repl(server, ["set enrollment zero-touch", *lines], base / "home")
        match = re.search(r"^SERVICES_JSON (.+)$", out, re.M)
        self.assertEqual(match is None, "DISPATCH frp-create-client" not in out, out)
        return rc, out, None if match is None else json.loads(match.group(1))

    def test_choice_step_question_mark_shows_step_help_and_stays(self):
        rc, out, issued = self.zero_touch(*self.START, "?", "cancel", "exit")
        self.assertIn("Enter the numbers, separated by commas", out)
        self.assertEqual(out.count("Remote Services of test-host"), 3, out)     # asked, help, asked again
        self.assertIn("Cancelled.", out)
        self.assertIsNone(issued)

    def test_choice_step_rejects_unknown_input_instead_of_silent_default(self):
        rc, out, issued = self.zero_touch(*self.START, "9", "cancel", "exit")
        self.assertIn("ERROR:", out)
        self.assertNotIn("SSH port on the host", out)
        self.assertIsNone(issued)

    def test_text_step_help_names_the_step_and_zero_goes_back_one_step(self):
        rc, out, issued = self.zero_touch("1", "?", "0", "cancel", "exit")
        self.assertIn("Type a value and press Enter.", out)
        self.assertEqual(out.count("\nPlatform\n"), 2, out)
        self.assertIsNone(issued)

    def test_back_from_the_second_service_never_keeps_or_repeats_the_first(self):
        # SSH and HTTP; back from the port of HTTP to that of SSH, back to the choice, SSH alone
        rc, out, issued = self.zero_touch(*self.START, "1,2", "2222", "0", "0", "1", "22", "", "1", "exit")
        self.assertEqual([(item["id"], item["local_port"]) for item in issued], [("ssh", 22)], out)

    def test_cancel_at_any_step_issues_nothing(self):
        for lines in (["cancel"], ["1", "cancel"], ["1", "test-host", "cancel"], [*self.START, "1", "cancel"],
                      [*self.START, "1", "", "3"]):
            with self.subTest(lines=lines):
                rc, out, issued = self.zero_touch(*lines, "exit")
                self.assertIn("Cancelled. No enrollment was issued.", out)
                self.assertIsNone(issued)

    def test_end_of_input_inside_wizard_is_announced_and_changes_nothing(self):
        rc, out, issued = self.zero_touch("1", "test-host")
        self.assertIn("End of input. Cancelled.", out)
        self.assertIsNone(issued)

    def test_text_prompt_end_of_input_is_announced_not_silent(self):
        # frpctl_read_text is the prompt layer behind F-013 "Managed Host name": Ctrl-D
        # there must say that the step was cancelled instead of silently vanishing.
        script = 'frpctl_read_text "Managed Host name (? help, 0 or empty cancels): " "" >/dev/null\n' \
                 'frpctl_read_text "Managed Host name (? help, 0 or empty cancels): " "" >/dev/null || echo "RC=$?"'
        rc, out = _source_frpctl(script, ["first"])
        self.assertEqual(out.count("End of input. Cancelled; no changes were applied."), 1, out)
        self.assertIn("RC=1", out)

    def test_every_selection_error_names_the_help_key(self):
        # Terminology consistency: an invalid-number error must always tell the operator
        # about `?` (and the cancel/back key), never just print the valid range.
        text = CTL.read_text(encoding="utf-8")
        bare = [ln.strip() for ln in text.splitlines()
                if "ERROR: select " in ln and "? for help" not in ln]
        self.assertEqual(bare, [], bare)

    def test_submenu_end_of_input_cannot_spin_in_a_continue_loop(self):
        # `read_menu ... || continue` re-reads forever once stdin is closed (Ctrl-D).
        text = CTL.read_text(encoding="utf-8")
        spinning = [ln.strip() for ln in text.splitlines()
                    if "frpctl_read_menu" in ln and ln.rstrip().endswith("|| continue")]
        self.assertEqual(spinning, [], spinning)

    def test_no_raw_select_prompts_remain_outside_the_navigation_loop(self):
        text = CTL.read_text(encoding="utf-8")
        raw = [m.group(0) for m in re.finditer(r'frpctl_read "Select[^"]*"', text)]
        self.assertLessEqual(len(raw), 1, raw)  # only frpctl_nav_loop classifies ?/0 itself


if __name__ == "__main__":
    unittest.main(verbosity=2)
