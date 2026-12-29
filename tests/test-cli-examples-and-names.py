#!/usr/bin/env python3
"""What the help shows can be typed, every choice says what it does, and a name
in another letter case never changes the stored object."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_runtime_policy as runtime_policy  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
import frp_access_control as access  # noqa: E402
import frp_cli_catalog as catalog  # noqa: E402
import frp_ctl_grammar as grammar  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError, normalize_object_value  # noqa: E402

ROWS = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))


class Examples(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-examples-")
        self.addCleanup(tmp.cleanup)
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)

    def run_cli(self, line):
        words = re.sub(r"'([^']*)'", r"\1", line).split()
        handler = {"set": cli.handle_set, "show": cli.handle_show, "test": cli.handle_test}[words[0]]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return handler(self.plane, words[1:]), out.getvalue()

    def test_every_example_is_accepted_by_the_grammar(self):
        for row in ROWS:
            role = "client" if row["roles"] == "client" else "server"
            for example in row["examples"]:
                self.assertFalse(re.search(r"[\[\]|]", example), example)
                answer = grammar.match(re.sub(r"<[^>]+>", "7", example).split(), role)
                self.assertEqual(answer.get("status"), "ok", (example, answer))

    def test_the_notice_after_an_agent_change_names_commands_of_the_server(self):
        named = [line.split()[1:] for line in access.PUBLIC_EXPOSURE_LINES if line.strip().startswith(("drlink ", "set ", "show "))]
        self.assertTrue(named)
        for words in named:
            self.assertEqual(grammar.match(words, "server").get("status"), "ok", words)
        self.assertNotIn("PUBLIC", "\n".join(access.PUBLIC_EXPOSURE_LINES), "the Agent does not know the policy")

    def test_examples_of_objects_and_rules_do_what_they_say(self):
        for line in ("set network-object office-admin type ip value 203.0.113.10",
                     "set network-object vpn-admin type ip value 203.0.113.11",
                     "set network-object partner-office type cidr value 198.51.100.0/24",
                     "set network-object ubuntu-prod type ip value 10.0.0.5",
                     "set network-object github type fqdn value github.com"):
            self.assertEqual(self.run_cli(line)[0], 0, line)
        done = 0
        wanted = {("set", r) for r in ("network-object", "network-group", "service-object", "service-group",
                                       "remote-access", "internet-access")} | {
                      ("test", "remote-access"), ("test", "internet-access")}
        for row in ROWS:
            if tuple(row["path"]) not in wanted:
                continue
            for example in row["examples"]:
                if "<" in example or len(example.split()) < 5:
                    continue
                if "mode whitelist" in example and "remote-access" in example:
                    continue    # the policy of this test is a blacklist; the next test covers it
                opens = "mode blacklist" in example  # allows what no Rule blocks, so it asks
                with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "yes"} if opens else {}):
                    code, text = self.run_cli(example)
                self.assertEqual(code, 0, (example, text)); done += 1
        self.assertGreaterEqual(done, 9)

    def test_the_example_of_a_rule_that_ends_is_a_whitelist_rule(self):
        self.run_cli("set network-object partner-office type cidr value 198.51.100.0/24")
        self.run_cli("set network-object ubuntu-prod type ip value 10.0.0.5")
        for resource in ("remote-access", "internet-access"):
            lines = [e for r in ROWS if r["path"] == ["set", resource] for e in r["examples"] if "expires" in e]
            self.assertTrue(lines)
            for line in lines:
                self.assertIn("mode whitelist", line)
        line = next(e for r in ROWS if r["path"] == ["set", "remote-access"] for e in r["examples"] if "expires" in e)
        self.assertEqual(self.run_cli(line)[0], 0)

    def test_a_name_in_another_letter_case_changes_nothing(self):
        self.run_cli("set network-object office type ip value 203.0.113.10")
        self.run_cli("set service-object Web type tcp port 8080")
        with self.assertRaisesRegex(ControlPlaneError, r"'office' already exists(.|\n)*set network-object office"):
            self.run_cli("set network-object OFFICE type ip value 203.0.113.99")
        with self.assertRaisesRegex(ControlPlaneError, "'Web' already exists"):
            self.run_cli("set service-object web type tcp port 9090")
        self.assertIn("203.0.113.10", self.run_cli("show network-object office")[1])
        self.assertIn("8080", self.run_cli("show service-object Web")[1])
        self.assertEqual(self.run_cli("set network-object office type ip value 203.0.113.12")[0], 0)

    def test_values_that_can_never_match_are_refused(self):
        for kind, value in (("host", "0.0.0.0"), ("host", "::"), ("host", "fe80::1%eth0"), ("fqdn", "192.0.2.1")):
            with self.assertRaises(ControlPlaneError, msg=value):
                normalize_object_value(kind, value)
        self.assertEqual(normalize_object_value("host", "::ffff:192.0.2.1"), "192.0.2.1")
        self.assertEqual(normalize_object_value("host", "2001:db8::1"), "2001:db8::1")
        self.assertEqual(normalize_object_value("fqdn", "3.example.com"), "3.example.com")

    def test_an_ipv4_visitor_is_the_same_visitor_in_both_notations(self):
        for parse in (runtime_policy.parse_remote_addr, access.parse_remote_addr):
            for text in ("192.0.2.1:443", "[::ffff:192.0.2.1]:443", "192.0.2.1"):
                self.assertEqual(parse(text), "192.0.2.1", (parse.__module__, text))
            self.assertEqual(parse("[2001:db8::1]:443"), "2001:db8::1")


class Help(unittest.TestCase):
    def test_every_fixed_choice_says_what_it_does(self):
        for command in catalog.COMMANDS:
            for arg in command["args"][:1] + command["args"][1:2]:
                if isinstance(arg["complete"], (list, tuple)) and len(arg["complete"]) > 1:
                    for choice in arg["complete"]:
                        self.assertTrue(catalog.choice_summary(command["path"], choice), (command["path"], choice))

    def test_every_field_says_what_to_enter(self):
        for command in catalog.COMMANDS:
            for field, choices in (command.get("tail_fields") or {}).items():
                if choices is None:
                    self.assertNotEqual(catalog.field_summary(command["path"], field), "value", (command["path"], field))

    def test_help_without_hosts_still_explains_the_command(self):
        for words in (["set", "managed-host"], ["show", "managed-host"]):
            text = grammar.match(words + ["?"], "server")["message"]
            self.assertIn("Usage:", text)
            self.assertIn("(no Managed Hosts)", text)
        self.assertIn("Risk: security_change", grammar.match(["system", "execution", "?"], "server")["message"])

    def test_the_documents_name_every_command(self):
        for name in ("CLI_REFERENCE.md", "DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md"):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            missing = [" ".join(r["path"]) for r in ROWS if " ".join(r["path"]) not in text]
            self.assertEqual(missing, [], name)


if __name__ == "__main__":
    unittest.main()
