#!/usr/bin/env python3
"""P1-6 / P1-7 / P2-8 wording contract (help text only; no behavior change).

* Server "Managed Services" and Agent "Remote Services" are the same objects at different scope
  (all Managed Hosts vs this host); show status / system status / system info say what they cover.
* Another role's command shows where it runs and the current role's alternative, and `help <cmd>`
  and `<cmd> ?` agree (no "Unknown help topic" for a command that exists on the other role).
* set ai-access, unset managed-host, test internet-access and the certificate actions say first what
  changes, what is replaced, and what is local only.
* help commands does not point back at itself.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog  # noqa: E402
import frp_ctl_grammar as g  # noqa: E402


def help_of(*path):
    return catalog.command_help(g.CATALOG.find(list(path)))


def first_paragraph_after_summary(text):
    blocks = text.split("\n\n")
    # blocks[0]=title block, [1]=Usage block, [2]=summary, [3]=first extra paragraph
    return blocks[3]


class Terminology(unittest.TestCase):
    def test_managed_services_is_all_hosts_and_remote_services_is_this_host(self):
        managed = help_of("show", "managed-services")
        self.assertIn("Remote Services of ALL Managed Hosts", managed)
        self.assertIn("show remote-services", managed)  # the Agent-side equivalent
        remote = help_of("show", "remote-services")
        self.assertIn("THIS Agent Host only", remote)
        self.assertIn("show managed-services", remote)  # what the Server calls the same objects
        hosts = help_of("show", "managed-hosts")
        self.assertIn("ALL Managed Hosts enrolled with this Server", hosts)

    def test_status_commands_say_what_they_cover(self):
        self.assertIn("THIS host", help_of("show", "status"))
        self.assertIn("system status", help_of("show", "status"))
        self.assertIn("system info", help_of("show", "status"))
        self.assertIn("Server only", help_of("system", "status"))
        self.assertIn("show managed-hosts", help_of("system", "status"))
        self.assertIn("Agent only", help_of("system", "info"))
        self.assertIn("system status", help_of("system", "info"))


class OtherRoleGuidance(unittest.TestCase):
    CASES = (
        # path, current role, expected runnable-role phrase, expected alternative command
        (("system", "synchronize"), "server", "DRLink Agent Host", "show managed-services"),
        (("system", "info"), "server", "DRLink Agent Host", "system status"),
        (("show", "remote-services"), "server", "Agent Host", "show managed-services"),
        (("show", "managed-services"), "client", "DRLink Server", "show remote-services"),
        (("show", "managed-hosts"), "client", "DRLink Server", "show status"),
    )

    def test_question_mark_names_runnable_role_and_alternative(self):
        for path, role, runs_on, alternative in self.CASES:
            with self.subTest(path=path, role=role):
                result = g.match(list(path) + ["?"], role)
                self.assertEqual(result["status"], "role", result)
                message = result["message"]
                self.assertIn(runs_on, message)
                self.assertIn("On this", message)
                self.assertIn(alternative, message)
                self.assertNotIn("Unknown", message)

    def test_help_agrees_with_question_mark(self):
        for path, role, runs_on, alternative in self.CASES:
            with self.subTest(path=path, role=role):
                text = g.help_text(list(path), role)
                self.assertFalse(text.startswith("Unknown help topic:"), text)
                self.assertIn(" ".join(path), text.splitlines()[0])
                self.assertIn(runs_on, text)
                self.assertIn(alternative, text)
                message = g.match(list(path) + ["?"], role)["message"]
                alt_line = [ln for ln in message.splitlines() if ln.startswith("On this")]
                self.assertTrue(alt_line, message)
                self.assertIn(alt_line[0], text)

    def test_diagnostics_scope_on_agent_still_points_at_the_server(self):
        direct = g.help_text(["system", "diagnostics", "mcp"], "client")
        self.assertFalse(direct.startswith("Unknown help topic:"), direct)
        self.assertIn("DRLink Server", direct)


class DecisionFirstHelp(unittest.TestCase):
    def test_set_ai_access_says_one_rule_and_replace_first(self):
        text = help_of("set", "ai-access")
        lead = first_paragraph_after_summary(text)
        self.assertTrue(lead.startswith("Creates or edits ONE rule"), lead)
        self.assertIn("REPLACES the old destination", lead)
        self.assertIn("set ai-access enabled|disabled", lead)
        self.assertIn("every rule", lead)

    def test_unset_managed_host_separates_three_actions(self):
        text = help_of("unset", "managed-host")
        lead = first_paragraph_after_summary(text)
        self.assertIn("Three different actions", lead)
        self.assertIn("retires the Managed Host", lead)
        self.assertIn("removes only that group membership", lead)
        self.assertIn("queues deletion of one Remote Service", lead)
        risk = [ln for ln in text.splitlines() if ln.startswith("Risk:")][0]
        self.assertTrue(risk.startswith("Risk: irreversible"), risk)
        self.assertIn("retirement", risk)

    def test_test_internet_access_shows_full_syntax_in_usage(self):
        text = help_of("test", "internet-access")
        usage = text.split("Usage:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>", usage)
        lead = first_paragraph_after_summary(text)
        self.assertIn("registered names", lead)
        self.assertIn("literal IP address or hostname", lead)
        self.assertIn("opens no connection", lead)
        self.assertIn("changes nothing", lead)

    def test_certificate_actions_distinguish_local_from_ca(self):
        revoke = help_of("system", "certificate", "remote-service", "revoke")
        self.assertIn("Local only", revoke)
        self.assertIn("does NOT revoke the certificate at the CA", revoke)
        discard = help_of("system", "certificate", "remote-service", "discard")
        self.assertIn("Removes only the retained candidate", discard)
        self.assertIn("nothing is activated or revoked", discard)
        for action in ("promote", "rollback"):
            text = help_of("system", "certificate", "remote-service", action)
            self.assertIn("a request is not activation", text.lower())

    def test_synchronize_impact_mentions_deletes_and_the_preview(self):
        text = help_of("system", "synchronize")
        impact = text[text.index("Impact:"):].split("\n\n", 1)[0]
        self.assertIn("removed from this Agent Host now", impact)
        self.assertIn("may interrupt active connections", impact)
        self.assertIn("printed before it applies", impact)


class HelpCommandsPage(unittest.TestCase):
    def test_help_commands_does_not_point_at_itself(self):
        for role in ("server", "client"):
            text = catalog.commands_help(role)
            self.assertNotIn("See also: help commands", text)
            self.assertIn("help <command words>", text)


if __name__ == "__main__":
    unittest.main(verbosity=1)
