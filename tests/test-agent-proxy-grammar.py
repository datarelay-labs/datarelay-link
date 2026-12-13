#!/usr/bin/env python3
"""AP-2: public `set/show/unset proxy` grammar, catalog and dispatch wiring."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_cli_catalog as catalog  # noqa: E402
import frp_ctl_grammar as grammar  # noqa: E402

PROXY_URL = "http://10.10.10.100:8080"
COMMANDS = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
BY_PATH = {" ".join(entry["path"]): entry for entry in COMMANDS}


class Grammar(unittest.TestCase):
    def test_set_proxy_is_an_agent_command(self):
        result = grammar.match(["set", "proxy", PROXY_URL], "client")
        self.assertEqual(result.get("status"), "ok", result)
        self.assertEqual(result.get("action"), "client_proxy")
        self.assertEqual(result.get("mode"), "set")
        self.assertEqual(result.get("url"), PROXY_URL)

    def test_show_and_unset_proxy(self):
        show = grammar.match(["show", "proxy"], "client")
        self.assertEqual((show.get("action"), show.get("mode")), ("client_proxy", "show"))
        unset = grammar.match(["unset", "proxy"], "client")
        self.assertEqual((unset.get("action"), unset.get("mode")), ("client_proxy", "unset"))

    def test_server_only_host_is_told_the_role(self):
        for tokens in (["set", "proxy", PROXY_URL], ["show", "proxy"], ["unset", "proxy"]):
            result = grammar.match(tokens, "server")
            self.assertEqual(result.get("status"), "role", result)
            self.assertEqual(result.get("need"), "client", result)

    def test_combined_role_host_is_refused(self):
        # A host supports one installed role; combined role state is rejected
        # before dispatch, so the Agent-only proxy command is not offered.
        result = grammar.match(["set", "proxy", PROXY_URL], "both")
        self.assertNotEqual(result.get("status"), "ok", result)

    def test_missing_or_extra_arguments_are_rejected(self):
        for tokens in (["set", "proxy"],
                       ["set", "proxy", PROXY_URL, "extra"],
                       ["unset", "proxy", "now"],
                       ["show", "proxy", "all"]):
            result = grammar.match(tokens, "client")
            self.assertNotEqual(result.get("status"), "ok", (tokens, result))

    def test_proxy_is_offered_as_an_agent_resource(self):
        self.assertIn("proxy", grammar._set_resources("client"))
        self.assertIn("proxy", grammar._unset_resources("client"))
        self.assertNotIn("proxy", grammar._set_resources("server"))


class Catalog(unittest.TestCase):
    def test_public_paths_map_to_the_agent_proxy_command(self):
        self.assertEqual(catalog.to_internal(["set", "proxy", PROXY_URL]),
                         ["proxy", "set", PROXY_URL])
        self.assertEqual(catalog.to_internal(["show", "proxy"]), ["proxy", "show"])
        self.assertEqual(catalog.to_internal(["unset", "proxy"]), ["proxy", "unset"])

    def test_catalog_entries_describe_scope_and_credentials(self):
        for path in ("set proxy", "show proxy", "unset proxy"):
            self.assertIn(path, BY_PATH)
            entry = BY_PATH[path]
            self.assertEqual(entry["roles"], "client", path)
            self.assertTrue(entry["summary"], path)
            self.assertTrue(any(x.startswith(path) for x in entry["examples"]), path)
            self.assertFalse(entry["hidden"], path)
        detail = BY_PATH["set proxy"]["detail"]
        self.assertIn("this Agent", detail)
        self.assertIn("http://", detail)
        self.assertNotIn("://user", detail)

    def test_help_expose_proxy_on_agent_roles_only(self):
        for verb in ("set", "show", "unset"):
            self.assertIn("%s proxy" % verb, catalog.resource_help(verb, "client") or "")
        self.assertIn("set proxy", catalog.commands_help("client") or "")
        for role in ("server", "both"):
            for verb in ("set", "show", "unset"):
                self.assertNotIn("proxy", catalog.resource_help(verb, role) or "")


class Dispatch(unittest.TestCase):
    def test_frpctl_dispatches_client_proxy(self):
        text = (ROOT / "tools/frpctl").read_text(encoding="utf-8")
        self.assertIn("client_proxy)", text)
        self.assertIn("frp-client proxy", text)

    def test_frp_client_has_a_proxy_subcommand(self):
        text = (ROOT / "tools/frp-client").read_text(encoding="utf-8")
        self.assertIn("frp_client_proxy_cmd", text)


if __name__ == "__main__":
    unittest.main()
