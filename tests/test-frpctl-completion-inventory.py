#!/usr/bin/env python3
"""F09: completion inventory pools; public Tab never offers --options."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))


def load(name, rel):
    path = ROOT / rel
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


GRAMMAR = load("frp_ctl_grammar", "lib/frp_ctl_grammar.py")


class CompletionInventoryTests(unittest.TestCase):
    def test_quote_token_round_trips_shell_metacharacters_backslashes_and_paths(self):
        for value in ("/home/**", r"a\b", "R&D", "x$y", "a;b", "a|b", "(x)", "a?b", r"C:\Data"):
            with self.subTest(value=value):
                self.assertEqual(GRAMMAR.tokenize(GRAMMAR.quote_token(value)), [value])

    def test_fallback_completion_replaces_the_whole_quoted_or_escaped_token(self):
        inventory = {"objects": ["test machine"]}
        cases = {
            'show network-object "test ma"': 'show network-object "test machine" ',
            "show network-object 'test ma'": 'show network-object "test machine" ',
            r"show network-object test\ ma": 'show network-object "test machine" ',
            "show network-object te": 'show network-object "test machine" ',
            'show network-object "test ma': 'show network-object "test machine" ',
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(GRAMMAR.complete_line(line, "server", [], {}, [], inventory=inventory), expected)

    def test_existing_service_permission_and_nested_access_selectors_complete(self):
        inv = {"service-object-names": ["tcp-web"], "service-objects": ["tcp-web"], "service-groups": ["web-services"],
               "permission-objects": ["read-files"], "permission-groups": ["safe-ops"],
               "objects": ["office"], "object-groups": ["office-net"],
               "ai-principals": ["automation-ai"], "ai-access-rules": ["allow-read"], "clients": ["host-a"]}
        cases = {
            "show service-object tcp": ["tcp-web"],
            "show service-group web": ["web-services"],
            "show permission-object read": ["read-files"],
            "show permission-group safe": ["safe-ops"],
            "set ai-access allow-read source auto": ["automation-ai"],
            "set ai-access allow-read destination off": ["office", "office-net"],
            "set ai-access allow-read permission read": ["read-files"],
            "test ai-access source ": ["automation-ai"],
            "test ai-access source automation-ai destination office permission ": ["read-files", "safe-ops"],
            "test remote-access source ": ["office", "office-net"],
            "test internet-access source office destination office-net service ": ["tcp-web", "web-services"],
            "system execution exception ": ["status", "approve", "withdraw"],
            "system execution exception approve ": ["host-a"],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(GRAMMAR.completion_candidates(line, "server", [], {}, [], inventory=inv), expected)

    def test_a_rule_is_found_by_its_name_on_every_policy(self):
        """show remote-access <RULE> worked and nothing said so: no candidate, no argument in Help, no example."""
        inv = {"remote-access-rules": ["allow-lab", "block-x"], "internet-access-rules": ["web-out"], "ai-access-rules": ["allow-read"]}
        for family, names in (("remote-access", ["allow-lab", "block-x"]), ("internet-access", ["web-out"]), ("ai-access", ["allow-read"])):
            with self.subTest(family=family):
                self.assertEqual(GRAMMAR.completion_candidates("show %s " % family, "server", [], {}, [], inventory=inv), names)
                text = GRAMMAR.help_text(["show", family], "server")
                self.assertIn("show %s [<RULE>]" % family, text)
                self.assertRegex(text, r"\n  show %s [a-z]" % family)
                self.assertEqual(GRAMMAR.match(["show", family, names[0]], "server")["status"], "ok")

    def test_the_path_of_a_file_permission_is_offered(self):
        inv = {"permission-objects": ["read-files"], "ai-principals": ["bot"], "objects": ["host"]}
        line = "test ai-access source bot destination host permission read-files "
        self.assertEqual(GRAMMAR.completion_candidates(line, "server", [], {}, [], inventory=inv), ["path"])
        self.assertEqual(GRAMMAR.completion_candidates(line + "path ", "server", [], {}, [], inventory=inv), [])

    def test_the_example_of_an_enrollment_is_an_id_that_the_command_takes(self):
        text = GRAMMAR.help_text(["show", "enrollment"], "server")
        self.assertRegex(text, r"\n  show enrollment [0-9a-f]{16}\n")
        self.assertIn("show enrollments", text)
        self.assertNotIn("enr_example", text)

    def test_nested_help_keeps_catalog_summaries_and_group_errors_show_property_usage(self):
        text = GRAMMAR.help_text(["system", "update"], "server")
        self.assertIn("Update Data Relay Link management software", text)
        self.assertIn("Update Relay Engine (FRP)", text)
        for line in ("set managed-host-group edge name", "set managed-host-group edge bogus x"):
            result = GRAMMAR.match(GRAMMAR.tokenize(line), "server")
            self.assertIn("<VALUE>", result["message"], line)
            self.assertNotIn("Usage:\n  set managed-host-group <GROUP>\n", result["message"], line)
        for line, action in (('set managed-host-group edge description ""', "set_group"),
                             ("set managed-host-group edge name far", "set_group"),
                             ("set managed-host-group edge --description lab", "create_group")):
            self.assertEqual(GRAMMAR.match(GRAMMAR.tokenize(line), "server").get("action"), action, line)

    def test_yes_confirmation_text_matches_public_command_support(self):
        for path in (("unset", "mcp-server", "purge"), ("unset", "remote-service")):
            command = GRAMMAR.CATALOG.find(path)
            help_text = GRAMMAR.CATALOG.command_help(command)
            self.assertIn("Without --yes", help_text)
            self.assertIn("non-interactive use fails closed", help_text)

    def test_removed_backend_exemption_constant_has_no_consumer(self):
        import frp_cli_catalog
        self.assertFalse(hasattr(frp_cli_catalog, "BACKEND_SURFACE_EXEMPT"))

    def test_removed_enrollment_commands_point_to_current_public_entry(self):
        for words, replacement in ((["create", "enrollment", "--yes"], "set enrollment zero-touch"),
                                   (["delete", "enrollment", "abc", "--yes"], "unset enrollment <ENROLLMENT-ID>"),
                                   (["zero-touch", "create", "--yes"], "set enrollment zero-touch")):
            with self.subTest(words=words):
                result = GRAMMAR.public_option_rejection(words)
                self.assertIn(replacement, result["message"])

    def test_named_object_and_rule_fields(self):
        cases = {
            "set network-object office ": ["type", "value"],
            "set network-object office t": ["type"],
            "set network-object office type ": ["ip", "cidr", "fqdn"],
            "set network-object office type cidr ": ["value"],
            "set network-object office value type ": ["type"],
            "set network-object office type cidr value 192.0.2.0/24 ": [],
            "set service-object database ": ["type", "port", "application"],
            "set service-object database type ": ["tcp", "udp", "fixed-tcp"],
            "set service-object database type tcp port ": [],
            "set remote-access office ": ["mode", "source", "destination", "service", "expires", "enabled", "disabled"],
            "set remote-access office mode ": ["blacklist", "whitelist"],
            "set remote-access office mode whitelist ": ["source", "destination", "service", "expires", "enabled", "disabled"],
            "set remote-access office enabled ": ["mode", "source", "destination", "service", "expires"],
            "set remote-access enabled ": [],
            "set network-object office unknown ": [],
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                hits = GRAMMAR.completion_candidates(line, "server", [], {}, [])
                self.assertEqual(hits, expected)
                self.assertEqual(GRAMMAR.completion_candidates(line, "client", [], {}, []), [])
        # The Agent role does complete its own commands, so the empty lists above say something.
        self.assertIn("remote-service", GRAMMAR.completion_candidates("set ", "client", [], {}, []))

    def test_named_field_help_and_partial_values(self):
        for resource, field in (("network-object", "value"), ("service-object", "port"), ("remote-access", "source")):
            cmd = GRAMMAR.CATALOG.find(["set", resource])
            self.assertIn("Fields after the name:", GRAMMAR.CATALOG.command_help(cmd))
            self.assertIn(field, GRAMMAR.CATALOG.command_help(cmd))
        self.assertEqual(
            GRAMMAR.completion_candidates("set remote-access rule mode wh", "server", [], {}, []),
            ["whitelist"],
        )

    def test_all_named_field_families_and_display_context(self):
        for resource, expected in {
            "network-group": ["members"],
            "service-group": ["members"],
            "permission-group": ["members"],
            "permission-object": ["permissions"],
            "internet-access": ["mode", "source", "destination", "service", "expires", "enabled", "disabled"],
            "ai-access": ["source", "destination", "permission", "paths", "accounts", "default-account", "execution", "job-timeout", "expires", "enabled", "disabled"],
            "remote-service": ["destination", "service", "hostname", "publication", "application", "public-scheme", "tls",
                               "origin-host", "origin-tls-name", "origin-trust", "enabled", "disabled"],
        }.items():
            role = "client" if resource == "remote-service" else "server"
            line = "set %s example " % resource
            with self.subTest(resource=resource):
                hits = GRAMMAR.completion_candidates(line, role, [], {}, [])
                self.assertEqual(hits, expected)
                other = "server" if role == "client" else "client"
                self.assertEqual(GRAMMAR.completion_candidates(line, other, [], {}, []), [])
                rendered = GRAMMAR.format_tab_candidates(line, hits, role)
                self.assertNotIn("Remote Services", rendered)
                self.assertNotIn("System", rendered)
                self.assertIn("Fields after the name:", GRAMMAR.help_text(["set", resource], role))
        for resource in ("internet-access",):
            self.assertEqual(GRAMMAR.completion_candidates(
                "set %s example mode " % resource, "server", [], {}, []), ["whitelist"])
        # After `enabled` only the documented optional web-intent fields remain.
        self.assertEqual(GRAMMAR.completion_candidates(
            "set remote-service example destination this-host service ssh enabled ",
            "client", [], {}, []),
            ["hostname", "publication", "application", "public-scheme", "tls",
             "origin-host", "origin-tls-name", "origin-trust"])
        line = "set remote-access example "
        rendered = GRAMMAR.format_tab_candidates(line,
            GRAMMAR.completion_candidates(line, "server", [], {}, []), "server")
        self.assertNotIn("Remote Services", rendered)
        self.assertNotIn("System", rendered)

    def test_completion_fields_match_documented_cli_contract(self):
        """Every field Tab offers for the fields added after the original inventory must
        be documented in CLI_REFERENCE.md / AI_ACCESS_MCP.md, so a field cannot appear
        in the grammar without its documented contract (and vice versa for the tests)."""
        cli = (ROOT / "docs/CLI_REFERENCE.md").read_text(encoding="utf-8")
        ai = (ROOT / "docs/AI_ACCESS_MCP.md").read_text(encoding="utf-8")
        self.assertIn("set service-object <NAME> application <tcp|http|https>", cli)
        for field in ("hostname", "application", "public-scheme", "tls",
                      "origin-host", "origin-tls-name", "origin-trust", "publication fqdn"):
            with self.subTest(field=field):
                self.assertIn(field, cli)
        self.assertIn("execution", ai)
        offered = set(GRAMMAR.completion_candidates("set remote-service example ", "client", [], {}, []))
        self.assertTrue({"hostname", "application", "public-scheme", "tls", "origin-host",
                         "origin-tls-name", "origin-trust"} <= offered)

    def test_managed_host_completion(self):
        hits = GRAMMAR.completion_candidates(
            "show managed-host ",
            "server",
            ["host-a", "host-b"],
            {},
            [],
            trailing=True,
        )
        self.assertIn("host-a", hits)
        self.assertIn("host-b", hits)

    def test_unset_managed_host_completion(self):
        hits = GRAMMAR.completion_candidates(
            "unset managed-host ",
            "server",
            ["host-a"],
            {},
            [],
            trailing=True,
        )
        self.assertIn("host-a", hits)

    def test_no_public_protocol_flag_completion(self):
        # Public Tab must not complete or advertise --protocol values.
        for line, trailing in (
            ("set internet-destination vendor-api api.example.com 443 --protocol ", True),
            ("set internet-destination vendor-api api.example.com 443 --protocol h", False),
            ("add egress-destination vendor-api api.example.com 443 --protocol ", True),
            ("egress add-destination vendor-api api.example.com 443 --protocol ", True),
        ):
            hits = GRAMMAR.completion_candidates(
                line,
                "server",
                [],
                {},
                [],
                trailing=trailing,
                egress_profiles=["vendor-api"],
            )
            self.assertEqual(hits, [], msg=line)
            self.assertFalse(any(str(h).startswith("-") for h in hits))

    def test_obsolete_internet_profile_not_completed(self):
        hits = GRAMMAR.completion_candidates(
            "show internet-profile ",
            "server",
            [],
            {},
            [],
            trailing=True,
            egress_profiles=["vendor-api", "partner"],
        )
        self.assertEqual(hits, [])


class GrammarPayloadInventoryTests(unittest.TestCase):
    def test_cross_name_collision_is_not_offered_for_wrong_host(self):
        from drlink_control_plane import ControlPlane
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        plane = ControlPlane(tmp.name)
        self.addCleanup(plane.close)
        a, b = "a" * 32, "b" * 32
        plane.upsert_client(a, label="alpha", hostname="node-a")
        plane.upsert_client(b, label="beta", hostname="alpha")
        inventory = GRAMMAR.read_only_completion_inventory("server", root=tmp.name)
        self.assertNotIn("alpha", inventory["clients"][0]["selectors"])
        self.assertNotIn("alpha", inventory["clients"][1]["selectors"])
        self.assertNotIn("alpha", inventory["services"])

    def test_payload_loads_state_inventory(self):
        tmp = tempfile.TemporaryDirectory()
        tree = Path(tmp.name) / "root"
        cfg_dir = tree / "etc/drlink"
        cfg_dir.mkdir(parents=True)
        lib = tree / "var/lib/drlink"
        lib.mkdir(parents=True)
        (lib / "registry.json").write_text('{"clients":{}}\n', encoding="utf-8")
        (lib / "egress-control.json").write_text(
            json.dumps(
                {
                    "egress_profiles": {
                        "ep1": {"name": "vendor-api", "enabled": False},
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (lib / "access-control.json").write_text(
            json.dumps({"access_lists": {"acl1": {"name": "office"}}}) + "\n",
            encoding="utf-8",
        )
        (lib / "service-profiles.json").write_text(
            json.dumps({"profiles": {"sp1": {"name": "office-ssh"}}}) + "\n",
            encoding="utf-8",
        )
        (cfg_dir / "config.json").write_text(
            json.dumps(
                {
                    "registry_file": str(lib / "registry.json"),
                    "egress_control_file": str(lib / "egress-control.json"),
                    "access_control_file": str(lib / "access-control.json"),
                    "service_profiles_file": str(lib / "service-profiles.json"),
                }
            )
            + "\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        # Prefer this fixture over any inherited FRP_*_TEST_ROOT from other tests.
        for key in (
            "FRP_CTL_TEST_ROOT",
            "FRP_CLIENT_TEST_ROOT",
            "FRP_SERVER_TEST_ROOT",
            "FRP_ROLE_TEST_ROOT",
            "FRP_UPDATE_ROOT",
            "FRP_UNINSTALL_TEST_ROOT",
        ):
            env.pop(key, None)
        env["FRP_DEPLOY_TEST_ROOT"] = str(tree)
        env["FRP_CTL_TEST_ROOT"] = str(tree)
        import subprocess

        proc = subprocess.run(
            [str(ROOT / "tools" / "frpctl"), "--print-grammar-payload"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIn("vendor-api", payload.get("egress") or [])
        self.assertIn("office", payload.get("access_lists") or [])
        self.assertIn("office-ssh", payload.get("service_profiles") or [])
        self.assertFalse(payload.get("inventory_warning"))
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
