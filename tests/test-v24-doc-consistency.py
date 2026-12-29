#!/usr/bin/env python3
"""Prevent CLI/AI normative docs from drifting away from the v2.4 FINAL Master."""
from __future__ import annotations

import unittest
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MASTER = ROOT / "docs" / "DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md"
IA = ROOT / "docs" / "Data Relay Link CLI Information Architecture.md"
PRODUCT = ROOT / "docs" / "PRODUCT_MASTER.md"

REQUIRED_SERVER_MENU = (
    "Managed Hosts",
    "Network Objects",
    "Service Objects",
    "Remote Access",
    "Internet Access",
    "AI Access",
    "System",
)

FORBIDDEN_AS_NORMATIVE_ROOT = (
    "1) Clients",
    "├── 1. Clients",
    "## Canonical Server menu\n\n```text\nClients",
)


class DocConsistencyV24(unittest.TestCase):
    def test_retired_ai_specific_cli_master_path_is_absent(self):
        retired = ROOT / "docs" / "DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md"
        self.assertFalse(retired.exists(), str(retired))

    def test_runtime_and_test_callers_use_generic_cli_reference_name(self):
        paths = (
            ROOT / "lib/drlink_v24_wizard.py",
            ROOT / "tests/test-session-expiry-admission-only.py",
            ROOT / "tests/test-v24-cli-product-closure.py",
            ROOT / "tools/generate_cli_only_e2e_contract.py",
        )
        for path in paths:
            self.assertTrue(path.is_file(), str(path))
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("CLI/AI Master", text, str(path))
        for path in paths[:2]:
            text = path.read_text(encoding="utf-8")
            self.assertIn("CLI Reference", text, str(path))

    def test_master_exists(self):
        self.assertTrue(MASTER.is_file())

    def test_ia_defers_to_master(self):
        text = IA.read_text(encoding="utf-8")
        self.assertIn("DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md", text)
        self.assertIn("the Master wins", text)
        for item in REQUIRED_SERVER_MENU:
            self.assertIn(item, text)
        for bad in FORBIDDEN_AS_NORMATIVE_ROOT:
            self.assertNotIn(bad, text)
        self.assertIn("AI Identity", text)
        self.assertIn("ConfigurationBundle", text)
        self.assertIn("Cancel produces", text)

    def test_product_master_cli_aligned(self):
        text = PRODUCT.read_text(encoding="utf-8")
        self.assertIn("DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md", text)
        for item in REQUIRED_SERVER_MENU:
            self.assertIn(item, text)
        self.assertIn("Fixed TCP is a Service Object subtype", text)
        self.assertIn("UDP Remote Service is not supported", text)
        self.assertIn("AI Identity", text)

    def test_agent_navigation_matches_master_and_current_menu(self):
        def roots(path, heading):
            text = path.read_text(encoding="utf-8").split(heading, 1)[1]
            block = text.split("```text", 1)[1].split("```", 1)[0]
            return re.findall(r"^[├└]── (\d+)\. (.+)$", block, re.MULTILINE)

        master = roots(MASTER, "# 51. Agent Host local menu")
        self.assertEqual(roots(IA, "## 6. Canonical Agent Host menu"), master)
        import sys
        sys.path.insert(0, str(ROOT / "lib"))
        import frp_cli_catalog as catalog
        actual = re.findall(r"^(\d+)\) (.+)$", catalog.render_guided_menu("client"), re.MULTILINE)
        self.assertEqual(actual, master)

    def test_current_architecture_and_release_schema_do_not_revive_retired_contracts(self):
        architecture = (ROOT / "docs" / "CONTROL_PLANE_ARCHITECTURE.md").read_text(encoding="utf-8")
        checklist = (ROOT / "docs" / "RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
        bundle = (ROOT / "docs" / "CONFIGURATION_BUNDLE.md").read_text(encoding="utf-8")
        for token in ("REMOTE_ACCESS_RULEBASE=ORDERED_FIRST_MATCH",
                      "INTERNET_ACCESS_RULEBASE=ORDERED_FIRST_MATCH",
                      "## 20. Intermediate Remote Access rulebase",
                      "## 21. Intermediate Internet Access rulebase"):
            self.assertNotIn(token, architecture)
        self.assertIn("REMOTE_ACCESS_MODE=BLACKLIST_OR_WHITELIST", architecture)
        self.assertIn("INTERNET_ACCESS_MODE=WHITELIST_ONLY", architecture)
        self.assertNotIn("apiVersion: drlink.datarelay.run/v1alpha1", checklist)
        self.assertIn("canonical `configurationBundle` mapping", checklist)
        self.assertNotIn("kind: ConfigurationBundle", bundle)

    def test_release_checklist_scopes_retained_ai_mcp_to_applicable_surfaces(self):
        checklist = (ROOT / "docs" / "RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
        self.assertIn("retained AI/MCP evidence is required only for the product surfaces specified by the canonical FCS contract", checklist)
        self.assertIn("Ordinary CLI and ConfigurationBundle workflows do not require an external AI configuration adviser or mirror", checklist)
        self.assertNotIn("Every applicable feature/FCS requires 100% Direct-user and AI-assisted persona coverage", checklist)

    def test_changelog_target_matches_current_policy_and_agent_menu(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        target = changelog.split("## 2.4.0 — development target", 1)[1].split("## Historical releases", 1)[0]
        self.assertIn("Internet Access and AI Access start DENY", target)
        self.assertIn("Remote Services / Agent / Configuration / System / Help / Exit", target)
        self.assertNotIn("ConfigurationBundle v1alpha1", target)
        self.assertNotIn("exec=false", target)

    def test_current_docs_have_no_retired_mcp_operator_commands(self):
        # This checks the explicitly approved target design, not runtime implementation.
        # Historical release evidence and third-party source are not current operator manuals.
        pattern = re.compile(
            r"(?m)^\s*(?:sudo drlink\s+|drlink>\s+)?"
            r"(?:set mcp-tls\b|unset mcp-tls\b|system credential "
            r"(?:approve-oauth|deny-oauth|rotate ai-identity|revoke ai-identity|configure ai-identity)\b)"
        )
        for path in sorted((ROOT / "docs").glob("*.md")):
            with self.subTest(path=path.name):
                self.assertIsNone(pattern.search(path.read_text(encoding="utf-8")))

    def menu_tree(self, catalog, role, title):
        def rows(key, lead):
            entries = [entry for entry in catalog.navigation_entries(key) if entry[0] != "back"]
            for entry in entries:
                last = entry is entries[-1]
                yield lead + ("└── " if last else "├── ") + entry[1]
                if entry[3] == "submenu":
                    yield from rows(entry[4], lead + ("    " if last else "│   "))
        lines, entries = [title], list(catalog.navigation_entries(role))
        for number, entry in enumerate(entries, 1):
            last = entry is entries[-1]
            lines.append("%s %d. %s" % ("└──" if last else "├──", number, entry[1]))
            if entry[3] == "submenu":
                lines += [*rows(entry[4], "│   "), "│"]
        return "\n".join(lines) + "\n"

    def test_current_mcp_nouns_and_navigation_match_implementation(self):
        import sys
        sys.path.insert(0, str(ROOT / "lib"))
        import frp_cli_catalog as catalog
        paths = [ROOT / "README.md", ROOT / "README.ko.md", *(ROOT / "docs").glob("*.md")]
        obsolete = re.compile(r"(?<!retained-)\bai-mcp\b|AI MCP Setup|Connect or manage AI service|MCP Bridge settings / diagnostics")
        for path in paths:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=path.name):
                self.assertIsNone(obsolete.search(text))
                self.assertIsNone(re.search(r"(?m)^\s*set server mcp\s*$", text))
        for path in (MASTER, IA):
            text = path.read_text(encoding="utf-8")
            for role, title in (("server", "Data Relay Link — DRLink Server"), ("client", "Data Relay Link — Agent Host")):
                self.assertIn("```text\n" + self.menu_tree(catalog, role, title) + "```", text, path.name)
        self.assertIn("set mcp-server", catalog.domain_help("mcp-server", "server"))

    def test_restricted_plane_guidance_has_no_blacklist_allow_fallback(self):
        master = MASTER.read_text(encoding="utf-8")
        product = PRODUCT.read_text(encoding="utf-8")
        self.assertNotIn("BLACKLIST evaluation fails closed instead of falling through to unmatched ALLOW", master)
        self.assertNotIn("If a BLACKLIST rule's destination and service match but the observed proxy source", product)
        self.assertNotIn("**Security consequence:** In BLACKLIST mode", product)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        model = readme.split("## Current v2.4 public model", 1)[1].split("## Architecture", 1)[0]
        self.assertIn("Internet Access: WHITELIST only, deny-by-default", model)
        self.assertIn("AI Access: WHITELIST only, deny-by-default", model)
        self.assertNotIn("Initial policy state is No Policy / No Rules with effective access ALLOW", model)

    def test_d1_current_documents_match_source_and_public_workflows(self):
        import sys

        def doc(name):
            return (ROOT / "docs" / name).read_text(encoding="utf-8")

        def has(text, *items):
            for item in items:
                self.assertIn(item, text)

        def lacks(text, *items):
            for item in items:
                self.assertNotIn(item, text)

        readme_ko = (ROOT / "README.ko.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        sys.path.insert(0, str(ROOT / "lib"))
        import drlink_ai_access_setup
        permission_doc = doc("AI_ACCESS_MCP.md")
        github = (ROOT / "GITHUB_SETUP.md").read_text(encoding="utf-8")
        fcs = doc("CLI_FEATURE_SCENARIO_RECONCILIATION.md")
        cli = doc("CLI_REFERENCE.md")
        egress = doc("CONTROLLED_EGRESS.md")
        architecture = doc("CONTROL_PLANE_ARCHITECTURE.md")
        master = MASTER.read_text(encoding="utf-8")
        index = doc("DOCUMENTATION_INDEX.md")
        deployment = doc("DEPLOYMENT_MODES.md")
        history = doc("HSI_WEB_PUBLISHING_HISTORY.md")
        installation = doc("INSTALLATION.md")
        macos = doc("MACOS_CLIENT.md")
        remote = doc("REMOTE_ACCESS.md")
        release = doc("RELEASE_CHECKLIST.md")
        validation = doc("RELEASE_VALIDATION.md")
        package = doc("PACKAGE_DISTRIBUTION.md")
        upgrade = doc("UPGRADE.md")
        catalog = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
        catalog_text = "\n".join(row["detail"] for row in catalog)
        direct = deployment.split("Public inbound: TCP/443, TCP/6099", 1)[1].split("## ", 1)[0]
        single = deployment.split("Public inbound: **TCP/443**", 1)[1].split("\n", 1)[0]
        firewall = deployment.split("Direct mode public inbound:", 1)[1].split("\n\n", 1)[0]
        grammar = re.sub(r"[ `]+", " ", re.sub(r"<[^>]*>|\[[^\]]*\]", "", master))
        for row in catalog:
            if not row["hidden"]:
                with self.subTest(finding="CA-155", command=" ".join(row["path"])):
                    self.assertIn(" ".join(word for word in row["path"] if not word.startswith("<")), grammar)
        checks = (
            ("CA-140", lambda: (has(readme_ko, "Server의 `set managed-host <HOST> remote-service"), has(changelog, "Remote Services can be changed"))),
            ("CA-141", lambda: (has(doc("CLI_ONLY_E2E_SCENARIOS.md"), "source implemented; no prior PASS"), has(readme_ko, "Rust Native MCP Server는 현재 공개 listener로 소스에 통합", "MCP Bridge는 v2.4.0 제품 범위"), has(changelog, "UEI P0 — source integrated"), lacks(doc("CLI_EXHAUSTIVE_AUDIT.md"), "after implementing the owner-approved proxy-selected exception"))),
            ("CA-142", lambda: (has(permission_doc, *(profile for profile, _p, _b, _d in drlink_ai_access_setup.PROFILES)), lacks(permission_doc, "Full management"))),
            ("CA-143", lambda: (lacks(github, "git init", "raw.githubusercontent.com"), has(github, "set enrollment zero-touch"))),
            ("CA-145", lambda: (lacks(fcs, "unset mcp-server purge` and `unset managed-host-group` interactive-only"), has(cli, "controlled automation may use the documented `--yes` option"))),
            ("CA-148", lambda: (has(cli, "Managed Host Group", "can be selected by AI Access Rules"), has(master, "membership is resolved for each access evaluation"), lacks(catalog_text, "inventory membership only"), has(catalog_text, "An AI Access Rule can have a Managed Host Group as its destination"), lacks(doc("FULL_USER_E2E_SCENARIOS.md"), "changes inventory membership only"))),
            ("CA-149", lambda: has(cli, "show managed-hosts --json", "show managed-services --json", "| 130 | Interrupted by the operator (SIGINT) |", "system restore <PATH> withdraw-execution")),
            ("CA-150", lambda: (has(egress, "management HTTPS response provides a short-lived session secret", "installation grants do not change Internet Access policy"), lacks(egress, "response carries the Server's existing Egress listener endpoint"))),
            ("CA-151", lambda: has(architecture, "withdraws authorization from a running Managed Host job", "If compilation fails before commit, the transaction rolls back", "If activation or active-revision verification fails after commit", "A Managed Host job that loses its grant is asked to stop", "INITIAL_NO_POLICY_AI_ACCESS_DENY")),
            ("CA-154", lambda: (has(master, "goes to the previous step when one exists", "at the first step it cancels the Wizard"), has(doc("FULL_USER_E2E_SCENARIOS.md"), "go one step back in a Wizard and cancel it at its first step"), has(doc("CLI_ONLY_E2E_SCENARIOS.md"), "go one step back in a Wizard and cancel it at its first step"))),
            ("CA-155", lambda: has(master, "show managed-services", "set server publication-domain <FQDN>", "set server web-publishing enabled", "move start publication port", "show managed-host <HOST> remote-services moves", "system certificate remote-service import-origin-trust", "system certificate remote-service wildcard set", "system restore <FILE> withdraw-execution", "set proxy <URL|none>", "system execution configure|status|withdraw", "system autostart")),
            ("CA-156", lambda: has(master, "hostname-published HTTPS Service is reached by its FQDN on TCP/443")),
            ("CA-157", lambda: (lacks(master, ":6101", ":6102", "-p 6101"), has(master, "ZT-P0-CONTRACT-20261026"))),
            ("CA-158", lambda: (has(index, "NRA-5A/4B as CLOSED/RETAIN", "`PACKAGE_DISTRIBUTION.md`", "`RELEASE_SIGNING.md`", "`MANAGED_HOST_LONG_JOBS.md`"), has(changelog, "selected Egress setup, Management API, Agent communication"), lacks(index, "NRA-1A/2A/2B/4A/3A are outstanding implementation items"))),
            ("CA-159", lambda: (has(deployment, "terminates TLS on the Server by default"), [has(block, "TCP/80", "TCP/6200-6299", "TCP/6102") for block in (direct, single, firewall)])),
            ("CA-160", lambda: has(doc("DATA_RELAY_ROADMAP.md"), "Server (`server:self`)", "Managed Host Group", "managed-hosts:trusted")),
            ("CA-162", lambda: has(doc("FRP_UPGRADE.md"), "Agent-facing state for paused Remote Services is `PAUSED`")),
            ("CA-173", lambda: (lacks(history, "Nothing described here is in the product"), has(history, "publication-domain and Remote Service certificate commands remain available"))),
            ("CA-174", lambda: has(installation, "sudo /usr/local/lib/drlink/frp-server-set managed-job-timeout-cap")),
            ("CA-175", lambda: has(macos, "sudo drlink unset managed-host <HOST>")),
            ("CA-176", lambda: has(installation, "does not support AI command execution on macOS Agent Hosts")),
            ("CA-177", lambda: has(doc("PRODUCT_MASTER.md"), "source implemented; qualification open", "source implementation is integrated")),
            ("CA-179", lambda: (lacks(remote, "A published TCP or UDP port"), has(remote, "INGRESS_READY", "UNVERIFIED", "PENDING_INGRESS", "PAUSED", "the open connections that lost it are ended, on a hostname, a Fixed TCP port and the public port of an ordinary Remote Service alike"), has(doc("PRODUCT_MASTER.md"), "PENDING_INGRESS"), has(installation, "request the change from the Server with"))),
            ("CA-180", lambda: (self.assertLess(upgrade.index("### Offline source refresh"), upgrade.index("For a prior-stable installation")), self.assertLess(upgrade.index("For a prior-stable installation"), upgrade.index("For Server-qualified exact-candidate validation")))),
            ("CA-310", lambda: (has(release, "is excluded from 2.4** (owner decision"), lacks(release, "Client reports eligible local addresses"), has(validation, "**excluded from 2.4 and not supported** (CA-310)"), has(doc("CONTROL_PLANE_ARCHITECTURE.md"), "is not part of 2.4** (owner decision", "Managed Hosts behind the same NAT gateway have the same stored address"))),
            ("CA-333", lambda: (has((ROOT / ".github/workflows/package-r2-test.yml").read_text(encoding="utf-8"), "workflow_dispatch"), has(package, "Run the `Package distribution R2 test namespace` workflow manually"), lacks(package, "runs on pushes to the structural-hardening branch"))),
        )
        for finding, check in checks:
            with self.subTest(finding=finding):
                check()


if __name__ == "__main__":
    unittest.main()
