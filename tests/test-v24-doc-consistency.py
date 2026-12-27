#!/usr/bin/env python3
"""Prevent CLI/AI normative docs from drifting away from the v2.4 FINAL Master."""
from __future__ import annotations

import unittest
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

        readme_ko = (ROOT / "README.ko.md").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("Server의 `set managed-host <HOST> remote-service", readme_ko)
        self.assertIn("Remote Services can be changed", changelog)

        sys.path.insert(0, str(ROOT / "lib"))
        import drlink_ai_access_setup
        permission_doc = doc("AI_ACCESS_MCP.md")
        for profile, _permission, _bits, _description in drlink_ai_access_setup.PROFILES:
            self.assertIn(profile, permission_doc)
        self.assertNotIn("Read-only, Full management, and Custom choices", permission_doc)

        github = (ROOT / "GITHUB_SETUP.md").read_text(encoding="utf-8")
        self.assertNotIn("git init", github)
        self.assertNotIn("raw.githubusercontent.com", github)
        self.assertIn("set enrollment zero-touch", github)

        fcs = doc("CLI_FEATURE_SCENARIO_RECONCILIATION.md")
        cli = doc("CLI_REFERENCE.md")
        self.assertNotIn("unset mcp-server purge` and `unset managed-host-group` interactive-only", fcs)
        self.assertIn("controlled automation may use the documented `--yes` option", cli)
        self.assertIn("show managed-hosts --json", cli)
        self.assertIn("show managed-services --json", cli)
        self.assertIn("| 130 | Interrupted by the operator (SIGINT) |", cli)
        self.assertIn("A **Managed Host Group**", cli)
        self.assertIn("can be selected by AI Access Rules", cli)

        egress = doc("CONTROLLED_EGRESS.md")
        self.assertIn("management HTTPS response provides a short-lived session secret", egress)
        self.assertIn("installation grants do not change Internet Access policy", egress)
        self.assertNotIn("response carries the Server's existing Egress listener endpoint", egress)
        architecture = doc("CONTROL_PLANE_ARCHITECTURE.md")
        self.assertIn("withdraws authorization from a running Managed Host job", architecture)
        self.assertIn("If compilation fails before commit, the transaction rolls back", architecture)
        self.assertIn("If activation or active-revision verification fails after commit", architecture)

        master = MASTER.read_text(encoding="utf-8")
        self.assertNotIn(":6101", master)
        self.assertNotIn(":6102", master)
        for command in (
            "show managed-services", "set server publication-domain <FQDN>",
            "set server web-publishing enabled", "move start publication port",
            "show managed-host <HOST> remote-services moves",
            "system certificate remote-service import-origin-trust",
            "system certificate remote-service wildcard set",
            "system restore <FILE> withdraw-execution", "set proxy <URL|none>",
            "system execution configure|status|withdraw", "system autostart",
        ):
            self.assertIn(command, master)
        self.assertIn("goes to the previous step when one exists", master)
        self.assertIn("at the first step it cancels the Wizard", master)
        self.assertIn("hostname-published HTTPS Service is reached by its FQDN on TCP/443", master)

        index = doc("DOCUMENTATION_INDEX.md")
        self.assertIn("NRA-5A/4B as CLOSED/RETAIN", index)
        for name in ("PACKAGE_DISTRIBUTION.md", "RELEASE_SIGNING.md", "MANAGED_HOST_LONG_JOBS.md"):
            self.assertIn(f"`{name}`", index)
        deployment = doc("DEPLOYMENT_MODES.md")
        for port in ("TCP/80", "TCP/6200-6299", "TCP/6102"):
            self.assertIn(port, deployment)
        self.assertIn("terminates TLS on the Server by default", deployment)
        self.assertIn("`PAUSED`", doc("FRP_UPGRADE.md"))
        history = doc("HSI_WEB_PUBLISHING_HISTORY.md")
        self.assertNotIn("Nothing described here is in the product", history)
        self.assertIn("publication-domain and Remote Service certificate commands remain available", history)

        installation = doc("INSTALLATION.md")
        self.assertIn("sudo /usr/local/lib/drlink/frp-server-set managed-job-timeout-cap", installation)
        self.assertIn("does not support AI command execution on macOS Agent Hosts", installation)
        macos = doc("MACOS_CLIENT.md")
        self.assertIn("sudo drlink unset managed-host <HOST>", macos)
        remote = doc("REMOTE_ACCESS.md")
        self.assertNotIn("TCP or UDP port", remote)
        for status in ("INGRESS_READY", "UNVERIFIED", "PENDING_INGRESS", "PAUSED"):
            self.assertIn(status, remote)

        release = doc("RELEASE_CHECKLIST.md")
        self.assertNotIn("Client reports eligible local addresses", release)
        validation = doc("RELEASE_VALIDATION.md")
        self.assertIn("does not ingest local Agent address inventories", validation)
        package = doc("PACKAGE_DISTRIBUTION.md")
        self.assertIn("workflow_dispatch", (ROOT / ".github/workflows/package-r2-test.yml").read_text(encoding="utf-8"))
        self.assertIn("Run the `Package distribution R2 test namespace` workflow manually", package)
        self.assertNotIn("runs on pushes to the structural-hardening branch", package)

        upgrade = doc("UPGRADE.md")
        self.assertLess(upgrade.index("### Offline source refresh"), upgrade.index("For a prior-stable installation"))
        self.assertLess(upgrade.index("For a prior-stable installation"), upgrade.index("For Server-qualified exact-candidate validation"))


if __name__ == "__main__":
    unittest.main()
