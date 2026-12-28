#!/usr/bin/env python3
"""Auditor-only static guard: E2E operator procedure cannot weaken the contract."""
from pathlib import Path
from unittest import mock
import csv
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT / "docs" / "FULL_USER_E2E_SCENARIOS.md"
PROCEDURE = ROOT / "docs" / "E2E_EXECUTION_PROCEDURE.md"


class E2EProcedureGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.canonical = CANONICAL.read_text(encoding="utf-8")
        cls.procedure = PROCEDURE.read_text(encoding="utf-8")

    def test_retained_ai_mcp_evidence_uses_generic_user_contract(self):
        self.assertIn("scenarios that exercise AI Identity, AI Access, OAuth, or Native MCP", self.canonical)
        self.assertIn("ordinary CLI/Bundle scenarios do not require an external adviser", self.procedure)
        self.assertIn("separate actual Direct and applicable AI/MCP user evidence", self.procedure)
        self.assertNotIn("CODEX_DUAL_ROLE_TEST_PROTOCOL", self.canonical + self.procedure)

    def test_full_user_and_cli_only_contracts_use_generic_cli_authority(self):
        cli_only = (ROOT / "docs" / "CLI_ONLY_E2E_SCENARIOS.md").read_text(encoding="utf-8")
        for doc in (self.canonical, cli_only):
            self.assertIn("DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md", doc)
            self.assertNotIn("DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md", doc)
            self.assertNotIn("CLI/AI Master", doc)
        self.assertNotIn("private CLI Master", cli_only)
        self.assertIn("CLI Reference", cli_only)

    def test_retired_ai_adviser_audit_has_no_active_contract_callers(self):
        retired = "AI_ASSISTED_COMMAND_EXHAUSTIVE_AUDIT.md"
        self.assertFalse((ROOT / "docs" / retired).exists())
        cli_audit = (ROOT / "docs" / "CLI_EXHAUSTIVE_AUDIT.md").read_text(encoding="utf-8")
        index = (ROOT / "docs" / "DOCUMENTATION_INDEX.md").read_text(encoding="utf-8")
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for doc in (cli_audit, index, agents):
            self.assertNotIn(retired, doc)
        self.assertIn("FCS_FULL", index)
        self.assertIn("FULL_USER_E2E_SCENARIOS.md", index)
        self.assertIn("FULL_USER_E2E_SCENARIOS.md", agents)

    def test_owner_assigned_dual_server_e2e_boundaries(self):
        for doc in (self.canonical, self.procedure):
            self.assertIn("MCP_SERVER", doc)
            self.assertIn("FUNCTION_PERFORMANCE_SERVER", doc)
        self.assertIn("B014", self.procedure)
        # Each check runs on exactly the owner-designated function/FQDN or MCP-only Server.
        self.assertIn("MCP_SERVER — MCP tests only", self.canonical)
        self.assertIn("FUNCTION_PERFORMANCE_SERVER — functional and public hostname/DNS tests", self.canonical)
        self.assertIn("Mixed-scope scenarios", self.canonical)
        self.assertIn("only for MCP-specific public TLS/HTTPS", self.procedure)
        self.assertIn("DNS/public/bootstrap hostname and fallback", self.procedure)
        self.assertIn("MCP-specific tests only", self.procedure)
        self.assertIn("everything else", self.procedure)
        self.assertIn("does not create a new VM-detection", self.canonical)
        self.assertIn("No new global gate or host-provisioning prerequisite", self.procedure)
        self.assertIn("not a new VM guest/snapshot/restore/host-provisioning prerequisite", self.procedure)
        self.assertIn("single443", self.canonical)
        self.assertIn("116 scenarios", self.canonical)
        self.assertIn("60s/300s/3600s", self.procedure)
        # Concrete owner-private endpoint/SSH mapping belongs to the run inventory,
        # not to the public canonical test contract or generic lab procedure.
        for doc in (self.canonical, self.procedure):
            self.assertNotIn("remote.xdr.ooo", doc)
            self.assertNotIn("221.139.249.113", doc)

    def test_no_separate_connection_preflight(self):
        cli = (ROOT / "docs/CLI_ONLY_E2E_SCENARIOS.md").read_text(encoding="utf-8")
        for doc in (self.canonical, self.procedure, cli):
            self.assertIn("No separate connection preflight", doc)
            self.assertIn("execute the first actual scenario action directly", doc)
            self.assertIn("Preserve normal SSH/security enforcement", doc)
        self.assertNotIn("probe all configured test hosts", self.canonical)
        self.assertNotIn("probing the configured hosts", self.canonical)

    def test_native_only_product_deployment_scope(self):
        cli = (ROOT / "docs/CLI_ONLY_E2E_SCENARIOS.md").read_text(encoding="utf-8")
        method = (ROOT / "docs/E2E_TEST_METHOD_POLICY.md").read_text(encoding="utf-8")
        release = (ROOT / "docs/RELEASE_VALIDATION.md").read_text(encoding="utf-8")
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        # Owner decision 2026-12-12 supersedes the 2026-12-06 wording: every execution
        # document states the native OS installation on registered hosts, since 2026-12-24 without VMs, and the
        # tracked-file guard in tests/test-version-governance.sh keeps removed
        # runtime/test-environment names out of the tree.
        for doc in (self.canonical, self.procedure, cli, method, release, agents):
            self.assertIn("native", doc.lower())
            self.assertRegex(doc.lower(), r"no (?:new )?virtual machines|(?:do not|never) create (?:new )?(?:vms|virtual machines)")
        # Owner decision 2026-12-27: KVM guests that the owner already registered are test hosts; none is created for a test.
        for doc in (self.canonical, self.procedure, cli, method):
            self.assertIn("existing owner-assigned kvm guests", doc.lower())
        for doc in (self.canonical, self.procedure, cli):
            self.assertRegex(doc.lower(), r"do not create (?:new )?vms\b[^.]*\bcontainers as test hosts")
        for readme in ("README.md", "README.ko.md"):
            content = (ROOT / readme).read_text(encoding="utf-8")
            self.assertIn("native", content.lower())
            self.assertNotIn("roadmap work for a later release line", content)

    def test_disposable_test_host_authorization_and_pretest_cleanup(self):
        # Owner approval covers assigned test hosts, not unrelated machines.
        self.assertIn("Owner-authorized destructive TEST HOST scope", self.canonical)
        self.assertIn("disposable test host", self.canonical)
        self.assertIn("No new VM certification", self.canonical)
        self.assertIn("Mandatory execution order on each assigned test host", self.canonical)
        self.assertIn("Clean the prior test installation", self.canonical)
        self.assertIn("clean → install → test", self.canonical)
        self.assertIn("specific cleanup effect", self.canonical)
        self.assertIn("do not disguise, reroute or bypass that denied effect", self.canonical)
        self.assertIn("Test-host disposability alone cannot override a security-tool denial.", self.canonical)
        self.assertIn("Owner's destructive test-host authorization", self.procedure)
        self.assertIn("disposable test machines", self.procedure)
        self.assertIn("Before the first product operation", self.procedure)
        self.assertIn("clean the prior E2E product/runtime state", self.procedure)
        self.assertIn("without waiting for extra owner approval", self.procedure)
        self.assertIn("Owner's destructive test-host authorization", self.procedure)
        self.assertIn("verify a clean start", self.procedure)
        self.assertIn("never retry such an effect under an alternate executor", self.procedure)
        self.assertIn("B014", self.procedure)
        self.assertIn("denied", self.procedure)
        # Neither portable contract leaks the live private host map.
        for doc in (self.canonical, self.procedure):
            self.assertNotIn("221.139.249.113", doc)
            self.assertNotIn("remote.xdr.ooo", doc)

    def test_canonical_points_to_owner_fix_first_procedure(self):
        self.assertIn("Owner-scoped test execution (2026-10-12)", self.canonical)
        self.assertIn("docs/E2E_EXECUTION_PROCEDURE.md", self.canonical)
        self.assertIn("ChatGPT", self.canonical)
        self.assertIn("this entire canonical document", self.canonical)
        self.assertIn("Never bypass a genuine security denial", self.canonical)

    def test_lab_readiness_is_diagnostic_not_a_separate_test_queue(self):
        self.assertIn("readiness is diagnostic", self.procedure.lower())
        self.assertIn("F001 and F007 remain open", self.procedure)
        self.assertIn("116 canonical IDs", self.procedure)
        self.assertIn("two complete same-HEAD", self.procedure)
        self.assertNotIn("starts this LAB-P0 readiness workstream first",
                         self.procedure)
        self.assertNotIn("P0 owner-ordered prerequisite sequence", self.procedure)
        self.assertIn("B014", self.procedure)

    def test_procedure_retains_full_e2e_quality(self):
        required = (
            "FULL_USER_E2E_SCENARIOS.md",
            "116 scenario", "3,600-second soak",
            "two same-HEAD PASS", "Selected runtime executes directly",
            "F001", "F004", "F005", "F006", "F007", "D001",
            "No new full E2E",
            "PROCESS_REGISTRY.tsv", "CLEANROOM_LEDGER.tsv",
            "status",  # diagnostics and status reports remain explicit
            "MCP", "OAuth", "B014",
            "WARMUP=60s", "STEADY_STATE_EACH_CASE=300s", "SOAK=3600s",
            "NOT_READY", "PASS1=0/PASS2=0",
            "FRP",
            "No Cursor", "cannot act as users",
        )
        text = self.procedure
        absent = [p for p in required if p not in text]
        self.assertEqual(absent, [], absent)
        self.assertNotIn("AI_FIRST_ANSWERS.tsv", text)

    def test_e2e_start_is_not_blocked_by_project_paperwork(self):
        self.assertNotIn("Gate R1: all actionable", self.procedure)
        self.assertNotIn("Do not start a new full run while", self.procedure)
        self.assertNotIn("Approval matrix first", self.procedure)
        self.assertIn("continue independent", self.procedure.lower())
        self.assertIn("B014", self.procedure)
        self.assertIn("116 scenario", self.procedure)
        self.assertIn("two same-HEAD PASS", self.procedure)
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("## Data Relay Link E2E fast path", agents)
        self.assertIn("packet-lint", agents)
        self.assertIn("work-admission", agents)
        self.assertIn("are diagnostics, not permission switches", agents)

    def test_obsolete_fcs_actor_launcher_is_not_required(self):
        self.assertFalse((ROOT / "tools/codex_fcs_actor_dispatch.py").exists())
        for path in ("docs/E2E_EXECUTION_PROCEDURE.md",):
            self.assertNotIn("codex_fcs_actor_dispatch.py",
                             (ROOT / path).read_text(encoding="utf-8"))

    def test_protocol_uses_standard_review_not_old_global_veto(self):
        procedure = self.procedure
        self.assertIn("existing working native session", procedure)
        self.assertIn("Ordinary platform review", procedure)
        self.assertNotIn("codex exec --approve-for-me", procedure)
        self.assertNotIn("codex exec --approve-for-me", self.procedure)
        self.assertNotIn("replace placeholders only after owner approval", procedure)
        self.assertNotIn("Fail-closed sanity check already performed", procedure)

    def test_owner_selected_runtime_owns_test_fix_retest_without_historical_launch_gates(self):
        fcs = (ROOT / "docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md").read_text()
        cli = (ROOT / "docs/CLI_ONLY_E2E_SCENARIOS.md").read_text()
        agents = (ROOT / "AGENTS.md").read_text()
        for stale in (
            "CODEX for TEST ONLY", "Only ChatGPT Chat implements fixes",
            "ChatGPT must implement the fixes", "No Codex source changes",
            "No new Codex testing is allowed until approved lab readiness GO",
            "only AFTER the owner-authorized cleanroom/readiness gate",
        ):
            self.assertNotIn(stale, fcs)
        self.assertNotIn("prepare every assigned test host", self.canonical)
        self.assertNotIn("FULL_USER_E2E never chooses or starts an implementation agent",
                         self.canonical)
        self.assertNotIn("read-only CLI on an already pinned", cli)
        self.assertNotIn("EXECUTOR=ChatGPT", self.canonical)
        self.assertNotIn("FINAL_AUDITOR=ChatGPT", self.canonical)
        self.assertNotIn("implemented/tested by ChatGPT", cli)
        self.assertIn("The current owner-selected runtime owns the complete test-and-fix loop", self.canonical)
        self.assertIn("current explicitly owner-selected implementer", agents)
        self.assertIn("record commands/exit codes/effects", agents)
        self.assertIn("freeze evidence -> fix -> focused regression", agents)
        self.assertIn("runtime non-destructive", fcs)
        self.assertIn("two complete same-HEAD", self.canonical)

    def test_real_scenario_ledger_is_updated_during_the_run(self):
        # Progress must be observable; old procedure delayed the 116-row
        # ledger until the entire run, hiding two hours of genuine attempts.
        self.assertIn("update the existing scenario-results.tsv row immediately",
                      self.procedure)
        self.assertIn("never leave a finished scenario as NOT_RUN", self.procedure)
        self.assertIn("intermediate scenario-results.tsv", self.canonical)
        self.assertIn("do not claim PASS without verified evidence", self.canonical)
        self.assertIn("update the existing scenario-results.tsv row immediately", self.procedure)
        self.assertIn("a checkpoint is not a release qualification", self.procedure)

    def test_open_runtime_continuity_findings_are_not_prematurely_closed(self):
        decision = (ROOT / "docs" / "F001_F007_RUNTIME_CONTINUITY_REMEDIATION.md"
                    ).read_text(encoding="utf-8")
        self.assertIn("F001=PARTIALLY_MITIGATED", decision)
        self.assertIn("F007=PARTIALLY_MITIGATED_FOR_METADATA_ONLY", decision)
        self.assertIn("DOES NOT close F001 or F007", decision)
        self.assertIn("PASS1=0", decision)
        self.assertIn("PASS2=0", decision)
        self.assertIn("RELEASE=HOLD", decision)

    def test_both_documents_require_prospective_isolation_and_lifetime_evidence(self):
        for token in ("authentic user input", "prospective", "server", "baseline"):
            self.assertIn(token.lower(), self.procedure.lower())
        self.assertIn("outside `/tmp`", self.procedure.replace("outside /tmp", "outside `/tmp`"))
        self.assertIn("artifacts", self.canonical.lower())
        self.assertIn("SOAK=3600s", self.canonical)
        self.assertIn("FULL_USER_E2E", self.canonical)



class RetainedAiMcpEvidenceContractTests(unittest.TestCase):
    def test_engineering_test_profile_uses_retained_ai_mcp_contract(self):
        tests_profile = (ROOT / ".engineering" / "tests.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("required retained AI/MCP evidence", tests_profile)
        self.assertNotIn("required AI-assisted mirror", tests_profile)

    def test_generic_procedure_and_canonical_contract_scope_real_retained_ai_mcp(self):
        procedure = PROCEDURE.read_text(encoding="utf-8")
        canonical = CANONICAL.read_text(encoding="utf-8")
        verifier = (ROOT / "scripts" / "check-pre-release-exhaustive-gates.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("actual AI Identity, AI Access, OAuth, or Native MCP behavior", procedure)
        self.assertIn("ordinary CLI/Bundle scenarios do not require an external adviser", procedure)
        self.assertNotIn("AI_ADVISER", procedure)
        self.assertNotIn("AI_FIRST_ANSWER", procedure)
        self.assertIn("RETAINED_AI_MCP_REQUIRED", canonical)
        self.assertIn("RETAINED_AI_MCP_RESULT", canonical)
        self.assertIn('FULL_E2E_DIRECT_ONLY_SCENARIOS = frozenset({"O-013", "O-014"})', verifier)
        self.assertIn("requires RETAINED_AI_MCP_REQUIRED=NO", verifier)
        self.assertIn("omits required AI/MCP evidence", verifier)
        self.assertFalse((ROOT / "tools" / "validate_codex_dual_role_pairs.py").exists())
        self.assertFalse((ROOT / "docs" / "CODEX_DUAL_ROLE_TEST_PROTOCOL.md").exists())

    def test_required_ai_mcp_rows_and_direct_only_rows_have_regressions(self):
        tests = (ROOT / "tests" / "test-pre-release-exhaustive-gates.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("test_full_e2e_direct_bundle_cases_do_not_require_ai_mirror", tests)
        self.assertIn("test_full_e2e_rejects_ai_mirror_requirement_for_direct_bundle_case", tests)
        self.assertIn("test_full_e2e_a016_cannot_waive_ai_mcp_on_required_scenario", tests)


class Canonical116E2EInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "tools"))
        import generate_full_user_e2e_inventory as generator
        cls.generator = generator
        cls.source = CANONICAL.read_text(encoding="utf-8")

    def test_original_116_scenarios_preserved_without_duplicate_subheadings(self):
        rows = self.generator.parse_scenarios(self.source)
        self.assertEqual(len(rows), 116)
        self.assertEqual(rows[0]["SCENARIO_ID"], "U-001")
        self.assertEqual(rows[-1]["SCENARIO_ID"], "X-010")
        self.assertEqual(len({row["SCENARIO_ID"] for row in rows}), 116)
        self.assertEqual(sum(row["SCENARIO_ID"] == "U-006" for row in rows), 1)
        counts = {key: sum(row["ROLE_GROUP"] == key for row in rows)
                  for key in self.generator.EXPECTED_COUNTS}
        self.assertEqual(counts, self.generator.EXPECTED_COUNTS)
        self.assertIn("MANDATORY", rows[0]["HEADING"])
        self.assertIn("CONDITIONAL", rows[-1]["HEADING"])

    def test_canonical_missing_or_duplicate_scenario_cannot_be_qualified(self):
        original = self.source
        self.assertIn("## U-001 —", original)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.generator.parse_scenarios(original.replace(
                "## U-001 —", "## U-002 —", 1
            ))
        with self.assertRaisesRegex(ValueError, "exactly 116"):
            self.generator.parse_scenarios(original.replace(
                "## U-001 —", "### U-001 —", 1
            ))

    def test_persistent_run_inventory_is_once_only_and_not_a_user_pass(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = Path(directory) / "owned-run"
            root.mkdir(mode=0o700)
            out = self.generator.write_inventory(
                root=root, content=self.source, repo_head="a" * 40,
            )
            with out.open(encoding="utf-8") as stream:
                rows = list(csv.DictReader(stream, delimiter="\t"))
            self.assertEqual(len(rows), 116)
            manifest = json.loads(
                (out.parent / "scenario-inventory-source.json").read_text()
            )
            self.assertFalse(manifest["actual_codex_persona_test_completed"])
            self.assertIn("NOT_ACTUAL_E2E", manifest["evidence_kind"])
            self.assertEqual(manifest["scenario_count"], 116)
            self.assertEqual(out.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                self.generator.write_inventory(
                    root=root, content=self.source, repo_head="a" * 40,
                )


if __name__ == "__main__":
    unittest.main()
