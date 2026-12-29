#!/usr/bin/env python3
"""Regression for direct-only DRLink 2.4.0 canonical E2E derivation and scope."""
import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs/FULL_USER_E2E_SCENARIOS.md"
CLI = ROOT / "docs/CLI_ONLY_E2E_SCENARIOS.md"
FCS = ROOT / "docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md"
MASTER = ROOT / "docs/PRODUCT_MASTER.md"
GEN = ROOT / "tools/generate_cli_only_e2e_contract.py"
PATTERN = re.compile(r"^## ((?:U|O|A|S|C|P|X)-\d{3})\s+[—:-]", re.M)
EXCLUDED = {"U-007","U-011","A-006","C-006","P-011",
            "X-001","X-002","X-003","X-004","X-005","X-007","X-008","X-009","X-010"}

def module():
    spec=importlib.util.spec_from_file_location("generate_cli_only_e2e_contract",GEN)
    value=importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(value)
    return value

class CLIDerivationContractTest(unittest.TestCase):
    def test_original_116_preserved_and_direct_102(self):
        parent=PATTERN.findall(SOURCE.read_text(encoding="utf-8"))
        direct=PATTERN.findall(CLI.read_text(encoding="utf-8"))
        self.assertEqual(len(parent),116)
        self.assertEqual(len(set(parent)),116)
        self.assertEqual(len(direct),102)
        self.assertEqual(len(set(direct)),102)
        self.assertEqual(set(parent)-set(direct),EXCLUDED)
        self.assertEqual(set(direct),set(parent)-EXCLUDED)
        self.assertIn("## O-013 — Direct one-resource CLI workflow", CLI.read_text(encoding="utf-8"))
        self.assertIn("## O-014 — Direct multi-resource ConfigurationBundle workflow", CLI.read_text(encoding="utf-8"))

    def test_configuration_workflow_does_not_require_ai_configuration_adviser(self):
        source=SOURCE.read_text(encoding="utf-8")
        self.assertIn("direct operator editing, atomicity", source)
        self.assertIn("exercise the supported direct CLI and ConfigurationBundle workflows", source)
        self.assertNotIn("Export->AI->Reapply", source)
        self.assertNotIn("Export -> AI -> Reapply", source)
        self.assertNotIn("AI ConfigurationBundle", source)
        # Retain the distinct AI/MCP product acceptance and applicable mirrors.
        self.assertIn("separate actual AI/MCP user evidence only for scenarios that exercise AI Identity, AI Access, OAuth, or Native MCP behavior", source)
        self.assertIn("only for scenarios that exercise AI Identity, AI Access, OAuth, or Native MCP behavior", source)
        section=source.split("## A-016 —",1)[1].split("## A-017 —",1)[0]
        self.assertIn("RETAINED_AI_MCP_RESULT/EVIDENCE|NOT_APPLICABLE_WITH_REASON", section)
        self.assertIn("Do not require an external AI configuration adviser or mirror", section)
        self.assertNotIn("one AI-assisted use-case record", section)

    def test_full_user_e2e_requires_ai_mcp_evidence_only_where_applicable(self):
        source = SOURCE.read_text(encoding="utf-8")
        dimension_b = source.split("### Dimension B —", 1)[1].split("### Dimension C —", 1)[0]
        self.assertIn("actual AI/MCP user evidence only for scenarios that exercise", dimension_b)
        self.assertIn("O-013 and O-014 are direct CLI/Bundle scenarios", dimension_b)
        self.assertNotIn("For **every applicable Direct CLI semantic intent", dimension_b)

        section = source.split("### 6.8 Use-case-driven functional completeness", 1)[1].split("# 7. User scenarios", 1)[0]
        self.assertIn("do not repeat every ordinary cli use case through an external adviser", section.lower())
        self.assertIn("required AI/MCP scenarios cannot use N/A", section)
        self.assertNotIn("Every applicable use case above must be executed twice", section)
        self.assertNotIn("PUBLIC_COMMANDS_WITHOUT_AI_ASSISTED_USE", source)
        self.assertNotIn("USE_CASES_WITHOUT_AI_MIRROR", source)

    def test_a016_maps_retained_ai_mcp_and_direct_bundle_scenarios(self):
        source=SOURCE.read_text(encoding="utf-8")
        section=source.split("## A-016 —",1)[1].split("## A-017 —",1)[0]
        self.assertIn("Retained AI/MCP workflow", section)
        self.assertIn("AI Identity/AI Access", section)
        self.assertIn("retained Native MCP/AI Access", section)
        self.assertIn("direct export, edit, test, diff, apply, and reapply", section)
        self.assertNotIn("AI one-shot", section)
        self.assertNotIn("Export -> AI -> Reapply", section)
        cli_section=CLI.read_text(encoding="utf-8").split("## A-016 —",1)[1].split("## A-017 —",1)[0]
        self.assertNotIn("RETAINED_AI_MCP_RESULT/EVIDENCE", cli_section)
        self.assertIn("This direct-only profile does not require external AI configuration adviser or mirror evidence", cli_section)

    def test_finish_first_execution_matrix_matches_catalog(self):
        subprocess.run([sys.executable, str(ROOT/"tools/generate_cli_e2e_execution_matrix.py"), "--check"], check=True)
        matrix=(ROOT/"docs/CLI_E2E_EXECUTION_MATRIX.md").read_text()
        self.assertIn("116 original IDs, 102 CLI-only retained IDs, 359 criterion groups", matrix)
        # A3/A4 finalized the public catalog and added three examples; the
        # regenerated matrix must report the catalog's current total of 243.
        self.assertIn("137 public command paths and 245 catalog example entries", matrix)

    def test_every_public_command_path_is_in_both_user_contracts(self):
        catalog=json.loads((ROOT/"lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
        full=SOURCE.read_text(encoding="utf-8")
        direct=CLI.read_text(encoding="utf-8")
        missing_full=[" ".join(row["path"]) for row in catalog if " ".join(row["path"]) not in full]
        m=module()
        missing_cli=[" ".join(row["path"]) for row in catalog
                     if not m.AI_ONLY_CLI_COMMAND.match(" ".join(row["path"]))
                     and " ".join(row["path"]) not in direct]
        self.assertEqual(missing_full, [])
        self.assertEqual(missing_cli, [])

    def test_full_contract_has_one_uc_catalog_and_pinned_zero_touch_oracle(self):
        source=SOURCE.read_text(encoding="utf-8")
        uc_ids=re.findall(r"(?m)^\| (UC-\d{2}) ", source)
        self.assertEqual(len(uc_ids), 18)
        self.assertEqual(len(set(uc_ids)), 18)
        named=set()
        for line in source.splitlines():
            if re.match(r"\| UC-\d{2} ", line):
                named.update(re.findall(r"\b[UOASCPX]-\d{3}\b", line))
                for kind,first,last in re.findall(r"\b([UOASCPX])-(\d{3})\.\.\1-(\d{3})\b", line):
                    named.update("%s-%03d" % (kind,n) for n in range(int(first),int(last)+1))
        ids=set(re.findall(r"(?m)^#+ ([UOASCPX]-\d{3})\b", source))
        self.assertEqual(len(ids), 116)
        self.assertEqual(sorted(ids-named), [], "scenarios that belong to no use case")
        section=source.split("## A-018 —",1)[1].split("## A-019 —",1)[0]
        self.assertIn("script SHA-256", section)
        self.assertIn("Server public-key pin", section)
        self.assertNotIn("No extra configuration or inline verifier", section)

    def test_e1_contract_corrections_stay_in_parity(self):
        source=SOURCE.read_text(encoding="utf-8")
        draft=(ROOT/"docs/FULL_USER_E2E_APPLICATION_MATRIX_DRAFT.md").read_text(encoding="utf-8")
        contract_titles={sid:title.strip() for sid,title in re.findall(r"(?m)^## ((?:U|O|A|S|C|P|X)-\d{3}) — (.+)$",source)}
        draft_titles={sid:title.strip() for sid,title in re.findall(r"(?m)^\| ((?:U|O|A|S|C|P|X)-\d{3}) \| ([^|]+) \|",draft)}
        self.assertEqual(draft_titles,contract_titles)
        env=source.split("**Owner execution-environment decision",1)[1].split("##",1)[0]
        self.assertIn("KVM guests",env)
        self.assertIn("Do not create new VMs",env)
        procedure=(ROOT/"docs/E2E_EXECUTION_PROCEDURE.md").read_text(encoding="utf-8")
        self.assertIn("GitHub-provided runners may run pull-request code checks",procedure)
        startup=source.split("# Appendix B — deterministic trigger lookup",1)[1]
        self.assertNotIn("Probe configured hosts in parallel",startup)
        self.assertIn("Execute the section 5.3 clean-room gate on every assigned host",startup)
        self.assertIn("Begin each independently eligible scenario with its actual configured action",startup)
        section=source.split("## U-012 —",1)[1].split("## U-013 —",1)[0]
        for cmd in ("set proxy <URL>","show proxy","unset proxy"):
            self.assertIn(cmd,section)
        for name in ("system update check-rollback","system update rollback"):
            self.assertIn(name,source)
        section=source.split("## O-004 —",1)[1].split("## O-005 —",1)[0]
        for cmd in ("set server publication-domain","set server web-publishing enabled","move start","move finish","move cancel"):
            self.assertIn(cmd,section)

    def test_generated_file_matches_current_full_source_exactly(self):
        m=module()
        self.assertEqual(CLI.read_text(encoding="utf-8"),m.render())

    def test_mixed_exclusions_without_wholesale_parent_drops(self):
        m=module()
        direct=CLI.read_text(encoding="utf-8")
        for item in m.MIXED:
            self.assertRegex(direct,re.compile(r"^## "+re.escape(item)+r" — ",re.M))
        self.assertNotIn("AI_ASSISTED_RESULT/EVIDENCE",direct)
        self.assertNotIn("system diagnostics mcp",direct)
        self.assertNotRegex(direct, re.compile(r"(?m)^(?:set|unset) mcp-server\b"))
        self.assertNotRegex(direct, re.compile(r"(?m)^set ai-identity\b"))

    def test_referenced_shared_rules_are_standalone(self):
        s=CLI.read_text(encoding="utf-8")
        for token in ("### 1.3.2 Mandatory repetition",
                      "### 1.3.3 Manual-free operator",
                      "### 1.4.1 Scenario prerequisites",
                      "MANDATORY_REPEAT_COVERAGE=100%",
                      "FAIL_PRECONDITION",
                      "WARMUP=60s","STEADY_STATE_EACH_CASE=300s","SOAK=3600s",
                      "EXTENDED_SOAK=8h","ENDURANCE_SOAK=24h"):
            self.assertIn(token,s)

    def test_mcp_is_in_v240_product_but_not_direct_scope(self):
        m=MASTER.read_text(encoding="utf-8")
        c=CLI.read_text(encoding="utf-8")
        self.assertIn("For the v2.4.0 target, the server-side MCP Bridge is included",m)
        self.assertIn("EXCLUDED_AI_MCP",c)
        self.assertIn("FULL_USER_E2E_PASS",c)
        self.assertNotIn("## U-007 —",c)

    def test_fcs_scope_separation_and_current_implementer(self):
        f=FCS.read_text(encoding="utf-8")
        a=(ROOT/"AGENTS.md").read_text(encoding="utf-8")
        for x in ("FCS_CLI_ONLY", "FCS_FULL", "13", "EXCLUDED_AI_MCP"):
            self.assertIn(x,f)
        self.assertIn("CHATGPT_CHAT",a)
        self.assertIn("current",a.lower())
        self.assertIn("CURRENT",f.upper())

    def test_real_denial_never_weakened(self):
        s=CLI.read_text(encoding="utf-8")
        self.assertIn("An actual current denial remains binding",s)
        self.assertIn("do not bypass",s)
        self.assertIn("same authorized tool/target",s)
        self.assertIn("not a permanent ban",s)

if __name__=="__main__":
    unittest.main()
