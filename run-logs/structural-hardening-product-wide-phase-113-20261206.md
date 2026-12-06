# Structural hardening product-wide — Phase 113

## ACR-2 retained AI/MCP role protocol convergence

The supplemental dual-role protocol still prescribed a separate tool-free AI Adviser actor, first-answer byte receipts, and mirrored role evidence, although the current canonical product contract requires distinct real AI/MCP evidence only for applicable AI Identity/Access, OAuth, Native MCP, or client behavior. Ordinary CLI/Bundle scenarios are Direct-only; O-013/O-014 remain direct CLI/Bundle workflows. The old procedure test class generated synthetic Adviser/Operator event fixtures for the retired protocol and duplicated evidence checks already enforced by the canonical pre-release verifier.

RED evidence: `E2EProcedureGuard.test_retained_ai_mcp_protocol_uses_real_product_evidence_without_adviser_actor` failed before the fix because `docs/CODEX_DUAL_ROLE_TEST_PROTOCOL.md` still contained `AI_ADVISER` and the obsolete adviser workflow.

GREEN evidence:

- Protocol now limits separate actor contexts to actual retained AI/MCP scenarios, requires authentic scenario/candidate/effect evidence, and states that ordinary CLI/Bundle scenarios have Direct evidence without an adviser or mirror.
- Replaced the obsolete synthetic Adviser validator fixture tests with contract regressions binding the protocol to canonical retained AI/MCP fields and direct-only O-013/O-014 verifier rules. Existing canonical verifier tests continue to exercise required retained AI/MCP evidence and rejection of mirrored requirements for direct-only Bundle cases.
- Source commit: `dee8640ea5f388a03613d4b465e939b1f04e00bb` (pushed to `feat/structural-hardening-product-wide-20261204`, PR #339).
- `python3 tests/test-e2e-owner-preflight-procedure.py RetainedAiMcpEvidenceContractTests` — PASS 2/2.
- `python3 tests/test-e2e-owner-preflight-procedure.py` — PASS 19/19.
- `python3 tests/test-pre-release-exhaustive-gates.py` — PASS 58/58 (3.538s).
- `git diff --check` — PASS.

No actual user or AI/MCP persona lane, full test suite, exhaustive audit, artifact regeneration, merge, or release was performed. Exact-head GitHub CI is to be checked at the next bounded status lookup; no CI result is inferred.

## Exact residual IDs

Owner execution method work remains: P0 #302 terminal integration/acceptance; ACR/SRE requirements; CLI simplification; Remote Service CLI UX (UX-02/03/06); CLI-DISC-001..008; then freeze one exact candidate, run full test and exhaustive audit, collect all defects, batch-fix, and repeat full verification to zero. Structural/acceptance residuals from the product-wide ledger remain: A1–A15 final-candidate dispositions; N-002/N-003/N-006; F-014/F-012 final exact-candidate review; 244 behavioral-closure entries (only S4 formally closed); MHJ-0..5 applicable acceptance; HSI-0..4 acceptance; PKG-0..5 acceptance; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 remaining runtime/caller convergence; ACR-3 remaining mixed-scenario convergence and actual eligible user lanes; ACR/SRE-4; SRE-1 native/Windows/concurrency acceptance; SRE-3 integrated qualification; and final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded by owner scope. Governance `pull_request_target` remains BLOCKED_PLATFORM_POLICY and does not block development.
