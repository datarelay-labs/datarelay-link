# Structural hardening product-wide — Phase 108

## ACR-3 Full User E2E retained AI/MCP applicability convergence

Aligned the canonical Full User E2E contract with the owner-selected evidence boundary: Direct CLI/Bundle scenarios remain direct user work, and actual AI/MCP evidence/repetition is required only for scenarios that exercise AI Identity, AI Access, OAuth, or Native MCP. Replaced the blanket “repeat every use case through AI assistance” instruction with scenario-applicable retained AI/MCP work. Updated the scenario result schema and A-016 rule labels to name retained AI/MCP applicability explicitly. Clarified recovery guidance in the mistake matrix and S-024.

Updated the CLI-only contract generator so it removes retained AI/MCP-only recovery and concurrency language from the direct-only derivative. Regenerated `docs/CLI_ONLY_E2E_SCENARIOS.md` without dropping original scenario IDs.

RED evidence: pre-change canonical language required every applicable use case to be repeated through AI assistance and repeated broad AI/mirror gates; the new focused assertion rejected those phrases. The first generator write also failed on the newly scoped S-024 wording; a narrow S-024 derivative transformation resolved it. Two parity assertions referred to obsolete canonical wording and were updated to check the current retained AI/MCP scope.

GREEN evidence:

- `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 10/10.
- `python3 tests/test-cli-only-e2e-contract.py` — PASS 13/13.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `bash tests/test-release-docs.sh` — PASS (`RELEASE_DOCS_TEST=PASS`).
- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py ReleaseRecoveryDualRoleAuditDocsClosure.test_public_doc_command_parity` — PASS 1/1.
- `git diff --check` — PASS.

No actual Full User E2E, CLI-only live execution, or retained AI/MCP persona lane was performed or claimed. No full audit, candidate freeze, artifact refresh, or release qualification was performed.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15; N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral proof rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 mixed-scenario FCS/release evidence convergence and actual eligible Direct/AI/MCP lanes; ACR/SRE-4; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery are excluded by owner scope.

Next development action: continue the next unfinished P0/A1–A15/ACR/SRE item in roadmap order with focused regression only. Do not wait for pending CI before advancing independent DEV work.
