# Structural hardening product-wide — Phase 107

## ACR-3 release validation contract convergence

The release validation documents contradicted the owner-approved direct CLI/ConfigurationBundle acceptance contract. They still required broad `AI-assisted parity` and an `AI_COPY_PASTE_REAL_E2E` gate, while ordinary CLI/Bundle workflows no longer require an external configuration adviser or mirror.

Updated `docs/RELEASE_VALIDATION.md` to describe retained AI Identity/Access, OAuth, and Native MCP acceptance only in applicable user scenarios, rename the ConfigurationBundle gate as direct CLI/Bundle validation, and remove the retired copy/paste adviser criterion. Removed the corresponding obsolete evidence field from `docs/RELEASE_CHECKLIST.md`. Added a focused documentation regression in `tests/test-release-docs.sh` to prevent reintroducing blanket adviser/mirror requirements while retaining explicit AI/MCP acceptance scope.

RED evidence: the prior `docs/RELEASE_VALIDATION.md` did not contain the current direct CLI/Bundle scope assertion (`grep` exit 1) and did contain `AI_COPY_PASTE_REAL_E2E=PASS` (`grep` exit 0).

GREEN evidence on the updated source:

- `bash tests/test-release-docs.sh` — PASS (`RELEASE_DOCS_TEST=PASS`).
- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py ReleaseRecoveryDualRoleAuditDocsClosure.test_public_doc_command_parity` — PASS (1/1).
- `git diff --check` — PASS.

No Full User E2E, actual persona lane, or retained AI/MCP user lane was run or claimed. No full regression, exhaustive audit, CI wait, or artifact refresh was run under the integrated DEV method.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15 independent current-candidate dispositions; N-002/N-003/N-006; F-014/F-012 final exact-candidate review; 244/244 behavioral proof rows (only S4 formally closed); MHJ-0..5 applicable acceptance; HSI-0..4 remaining app acceptance; PKG-0..5 remaining platform acceptance; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 mixed-scenario evidence convergence and actual Direct/AI/MCP lanes; ACR/SRE-4 integration; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, and SRE-2 remain excluded by owner scope.

Next development action: continue the next unfinished P0/A1–A15/ACR/SRE item in roadmap order with focused regression only; do not run integrated final qualification before all in-scope DEV work is complete.

Source/evidence commit: `cc3fbc02b29f596b0c4465fd6d340b858b18b2e6`.
