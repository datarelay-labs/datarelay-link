# Structural hardening product-wide — Phase 150

## ACR-2 retire Codex-specific user-pair protocol/tooling after caller migration

- **RED:** Updated generic-contract regression failed because `tools/validate_codex_dual_role_pairs.py` still existed. Its schema and validator hard-coded Codex thread/event fields, Direct-vs-AI-adviser pairs and AI-first-answer receipts. The only active callers were the supplementary protocol document, its canonical/procedure/`AGENTS.md` links, and documentation guard tests; no product runtime or test runner executed the validator.
- **Root cause:** After ACR-3 made evidence applicability scenario-specific and removed blanket AI-adviser mirrors, an old Codex/adviser evidence tool and protocol remained referenced as the authority for retained AI/MCP criteria.
- **Structural fix:** Migrated the remaining generic requirements into `docs/E2E_EXECUTION_PROCEDURE.md` and the canonical Full User E2E contract; updated `AGENTS.md` and all documentation guards. Deleted the Codex-specific validator and protocol. Canonical 116-ID scenario outcomes and `scripts/check-pre-release-exhaustive-gates.py` continue to require distinct actual AI/MCP evidence where applicable and allow O-013/O-014 direct-only treatment.
- **GREEN:** `python3 tests/test-e2e-owner-preflight-procedure.py` PASS 20/20; focused `tests/test-pre-release-exhaustive-gates.py` direct Bundle/no-mirror, rejecting mirror requirement on direct-only, and required AI/MCP evidence cases PASS 3/3; `git diff --check` PASS. Active source/docs contain no caller references; negative assertions in the regression confirm the retired files stay absent.
- Product checksum and release artifact refresh is deferred to the integrated freeze per Issue #45 execution method. Historical receipts remain untouched.
- Source/test commit: `8d482beec135c613657892a041b92d95918fc3a8`.
- PR #339 head verified at the source SHA. Exact-head combined status returned `statuses=[]`; push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

ACR-2 remains partial for other AI-specific runtime wording/tooling (including the final-commands export and v2.4 authority-reference items) and their caller migrations. ACR-1 remains partial for external public-doc repository/image review. ACR-3 retains actual Full User E2E and applicable AI/MCP user lanes as NOT_RUN. ACR/SRE-4 remains open. SRE-1 remains partial for native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity. SRE-3 remains open for integrated single-role qualification and ordinary lifecycle preservation. CLI simplification, Remote Service CLI UX, CLI-DISC-001..008, P0 #302 terminal acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
