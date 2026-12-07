# Structural hardening product-wide — Phase 151

## ACR-2 generic CLI authority caller migration

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `46d4008e1f8138911458ba412601473f267b1e39` (`Use generic CLI authority in E2E contracts`), pushed to existing PR #339.
- No changes were made to the frozen candidate/PR #338, other worktrees, deployments, hosts, permissions, or live configuration.

### Finding and correction

The export command wording and `lib/drlink_v24.py` authority were already generic at this source: Phase 102 records the RED/GREEN regression for export text at `c3b7b04436f63ae12c44b933148197e5f56c6f37`, and the module header points to `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`. ACR-2 caller migration was still incomplete: Full User E2E used the AI-specific master as its CLI authority and in its precedence/navigation citations; the generated CLI-only contract retained the AI-specific navigation citation.

Added `test_full_user_and_cli_only_contracts_use_generic_cli_authority`. RED reproduced the stale authority in Full User E2E. Updated Full User E2E's authority, precedence and navigation references plus the generated CLI-only navigation reference to the generic CLI master. This preserves retained AI/MCP acceptance criteria while assigning general command and navigation semantics to the public CLI authority.

### GREEN evidence

- `python3 tests/test-e2e-owner-preflight-procedure.py E2EProcedureGuard.test_full_user_and_cli_only_contracts_use_generic_cli_authority` — PASS (1/1).
- `python3 tests/test-v24-doc-consistency.py` — PASS (10/10).
- `git diff --check` — PASS.
- Exact source SHA: `46d4008e1f8138911458ba412601473f267b1e39`.
- GitHub combined status at source SHA: `statuses=[]`.
- GitHub pull_request and push workflow lookups: `workflow_runs=[]` at capture. No CI PASS is claimed.

## Exact residual IDs

ACR-2 broader runtime/caller convergence; ACR-1 external docs/image review; ACR-3 actual Full User E2E and applicable AI/MCP user lanes (NOT_RUN); ACR/SRE-4; SRE-1 native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity; SRE-3 integrated single-role qualification; CLI simplification UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; P0 #302 terminal acceptance; A1–A15, N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral-closure rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; and final frozen-candidate full test/audit/batch-fix/reverification. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
