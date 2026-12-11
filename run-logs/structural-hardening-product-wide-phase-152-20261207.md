# Structural hardening product-wide — Phase 152

## ACR-1/ACR-3 retire the external AI adviser audit contract

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `2c73df3cdf11c3a0ecabc3feef176ec1b788c56d` (`Retire external AI adviser audit contract`), pushed to existing PR #339.
- No frozen candidate, other worktree, deployment, host, permission, or live configuration was changed.

### Finding and structural correction

The retired external configuration-adviser audit remained an active command trigger and companion in `AGENTS.md`, `CLI_EXHAUSTIVE_AUDIT.md`, `DOCUMENTATION_INDEX.md`, and the Full User E2E header. Its natural-language → generated command/Bundle → AI recovery requirements applied to a retired product workflow. Retained AI Identity, AI Access, OAuth, and Native MCP acceptance is already represented in the applicable `FCS_FULL` and Full User E2E scenarios.

Added a regression asserting the old contract has no active callers and retained AI/MCP behavior still routes through FCS_FULL and Full User E2E. RED reproduced while the legacy document existed. Migrated triggers and authority text to generic retained-product contracts, deleted the retired audit document, and regenerated `CLI_ONLY_E2E_SCENARIOS.md` from its canonical source. The 116 canonical IDs, 102 direct CLI IDs, and 14 AI/MCP exclusions remain unchanged.

### GREEN evidence

- `python3 tests/test-e2e-owner-preflight-procedure.py` — PASS (22/22).
- `python3 tests/test-cli-only-e2e-document-parity.py` — PASS (10/10).
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `python3 tests/test-v24-doc-consistency.py` — PASS (10/10).
- `bash tests/test-release-docs.sh` — PASS.
- `git diff --check` — PASS.
- Exact source SHA: `2c73df3cdf11c3a0ecabc3feef176ec1b788c56d`.
- GitHub combined status: `statuses=[]`; pull_request and push workflow lookups returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

ACR-1 external public documentation/image review; ACR-3 full FCS/release verifier and actual Full User E2E/applicable AI/MCP user lanes (NOT_RUN); ACR/SRE-4 integration; SRE-1 native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity; SRE-3 integrated single-role qualification; CLI simplification UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; P0 #302 terminal acceptance; A1–A15, N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral-closure rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; and final frozen-candidate full test/audit/batch-fix/reverification. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
