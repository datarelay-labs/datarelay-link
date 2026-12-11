# Structural hardening product-wide — Phase 181

## CLI discovery: protect Fast PR registration

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Source/test HEAD: `8f01f6f11c618aad0ddb35a1b6e63e57c938f3dc`
- PR #339: https://github.com/datarelay-labs/datarelay-link/pull/339

### RED → GREEN

- RED: temporarily removing `python3 tests/test-ai-access-rule-discovery.py` from `tests/run-fast-pr.sh` caused the coverage guard to fail with `required public UX regression is not registered in run-fast-pr.sh`.
- Restored the Fast PR runner immediately; no committed test was disabled.
- GREEN: `tests/test-orphan-suite-coverage.sh` explicitly requires the CLI discovery suite. `bash tests/test-orphan-suite-coverage.sh`: PASS (442 top-level + 68 Windows candidates); `git diff --check`: PASS.
- Source/test commit `8f01f6f11c618aad0ddb35a1b6e63e57c938f3dc` pushed to PR #339.
- Exact-head combined statuses: empty. `pull_request` workflow runs: empty. `push` workflow runs: empty. CI is NOT_REPORTED; no CI PASS claimed.

## Exact residuals

CLI-DISC-001..008 actual installed Server/Agent role and user journey reconciliation remains open. Remote Service live Server/Agent/macOS/offline-timeout acceptance, P0 #302 terminal acceptance, A1–A15, N-002/N-003/N-006, 244 behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, remaining ACR/SRE, P-1/P-4, H-1/H-2/H-5, and final frozen-candidate full test/audit/repair remain open or partial in the tracked ledger.
