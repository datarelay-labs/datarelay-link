# Phase 232 — single-role audit contract and updater verification

## Scope and exact source

- Assigned worktree/branch only: `feat/structural-hardening-product-wide-20261204`.
- Documentation/regression source commit: `70e0b2fb4f85723fe713c4151dc20ae3e59ad2d2`.
- The updater regression was run immediately before this documentation commit at `d6383d150016666ce3a20b663724b4b4d41bb37b`; `tools/frp-update` and `tests/test-frp-update.sh` were unchanged by `70e0b2fb`.
- Frozen candidate `5e562292`, PR #338, #331/#332, deployments, shared hosts and other worktrees were not touched.

## Findings and regressions

1. SRE-3 updater dispatch is already reduced to one detected role. The updater's precheck rejects conflicting Server/Agent identity before mutation, mismatched role overrides fail, and the source contains no combined-role update dispatch. `bash tests/test-frp-update.sh` PASS on `d6383d15`: Server/Agent qualified package flows, no-op/update paths, rollback and preservation, conflict refusal with byte-for-byte fixture preservation, shared lock contention, and Agent lock selection (CASE K/L/M). This closes only the updater-dispatch slice; it does not close SRE-3 lifecycle acceptance.
2. The active CLI audit schemas used `BOTH` for multi-role capability applicability without defining that it means separate single-role hosts. RED: the new retirement-contract regression failed because the explanation was absent. GREEN: both CLI Exhaustive Audit and Feature/Scenario Reconciliation now define the term as separate Server-only and Agent-only hosts, never a combined-role host.
3. The new regression initially was absent from Fast PR. RED: `bash tests/test-orphan-suite-coverage.sh` reported the missing registration. GREEN: registered the focused closure suite in `tests/run-fast-pr.sh` and required its registration in the orphan guard.

## GREEN receipts

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py`: PASS 19/19.
- `bash tests/test-orphan-suite-coverage.sh`: PASS, 444 top-level and 68 Windows candidates.
- `bash -n tests/run-fast-pr.sh tests/test-orphan-suite-coverage.sh`: PASS.
- `bash -n tools/frp-update tests/test-frp-update.sh`: PASS.
- `git diff --check`: PASS.
- Exact `70e0b2fb` GitHub lookup after push: PR #339 head matched; combined statuses, PR workflow runs and push workflow runs were empty at capture. No CI PASS is claimed.

## Exact residuals

- SRE-3 remains OPEN for remaining restore/uninstall/coexistence code review and normal single-role backup/restore/reinstall integration; the updater slice alone is not completion.
- SRE-1 native Windows/macOS parity, native dual-role refusal and full lifecycle acceptance remain PARTIAL/NOT_RUN as applicable.
- ACR/SRE-4 full product/docs convergence, native lifecycle acceptance, actual retained MCP ALLOW/DENY, independent exact-candidate audit and FCS/Full User gates remain OPEN/NOT_RUN.
- ACR-1 external public docs/image review; ACR-2 runtime/caller convergence; ACR-3 actual applicable user evidence; CLI simplification; Remote Service UX; CLI-DISC-001..008; PKG-R2/P-1/P-4/H-4 and H-1/H-2/H-5; HSI-0..4 and MHJ-0..5 acceptance remain open/partial.
- A1–A15 (current exact-candidate disposition), N-002/N-003/N-006, all 244 behavioral proof rows except formal S4 closure, retro current-HEAD verification, final artifact/CI qualification and final non-Docker candidate gates remain open/partial. S6 residuals remain backlogged under the owner’s narrowed S6 directive; no ratchet or baseline was weakened.
- P0 evidence/product separation is recorded implemented in the ledger; integrated final candidate verification remains open.

No full regression, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action, or permission/authentication change was performed.

## Next action

Continue SRE-3/SRE-4 integration: inspect remaining active restore/uninstall single-role paths and tests, close only supported coexistence behavior, then advance to the remaining owner-ordered ACR work. Do not wait on empty CI lookups during DEV.
