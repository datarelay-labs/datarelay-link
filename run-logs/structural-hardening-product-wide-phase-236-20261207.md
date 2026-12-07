# Phase 236 — remove remaining stale uninstall coexistence comment

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `4291df60`.
- Frozen candidate `5e562292`, PR #338, #331/#332, other worktrees, deployments and installed/shared test hosts were not touched.

## Finding and fix

- RED on prior source `aea48098`: the new contract regression failed because `uninstall-server.sh` still said shared libraries must remain when a client role was installed.
- Root cause: a stale comment described the retired combined-role topology although the uninstaller rejects conflicting role state before mutation and performs canonical Server cleanup for an accepted Server-only state.
- GREEN: removed only the obsolete comment. No product behavior or file cleanup was changed.

## GREEN receipts

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py`: PASS 22/22.
- `bash -n uninstall-server.sh`: PASS.
- `git diff --check`: PASS.

## Exact residuals

- SRE-3 same-role installed lifecycle integration and restore/uninstall preservation across supported native platforms remain OPEN/PARTIAL.
- SRE-1 native Windows/macOS acceptance and ACR/SRE-4 integrated acceptance remain OPEN/PARTIAL.
- ACR-1 rendered external docs review, ACR-2 runtime/caller convergence, ACR-3 actual applicable user outcomes; CLI simplification, Remote Service UX, CLI-DISC-001..008; HSI/MHJ/PKG remaining acceptance; A1–A15 current-candidate audit, N-002/N-003/N-006, 244 behavioral proof, retro current-HEAD verification and final candidate qualification remain as listed in the tracked ledger.
- No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-directed ACR/SRE convergence with focused regressions, then reselect the next unfinished owner-priority item. No full-candidate verification is claimed.
