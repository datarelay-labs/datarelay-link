# Phase 238 — clarify role-scoped recovery marker rationale

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `f6782166`.
- Frozen candidate `5e562292`, PR #338, #331/#332, other worktrees, deployments, installed hosts and shared E2E hosts were not touched.

## Finding and fix

- RED on prior source `3a57760d`: the new source-contract regression failed on a comment saying role-specific markers prevent dual-role collision.
- Root cause: the comment retained a rationale from the unsupported combined-role topology. Owner scope explicitly keeps per-role markers for separate recovery paths and explicit legacy marker handling.
- GREEN: changed the comment to state that per-role markers keep recovery paths explicit and legacy state is never guessed. The Server/Agent marker paths and implementation remain unchanged.

## GREEN receipts

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py`: PASS 23/23.
- `bash -n lib/frp-common.sh`: PASS.
- `git diff --check`: PASS.

## Exact residuals

- SRE-3 same-role installed lifecycle integration and SRE-1 native Windows/macOS acceptance remain OPEN/PARTIAL.
- ACR/SRE-4 product/docs lifecycle, native acceptance, retained MCP ALLOW/DENY and actual user gates remain OPEN/PARTIAL.
- ACR-1/2/3 remaining outcomes, CLI simplification, Remote Service UX, CLI-DISC-001..008 final user/full-matrix acceptance, remaining MHJ/HSI/PKG, A1–A15 current-candidate review, N-002/N-003/N-006, 244 behavioral proof, retro current-HEAD verification and final candidate qualification remain as listed in the ledger.
- No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-ordered ACR/SRE work with a focused implementation slice, then reselect unfinished roadmap items. No full-candidate verification is claimed.
