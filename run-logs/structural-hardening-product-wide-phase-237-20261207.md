# Phase 237 — cover first-use AI Access Rule discovery in a real PTY

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Test commit: `d2d3da19`.
- Frozen candidate `5e562292`, PR #338, #331/#332, other worktrees, deployments, installed hosts and shared E2E hosts were not touched.

## Change

- Added a second actual GNU Readline PTY session with an empty Server AI Access Rule inventory.
- The test presses Tab at `set ai-access ` and requires the prompt to show free-form Rule creation, distinguish global `enabled`/`disabled` behavior, and avoid dispatching a mutation.
- This extends an existing implementation and earlier PTY coverage; it does not claim CLI-DISC-001 completion or real-user acceptance.

## Receipt

- `bash tests/test-frpctl-pty-completion.sh`: PASS; `PTY_EMPTY_AI_ACCESS_RULE_DISCOVERY=PASS`, with existing CLI and Remote Service discovery cases also passing.
- `git diff --check`: PASS.

## Exact residuals

- CLI-DISC-001 real novice-user outcomes and CLI-DISC-002..008 inventory, cross-surface matrix, security/state matrix, and exhaustive recheck remain OPEN/NOT_RUN.
- SRE-3 integrated same-role lifecycle, SRE-1 native Windows/macOS, ACR/SRE-4, ACR-1/2/3 remaining acceptance, CLI simplification/Remote Service UX, HSI/MHJ/PKG, A1–A15, N-002/N-003/N-006, 244 behavioral proof, retro current-HEAD replay and final candidate gates remain as recorded in the ledger.
- No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-ordered ACR/SRE and remaining CLI implementation with focused regressions; keep the full CLI/user gates for the integrated frozen candidate.
