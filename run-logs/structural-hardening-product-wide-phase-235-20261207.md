# Phase 235 — align Server uninstall guidance with single-role conflict refusal

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `9dff61aa`.
- Frozen candidate `5e562292`, PR #338, #331/#332, other worktrees, deployments, installed hosts and shared test hosts were not touched.

## Finding and fix

- RED on prior source `7d7f2705`: `bash tests/test-single-role-preflight.sh` failed because `uninstall-server.sh --help` promised it would remove only Server artifacts when an Agent was also installed.
- Root cause: help text retained an obsolete combined-role preservation claim despite the supported single-role topology and existing fail-closed uninstall checks.
- GREEN: help now says ambiguous or conflicting role state stops before mutation. Added real disposable-root checks for both uninstaller entry points against opposite-role and conflicting state. The snapshots cover file bytes, object types, modes, symlink targets and directory entries.

## GREEN receipts

- `bash tests/test-single-role-preflight.sh`: PASS (`OPPOSITE_ROLE_INSTALL_NO_MUTATION=PASS`, `OPPOSITE_ROLE_UNINSTALL_NO_MUTATION=PASS`, `SINGLE_ROLE_UNINSTALL_HELP_CONTRACT=PASS`, `SINGLE_ROLE_PREFLIGHT=PASS`).
- `bash -n uninstall-server.sh tests/test-single-role-preflight.sh`: PASS.
- `git diff --check`: PASS.

## Exact residuals

- This closes only the stale Server uninstaller help claim and adds opposite/conflict no-mutation coverage.
- SRE-3 same-role installed lifecycle integration and restore/uninstall preservation across supported native platforms remain OPEN/PARTIAL.
- SRE-1 native Windows/macOS acceptance and ACR/SRE-4 integrated acceptance remain OPEN/PARTIAL.
- ACR-1 rendered external docs review, ACR-2 runtime/caller convergence, ACR-3 actual applicable user outcomes; CLI simplification, Remote Service UX, CLI-DISC-001..008; HSI, MHJ and PKG acceptance; A1–A15 current-candidate audit, N-002/N-003/N-006, 244 behavioral proof, retro current-HEAD verification and final candidate qualification remain as listed in the tracked ledger.
- No full test, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-directed ACR/SRE convergence with focused regressions, revisiting independent unfinished structural and roadmap requirements as required. No full-candidate verification is claimed.
