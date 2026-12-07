# Structural hardening product-wide — Phase 172

## SRE-3 / SRE-1: keep Agent updates on the Agent lifecycle lock

- Source commit: `7163285a12746921be94f7bbbca8fe580b3d0296`, pushed to the existing PR #339 branch.
- RED on prior source `743b794d`: added CASE M to `tests/test-frp-update.sh`. It creates a valid isolated Agent fixture plus stale Server `frps` and `frps.toml` artifacts, holds the Agent lifecycle lock, then invokes `frp-update --check`. The old `HAS_SERVER` compatibility branch selected the Server lock and exited successfully, so the new regression failed with `CASE M Agent updater bypassed the Agent lock due to stale Server artifacts`.
- Root fix: updater lifecycle-lock selection now follows the already validated single `UPDATE_ROLE`; it no longer changes an Agent update to the Server lock because stale Server binaries/config files exist. Server-binary presence remains part of Server-role precheck validation.
- GREEN on exact source `7163285a12746921be94f7bbbca8fe580b3d0296`: `bash tests/test-frp-update.sh` PASS (`CASE M Agent update stays on Agent lifecycle lock`, `UPDATE_REGRESSION_TESTS=PASS`, token/registry preservation PASS); `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py` PASS 17/17; `bash -n tools/frp-update tests/test-frp-update.sh` PASS; `git diff --check` PASS.
- Fixture is temporary; `--check` is denied before update/download and no stale file is changed.
- Exact-source GitHub PR workflows at capture: lint, Windows, macOS and Engineering System QUEUED; P0 derived synchronization SKIPPED by policy. No CI PASS claimed.

## Exact residual IDs

- SRE-1 native competing lifecycle race, interrupted-operation boundaries, Windows/macOS parity and full acceptance remain open. SRE-3 remaining role dispatch/lifecycle integration remains open.
- ACR-1 external public-doc review; ACR-2 remaining runtime/caller convergence; ACR-3 real applicable user outcomes; ACR/SRE-4; CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 independent audit; N-002/N-003/N-006; F-014/F-012; all 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, release-artifact refresh, live E2E, production/shared-host action, merge, Ready, deployment or release was performed.
