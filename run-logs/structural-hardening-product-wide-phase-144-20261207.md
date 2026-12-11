# Structural hardening product-wide — Phase 144

## SRE-1 shared-lock regression coverage across updater roles

- Extended CASE L to exercise valid Server and Agent-only fixture roots while a separate process holds the same disposable shared host-role lock. Both updater paths must return the shared-lock denial before role-specific update work. The fixture also asserts the held lock is mode `0600`.
- **GREEN:** `bash tests/test-frp-update.sh` PASS, including Server and Agent shared-lock refusals, CASE K conflicting-role no-mutation and all existing updater rollback cases; final `UPDATE_REGRESSION_TESTS=PASS`. `bash -n tests/test-frp-update.sh` and `git diff --check` PASS.
- This extends the regression for the root cause fixed in Phase 143; it does not claim native installed-host race acceptance or change production behavior.
- Regression/evidence commit: `44000fd0` (`test: cover updater lock across host roles`).

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
