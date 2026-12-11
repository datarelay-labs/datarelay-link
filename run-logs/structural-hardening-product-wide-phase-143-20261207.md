# Structural hardening product-wide — Phase 143

## SRE-1 updater participation in the shared host-role lock

- **Root cause:** `tools/frp-update` took a Server lifecycle lock for Server upgrades and an Agent management lock for Agent upgrades, but did not take the shared host-role lock used by installs and restore. Role precheck could therefore race an opposite-role install or restore.
- **RED:** `bash tests/test-frp-update.sh` failed at new CASE L: while a separate process held the configured shared host-role lock, `frp-update --check` proceeded instead of refusing.
- **Structural fix:** the updater now acquires the shared Server/Agent host-role lock before role detection, refuses unsafe lock paths and lock contention, and releases the lock through its existing exit cleanup. Existing Server lifecycle and Agent management locks remain in place for their same-role serialization.
- **GREEN:** final `bash tests/test-frp-update.sh` PASS, including CASE L shared-lock exclusion, CASE K conflicting-role no-mutation, normal update/rollback cases, and final `UPDATE_REGRESSION_TESTS=PASS`. `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates). `bash -n tools/frp-update tests/test-frp-update.sh tests/run-fast-pr.sh` PASS; `git diff --check` PASS.
- Registered the updater regression in Fast PR. Full Fast PR and exact-head GitHub CI were not run/waited during DEV per owner method.
- No host, service, install, update, or live configuration was changed; fixtures and locks were disposable under the test temp directory.
- Source/test commit: `2b8adfb9` (`fix: serialize FRP updates with host role changes`).

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
