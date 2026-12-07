# Structural hardening product-wide — Phase 145

## SRE-1 portable host-role lock fallback

- **RED:** new CASE L fallback checks in `bash tests/test-frp-update.sh` failed because the updater proceeded while the shared `${lock}.dir` PID lock existed. Review of stale-lock recovery identified that deleting a directory after checking its PID could race with another contender creating a fresh lock at the same path.
- **Root cause:** Phase 143 acquired the shared lock only through `flock`; unlike the Server installer, `frp-update` had no portable directory-lock fallback.
- **Structural fix:** the updater uses the shared file lock when `flock` is available and the matching owner PID directory protocol otherwise. The fallback fails closed on every pre-existing directory lock, including stale or malformed PID records, so it cannot delete a lock another process has just created. It uses private directory/PID modes and removes only its own lock at exit. A test-harness-only switch exercises this fallback on Linux without changing host tools.
- **GREEN:** `bash tests/test-frp-update.sh` PASS including Server/Agent file-lock contention, portable directory-lock contention, preservation of a stale PID directory for operator review, cleanup, existing role-conflict and rollback cases; final `UPDATE_REGRESSION_TESTS=PASS`. One intermediate run caught and corrected an outdated assertion message. `bash -n tools/frp-update tests/test-frp-update.sh` PASS; `git diff --check` PASS.
- No live host lock, installer, service, update, or configuration was touched; all lock paths were disposable test fixtures.
- Initial fallback commit: `b334f414` (`fix: retain role lock fallback for FRP updates`); race-safe follow-up commit and final evidence manifest will be recorded after source commit.

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
