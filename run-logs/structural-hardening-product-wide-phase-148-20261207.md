# Structural hardening product-wide — Phase 148

## SRE-1 Server-to-updater portable lock contention

- Expanded CASE L to launch the actual Server `frp_acquire_server_lock` helper in a separate process with only `command -v flock` hidden, then run `frp-update --check` with its directory fallback forced against the same disposable lock path.
- **GREEN:** `bash tests/test-frp-update.sh` PASS, including `CASE L FRP update joins shared host-role lock` and final `UPDATE_REGRESSION_TESTS=PASS`; existing package, Server/Agent update, rollback, role-conflict and state-preservation cases passed. `bash -n tests/test-frp-update.sh` and `git diff --check` PASS.
- This adds process-level integration evidence between the Server installer helper and actual updater; it does not claim native OS installation/service activation acceptance.
- Source/test commit: `acfa21474ec7bf47d083351f073efaebf9439a59`.
- PR #339 head verified at the source SHA. Exact-head combined status returned `statuses=[]`; push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond tested shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
