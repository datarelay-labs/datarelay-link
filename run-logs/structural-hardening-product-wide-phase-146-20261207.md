# Structural hardening product-wide — Phase 146

## SRE-1 Server portable shared-lock race and ownership

- **RED:** A disposable lock fixture with a dead PID and `flock` hidden from the sourced Server helper returned success and replaced the existing PID record (`RED_RC=0`, lock PID changed to the test process). This reproduced the stale-delete/acquire race in `frp_acquire_server_lock`.
- **Root cause:** The Server fallback checked a PID and recursively removed `.dir` before acquiring it, allowing another contender's new lock to be deleted. Release also removed `.dir` without verifying that the current process owned it.
- **Structural fix:** Acquisition fails closed on every existing portable directory lock and requires operator review. Release removes `.dir` only when its PID file equals the current process PID. No stale lock is auto-deleted.
- **GREEN:** `bash tests/test-single-role-preflight.sh` PASS with `SERVER_PORTABLE_LOCK_STALE_FAIL_CLOSED=PASS`, `SERVER_PORTABLE_LOCK_OWNERSHIP=PASS`, `SERVER_RESTORE_SHARED_ROLE_LOCK=PASS`, `SERVER_AGENT_SHARED_LOCK=PASS`, `OPPOSITE_ROLE_INSTALL_NO_MUTATION=PASS`, and `SINGLE_ROLE_PREFLIGHT=PASS`. `bash -n install-server.sh tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS.
- Fallback behavior was exercised in a disposable subprocess by hiding only `command -v flock`; no system lock, installer, service, or host configuration was touched.
- Source/test commit: `ec7b5329afea287e7b706dc229b363007480846a`.
- Evidence-only head `65e6109766db54839b654249a0c2f148ee297b8b`; PR #339 head verified at the same SHA. Exact-head combined status returned `statuses=[]`; push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
