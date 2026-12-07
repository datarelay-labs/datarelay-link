# Structural hardening product-wide — Phase 147

## SRE-1 restore and portable shared-lock protocol parity

- **RED:** Loading the pre-change `tools/frp-restore` from exact source `a6db74bc27ff3e906325b0362e110872aa3bf321`, with `flock` absent from `PATH` and an existing Server `${lock}.dir` PID lock, returned success and acquired the separate file lock (`RESTORE_ACQUIRED_FILE_LOCK=True`).
- **Root cause:** Shell installer/updater select `${lock}.dir` when the `flock` executable is unavailable. Python restore selected `fcntl.flock` based only on module availability, so it could proceed concurrently under a different lock protocol.
- **Structural fix:** restore now selects the file lock only when the `flock` executable is discoverable, matching shell clients. Otherwise it atomically creates the same private `${lock}.dir`, writes its PID with exclusive/no-follow creation, fails closed on an existing directory, and removes only its own PID directory. Added cross-process coverage against the actual Server fallback and added the restore preflight suite to Fast PR.
- **GREEN:** `python3 -m py_compile tools/frp-restore tests/test-restore-preflight.py`, `bash -n tests/test-single-role-preflight.sh`, `git diff --check`, `python3 tests/test-restore-preflight.py`, and `bash tests/test-single-role-preflight.sh` PASS. Receipts include `RESTORE_PORTABLE_SHARED_ROLE_LOCK=PASS`, `SERVER_RESTORE_PORTABLE_LOCK=PASS`, `SERVER_PORTABLE_LOCK_STALE_FAIL_CLOSED=PASS`, `SERVER_PORTABLE_LOCK_OWNERSHIP=PASS`, and `SINGLE_ROLE_PREFLIGHT=PASS`.
- No production lock, restore, service, or configuration was touched; all paths were temporary fixtures and `PATH` changes were subprocess-local.
- Source/test commit: `28f436c3922434aae2e122e290a183217e4281fc`.
- Evidence-only head `3735d9fe7d0596a9ddb235f022298a9b2c5fce8b` was verified as PR #339 head. Combined status and push workflow lookup for both source `28f436c3922434aae2e122e290a183217e4281fc` and evidence head returned empty (`statuses=[]`, `workflow_runs=[]`). No CI PASS is claimed.

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond tested shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
