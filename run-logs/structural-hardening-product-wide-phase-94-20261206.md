# Structural hardening product-wide — Phase 94

Source implementation commit: `05c14c051d70f61f25c87009f68fa699918c5701`
Evidence/report commit: pending

## SRE-1 Server role-check race window

Server install previously performed the role preflight, migrated legacy paths, and only then acquired the Server/Agent shared lock. A competing Agent could change the host role between the initial preflight and lock acquisition. Server now acquires the shared lock before migration and re-runs the role classifier while holding it; a conflicting/Agent identity fails before migration or Server preparation. The initial read-only preflight remains ahead of lock acquisition.

RED on source `edcf6b97`: `tests/test-single-role-preflight.sh` failed its new ordering assertion because lock acquisition did not precede the last role check and legacy migration.

GREEN on source `05c14c05`:

- `bash tests/test-single-role-preflight.sh` — PASS (`SERVER_ROLE_RECHECK_AFTER_LOCK=PASS`, `SINGLE_ROLE_PREFLIGHT=PASS`). The deterministic test injects the Agent identity when the Server lock-acquisition function returns, then verifies fail-closed rejection before Server configuration/transaction markers are written.
- `bash -n install-server.sh` — PASS.
- `bash -n tests/test-single-role-preflight.sh` — PASS.
- `git diff --check` — PASS.

The lock seam regression exercises the stale-preflight window without starting a real concurrent OS installer. A native/concurrent Server+Agent race receipt remains open. Earlier `bash tests/test-install-lifecycle.sh` passed after test-root isolation at `edcf6b97`; it was not repeated after this isolated Server-order change.

## Phase residuals

SRE-1 remains PARTIAL. Remaining items: service activation entry guards, Windows installer parity, a real concurrent Server/Agent installer race, and native dual-role rejection/no-partial-mutation acceptance. No A1–A15 disposition, MHJ/HSI/PKG criterion, or 244-row behavioral closure item closes here. Full candidate audit/test/CI remain deferred until the owner freeze point.
