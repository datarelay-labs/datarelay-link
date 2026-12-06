# Structural hardening product-wide — Phase 99

Source implementation commit: pending
Evidence/report commit: pending

## SRE-3 restore, uninstall, and role-specific legacy lifecycle

Restore and both public uninstall entrypoints now require a matching single role (or an uninstalled host) before performing actions. Conflicting, opposite, unknown, and corrupt roles fail closed. Restore no longer contains the dual-role Agent service restart/readiness path. Server and Agent uninstall no longer branch to preserve the opposite role's shared files or state. Removed the ownership registry that existed only to support those dual-role shared-file deletion branches and removed its references from source bundle manifests/builders and tests.

Removed the Server install-time migration that promoted a legacy `frpc.service` into an Agent service during Server migration. The Server migration regression now proves that Agent-owned `frpc.service` and client state are unchanged. The Agent install-time legacy-unit retirement flow remains and its dedicated tests pass.

RED evidence: old Server uninstaller accepted a combined-role disposable fixture and removed Server state while leaving Agent state. The old restore test expected a combined-role Agent restart after a Server restore; the new single-role preflight refuses before the transaction. Updated tests assert refusal and no mutation. GREEN evidence:

- `bash tests/test-backup-restore.sh` — PASS.
- `python3 tests/test-restore-preflight.py` — PASS, including `RESTORE_CONFLICT_BEFORE_MUTATION`.
- `python3 tests/test-restore-readiness.py` — PASS, including Server-only restore and no Agent service operation.
- `bash tests/test-server-uninstall-fail-closed.sh` — PASS, including conflict refusal.
- `bash tests/test-uninstall-zero-residue.sh` — PASS.
- `bash tests/test-uninstall-stdin-execution.sh` — PASS.
- `bash tests/test-install-lifecycle.sh` — PASS (`P2_10_INSTALL_UPDATE_UNINSTALL_HARDENING=PASS`, `SINGLE_ROLE_PREFLIGHT=PASS`) after normal scoped loopback approval and PATH including `/usr/sbin`.
- `bash tests/test-legacy-identity-migration.sh` — PASS; Server migration leaves Agent legacy unit untouched.
- `bash tests/test-legacy-frpc-unit-migration.sh` — PASS; Agent legacy retirement remains functional.
- `bash tests/test-version-governance.sh` — PASS.
- `python3 tests/test-cli-navigation-consistency.py` — PASS 48/48 after the final invalid-role navigation correction.
- CLI information architecture/catalog parity tests — PASS.
- `bash -n uninstall-server.sh uninstall-client.sh lib/frp-common.sh` and `git diff --check` — PASS.

The first unapproved lifecycle attempt hit a sandbox loopback bind denial in an isolated temporary nginx fixture; the same suite was rerun with the ordinary narrow approval and completed PASS. No host nginx service/configuration was touched.

## Phase residuals

This phase closes the identified SRE-3 coexistence-specific restore/uninstall implementation paths. Native macOS uninstall execution is NOT_RUN; a macOS simulation in zero-residue tests passed. The changes are uncommitted at report creation; exact-HEAD CI must run after commit/push. No full candidate audit, artifact regeneration, or candidate-wide CI was run in DEV, per current Issue #45 execution method. P0 and remaining ACR/SRE, CLI simplification, Remote Service UX, CLI-DISC, A1–A15, MHJ, HSI, PKG, and all open baseline behavioral rows remain governed by the tracked ledger and roadmap order; reselect unfinished independent work after this batch.
