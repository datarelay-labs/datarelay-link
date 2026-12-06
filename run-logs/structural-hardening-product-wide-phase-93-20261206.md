# Structural hardening product-wide — Phase 93

Source implementation commit: `ad9fc2d27c7ec6a2f0355edba390b7551a1348cb`
Evidence/report commit: pending

## SRE-1 Server restore role preflight

`tools/frp-restore` now calls the shared Doctor role classifier before restore transaction or service restart. Only uninstalled, Server, or partial-Server destinations are accepted. Agent, conflicting identities, corrupt state, unknown roles, and classifier errors fail closed. Live restore acquires the existing `/run/drlink-host-role-install.lock` used by Server/Agent lifecycle operations; disposable test roots do not create locks in their target.

RED: temporarily restored committed `7e4d6166` `tools/frp-restore`; `python3 tests/test-restore-preflight.py` failed at the new required guard ordering assertion because the role check did not exist. The original source was restored before proceeding.

GREEN on source commit `ad9fc2d2`:

- `python3 tests/test-restore-preflight.py` — PASS (`RESTORE_SHARED_ROLE_LOCK`, `RESTORE_SINGLE_ROLE_GUARD`, `RESTORE_CONFLICT_BEFORE_MUTATION`, and existing preflight checks).
- `python3 -m py_compile tools/frp-restore tests/test-restore-preflight.py` — PASS.
- `git diff --check` — PASS.

This closes only the restore-entry guard slice. SRE-1 residuals: service activation entry guards, Windows installer parity, a real concurrent Server/Agent installer race, and native dual-role rejection/no-partial-mutation acceptance. `tests/test-install-lifecycle.sh` remains NOT_RUN after its test-root fixture cleanup correction. No full test, exhaustive audit, artifact regeneration, or CI qualification was run during DEV.

## Phase residuals

- SRE-1 remains PARTIAL; exact remaining IDs are listed above.
- No A1–A15 item, MHJ/HSI/PKG criterion, or any of the 244 behavioral rows is closed by this phase.
- Candidate freeze and full verification remain pending under the owner’s integrated-build method.
