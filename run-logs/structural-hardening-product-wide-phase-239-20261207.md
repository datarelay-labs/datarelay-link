# Phase 239 — verify isolated single-role lifecycle preservation

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `fdda8e2bbeddf34241060647a4d73d8c035cbedd` (no source edits in this phase).
- Frozen candidate `5e562292`, PR #338, #331/#332, other worktrees, deployments, installed product and shared E2E hosts were not touched.

## Focused receipts

- `bash tests/test-backup-restore.sh`: PASS; exact restore, permissions, audit inclusion, health gate rollback, consistency, conflict refusal, and secure archive handling; final `BACKUP_RESTORE_TEST=PASS`.
- `bash tests/test-core-correctness-lifecycle.sh`: PASS; role-specific transaction marker isolation, explicit legacy handling, purge compatibility, conflict refusal, and runtime dependency restart; final `CORE_CORRECTNESS_LIFECYCLE_TEST=PASS`.
- `bash tests/test-install-lifecycle.sh`: the initial unapproved attempt failed when sandbox denied the temporary nginx fixture bind on `127.0.0.1:49858`. Retried with the ordinary narrowly scoped approval authorized by the owner; the same suite completed PASS with `P2_10_INSTALL_UPDATE_UNINSTALL_HARDENING=PASS`. This suite uses disposable test roots and a temporary nginx config; no host nginx service/configuration or installed product was touched.
- `bash tests/test-uninstall-zero-residue.sh`: PASS; Server and Agent disposable-root zero-residue, idempotence, legacy purge and conflicting-role no-mutation checks; final `UNINSTALL_ZERO_RESIDUE_TEST=PASS`.

## Exact residuals

- These local disposable-root tests strengthen SRE-3 evidence but do not establish native Windows/macOS installed lifecycle acceptance, actual installed-host behavior, or ACR/SRE-4 integrated user acceptance. Those remain OPEN/PARTIAL.
- ACR-1/2/3, CLI simplification, Remote Service UX, CLI-DISC-001..008 actual user/full matrix, A1–A15 current-candidate review, N-002/N-003/N-006, 244 behavioral rows except formal S4 closure, retro current-head replay, remaining MHJ/HSI/PKG, exact-head CI and final candidate gates remain OPEN/PARTIAL as enumerated in the tracked ledger.
- No GitHub CI PASS is claimed from these local runs. No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-ordered ACR/SRE work with the next unresolved implementation slice, then reselect remaining roadmap work. No integrated or final-candidate PASS is claimed.
