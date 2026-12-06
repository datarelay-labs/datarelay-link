# Structural hardening product-wide — Phase 81 (2026-12-06)

## Transaction state query guard and suite recovery

- Assigned worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Product code change: `lib/frp_install_txn.py` now carries unknown `systemctl` query results as errors. Snapshot refuses to write its snapshot files when service state cannot be read; apply preflights all service states before daemon reload or mutation; restore/verification paths fail closed on unknown state. No persisted format, public command or successful-state semantics changed.
- RED on old code: `tests/test-install-txn-state-query.py` had 4 cases, with 2 failures and 2 errors. It showed missing query-error representation, snapshot acceptance of unknown state, and false success from apply and verify.
- GREEN: at source `2f47f88185ef2bc295b6ce11b9b6db824a5a4fba`, `python3 -I tests/test-install-txn-state-query.py` PASS 4/4; `bash tests/test-install-txn-rollback.sh` PASS (`INSTALL_TXN_ROLLBACK_TEST=PASS`); `bash tests/test-fresh-install-sandbox-rollback.sh` PASS (`FRESH_INSTALL_SANDBOX_ROLLBACK_TEST=PASS`). Source fix commit `4c63bef9c2fbec84793b88e92030fb46516372b8`; artifacts refreshed at `2f47f88185ef2bc295b6ce11b9b6db824a5a4fba`.

## Exact-source CI at `2f47f881`

Engineering System PR run `47613538931`, Fast deterministic PR gate (lint job `145968411060`, run `47613538834`), Windows `47613538879`, macOS `47613538775`, and TEST R2 `47613532511` all completed SUCCESS on exact source `2f47f88185ef2bc295b6ce11b9b6db824a5a4fba`. P0 synchronization `47613538681` was SKIPPED by policy. Lint workflow also SKIPPED full non-Docker suite, retro-detection, v2.4 complete functionality and distro matrix; no pass is inferred from those skips. `pull_request_target` `47613537082` remains `BLOCKED_PLATFORM_POLICY` (`startup_failure`); no workflow workaround was made.

## Full non-Docker run attempts and fixture correction

- Attempt 1 on `2f47f881` stopped at `tests/test-v24-remote-binding-uniqueness.py`: eight loopback port allocation cases were denied by the sandbox (`PermissionError: [Errno 1] Operation not permitted`). The isolated same-source test rerun through the normal loopback approval path passed 6/6.
- Attempt 2 on the same source reached `tests/test-zero-touch-bootstrap.sh` and failed at its live allocator/client zero-touch stage. That test symlinked protected enrollment, bootstrap and registry paths; product code correctly rejected the aliases with `NotADirectoryError`. The earlier pending-recovery fixture also needed a separate correction, but it was not the source of this full-run failure.
- Corrected the pending recovery fixture in `2bac8b875d204266c0353571ef4eda2dad4df349`, then corrected `tests/test-zero-touch-bootstrap.sh` in `5186fc895332a92f4e48d683bf1c70456f5fdb7a` to share real temporary enrollment/bootstrap/registry directories with the allocator. Product symlink protections remain intact. Both focused scripts passed on `5186fc89`; the complete run and its terminal result are recorded in Phase 82.
- Native Apple Silicon runtime qualification and Docker distro matrix remain explicitly skipped/NOT_RUN. External UI actors also remain separate from local-suite evidence.

## Exact residuals after Phase 81

- N-002 full handler/transaction inventory; N-003/N-006; all 244 behavioral proof rows; A1–A15 terminal proof; and formal structural closure beyond S4 remain OPEN/PARTIAL.
- MHJ-0..5 remaining native Windows/macOS, remote Agent, PTY/ConPTY, external MCP client and transport disconnect/restart acceptance.
- HSI-0..4 owner-authenticated application origin/cookie/redirect/refresh acceptance and client-IP forwarding review remain open. A real 3600-second isolated nginx stream SNI idle soak passed at `5186fc895332a92f4e48d683bf1c70456f5fdb7a`; final candidate still requires same-HEAD evidence. H-1/H-2/H-5 share the app-specific acceptance residual.
- PKG-0..5 complete cross-platform install/upgrade/rollback and final-head qualification. Stable/official publication remains unauthorized and NOT_RUN.
- F-014 crash/recovery/capacity residuals; final exact-head F-012 review; P-1/P-4 cross-platform install/rollback; full retro replay; retirement 12/12; restore 17/17; package hash parity; artifact refresh/closure; and final same-HEAD CI/gate remain outstanding. The full non-Docker run reached the release-chain check but failed because `SHA256SUMS` was stale; it is not an aggregate PASS.
- P0 synchronization and `pull_request_target` retain their policy statuses. Apple Silicon runtime and Docker distro matrix remain NOT_RUN. Do not write the final-gate file until the full contract passes on one exact HEAD.

No frozen candidate, other worker/worktree, lab/installed E2E host, production service, stable R2 prefix, credential, permission, live configuration, merge, or release was touched.
