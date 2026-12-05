# Structural hardening continuation — phase 28

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`, existing PR #339.
- Source fix commit: `625cca0932fbfb24dcc244906fc3e08a65386973`.
- Frozen candidate `5e562292`, PR #338, #331/#332, other worker worktrees, installed services, and production configuration were not touched.
- Finding: F-015 NEW-4, legacy single-label stored hostnames could not be edited, synchronized, or repaired.

## RED → root cause → fix → GREEN

- RED: added `test_legacy_invalid_hostname_is_preserved_until_replaced`, then ran it against the exact previous source from `c2d94886739e1660bf5c5da6d200a5b430f54319`. It exited 1 with 12 errors; the first showed stored `localhost` rejected by `_normalize_stored_public_hostname` as not fully qualified. The same failure affected `localhost.`, `foo`, non-host field edits, identical input, and replacement attempts.
- Root cause: strict syntax normalization was applied to pre-existing database values before comparing whether the operator had changed the hostname. Bundle shape validation likewise rejected stored values before comparing them to the existing row; managed sync and Agent/server response paths repeated strict stored-value assumptions.
- Fix: added shared state-aware hostname change normalization. It preserves an invalid stored value only when unchanged, while every new or changed value remains subject to FQDN and reserved-suffix checks. Server collision/control-host validation now runs for newly assigned or changed values, not for an unchanged legacy value. Bundle validation defers state-aware policy until it can compare the row. Managed sync preserves the legacy echo. A rollback-only plan flag permits trusted historical bundles to restore an invalid legacy value and survives plan revalidation/apply; ordinary imported bundles remain strict.
- GREEN at source `625cca0932fbfb24dcc244906fc3e08a65386973`:
  - `python3 tests/test-hsi-service-hostnames.py` — PASS 23/23, including unchanged/same-value/non-host edits, valid replacement, Agent bundle replay, strict new-input rejection, and rollback from a changed valid hostname back to stored `localhost`.
  - `python3 tests/test-remote-service-upsert-no-churn.py` — PASS 12/12, including managed Server sync preserving the old alias and replacing it with a valid FQDN.
  - `python3 tests/test-v24-remote-service-distributed-atomicity.py` — PASS 48/48.
  - `python3 tests/test-configuration-bundle.py` — PASS 21/21.
  - `python3 tests/test-v24-revision-rollback.py` — PASS 5/5.
  - `py_compile` for all six changed library modules and two changed tests, and `git diff --check` — PASS.
- The synchronization suites use disposable loopback fixtures only. The sandbox initially denied local socket creation; the authorized, isolated fixture rerun passed. No installed host or service was contacted.
- Source commit `625cca09` is pushed. Exact-head workflow IDs: lint `47505653111`, Windows `47505653104`, macOS `47505653156`, Engineering System `47505653345`; all were in progress at report creation. P0 derived bundle synchronization `47505653057` was skipped by policy. This is not a CI PASS claim.
- `python3 scripts/build-bundles.py` completed after the source commit. The derived artifact/checksum closure is pending the evidence commit and exact-head verification.
- An early `tests/test-change-closure-artifacts.sh` attempt ran before the rebuilt bundles were committed and reported `DERIVED_BUNDLE_STALE`, as designed. It is not a PASS; the committed artifact candidate must pass a fresh closure run.

## Exact residual IDs

- F-015 NEW-4 is closed by `625cca09`; full F-015 cross-platform/upgrade acceptance remains subject to the extant F-012/HSI receipts below.
- F-012: exact-current-head native Windows PowerShell 5.1/7 vector log and three-OS repeated-sync evidence still need consolidation/recheck.
- HSI-0..4: final acceptance review remains; app-specific cookie/origin/WebSocket behavior and current-runner Chromium remain NOT_RUN (`/bin/bash: chromium: command not found`, exit 127). Prior independent Claude live evidence remains historical to its recorded SHA.
- PKG-0..5: exhaustive fetch-path inventory, end-user install/update/rollback/Zero-Touch paths, current exact-head R2 consumer receipts, and GitHub transfer disposition remain open. Stable/official publication remains outside scope.
- MHJ-0..5: broader acceptance beyond implemented timeout/spool work remains open, including exact-current-head acceptance and the remaining audit-requested edge cases.
- F-014: exact-head Fast PR/lint and full current behavioral acceptance remain open.
- A1–A15, N-002, N-003, retro verifier replay, and all 244 behavioral-closure rows remain open for current-head audit/qualification.
- F-013 remains `BLOCKED_PLATFORM_POLICY`; no workflow or governance bypass was attempted.

No final-gate file is created. Next: finish derived bundle/checksum closure, verify exact-head CI/R2 receipts, then continue the first runnable residual in owner order.
