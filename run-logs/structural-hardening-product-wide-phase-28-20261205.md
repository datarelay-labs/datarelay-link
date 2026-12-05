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
- `python3 tools/structure_lint.py --check` — PASS, S1–S7 = 0. `python3 tools/retro_detect.py --verify-manifest` — PASS, 35 entries; this validates the manifest only and does not constitute current-head retro replay.
- The synchronization suites use disposable loopback fixtures only. The sandbox initially denied local socket creation; the authorized, isolated fixture rerun passed. No installed host or service was contacted.
- Source commit `625cca09` is pushed; its CI was superseded by the evidence/artifact commit. At exact evidence HEAD `935fcc0c3667352c4d985e6f7364278bed53ee18`, Windows PowerShell 7/5.1, Linux PowerShell cross-language, Linux native x86_64/aarch64, portable, macOS IDNA repeat-sync, Windows/macOS R2 consumers, R2 TEST namespace, and Engineering System adoption/reconciliation checks succeeded. Lint remained in progress at last check; P0 derived synchronization, governance-floor, and host-guarded jobs were skipped by policy. Do not infer completion from those statuses.
- `python3 scripts/build-bundles.py` completed after the source commit. An early artifact-closure attempt before generated bundles were committed reported `DERIVED_BUNDLE_STALE`, as designed; it was not a PASS.
- Exact committed HEAD `935fcc0c3667352c4d985e6f7364278bed53ee18`: `bash tests/test-change-closure-artifacts.sh` PASS (derived bundle parity, SHA256SUMS parity, release-manifest provenance/order, `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`). The verifier reports the known bundle source stamp `894a31e3841cd6833a7593c1f4ebef7ae51594cc` older than HEAD; deterministic parity and release-manifest provenance checks passed.
- HSI current exact-candidate live checks on `935fcc0c`: corrected-PATH isolated nginx lifecycle test PASS 1/1. Separate fixture `RUN_ID=hsi-chromium-935fcc0c-43019` rendered routes with this checkout's `lib/frp_frontend.py`, used Chromium 1248 and one browser profile; live test exit 0, 24/24 assertions PASS. It covered two simultaneous service logins, refresh, logout of one service without losing the other session, host-only Secure/HttpOnly cookies, distinct TLS/SNI routes, invalid/absent SNI, Host/SNI mismatch 421, and port-based cookie sharing. Fixture apps are not owner-authenticated product applications; app-specific origins/redirects and WebSocket acceptance remain open. The Claude harness/cert fixtures were read/copied into a unique `/tmp` RUN_ID only; no Claude run directory or host nginx service/config was modified.

## Exact residual IDs

- F-015 NEW-4 is closed by `625cca09`; full F-015 cross-platform/upgrade acceptance remains subject to the extant F-012/HSI receipts below.
- F-012: exact-current-head native Windows PowerShell 5.1/7 vector log and three-OS repeated-sync evidence still need consolidation/recheck.
- HSI-0..4: final acceptance review remains. Current exact-head Chromium/browser and nginx fixture tests are complete as recorded above; app-specific cookie/origin/redirect and WebSocket acceptance remain open. Lint was in progress at last check; Windows PowerShell 5.1 succeeded.
- PKG-0..5: exhaustive fetch-path inventory, end-user install/update/rollback/Zero-Touch paths, current exact-head R2 consumer receipts, and GitHub transfer disposition remain open. Stable/official publication remains outside scope.
- MHJ-0..5: broader acceptance beyond implemented timeout/spool work remains open, including exact-current-head acceptance and the remaining audit-requested edge cases.
- F-014: exact-head Fast PR/lint and full current behavioral acceptance remain open.
- A1–A15, N-002, N-003, retro verifier replay, and all 244 behavioral-closure rows remain open for current-head audit/qualification.
- F-013 remains `BLOCKED_PLATFORM_POLICY`; no workflow or governance bypass was attempted.

No final-gate file is created. Next: resolve current exact-head lint and Windows PowerShell 5.1 results, update this receipt at the next evidence commit, then continue the first runnable residual in owner order.
