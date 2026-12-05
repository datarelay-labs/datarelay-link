# Structural hardening continuation — phase 23

## Scope and candidate

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Starting exact pushed HEAD: `7294b6682ed8e6e076862b4b377be73ab8f8cde1`.
- Work is limited to F-012 IDNA and repeated synchronization evidence. No other candidate, worktree, lab, installed service or external object was changed.

## RED → GREEN evidence

- Read the supplied vector source `/home/aella/drlink-validation/codex-structural-product-wide-20261204/f012-idna-vectors.json`; it contained 30 inputs. Server evaluation classified 21 as valid and 9 as invalid. Added the valid inputs with expected server canonical values and the invalid inputs to repository fixture `tests/fixtures/f012-idna-vectors.json` so CI and local validation share one contract.
- Expanded `tests/test-remote-service-upsert-no-churn.py` to iterate every valid vector through the actual Server upsert path, then repeat with the returned canonical value. The repeated call must preserve response, config revision, row version, revision snapshot count, and audit-event count. The invalid list must remain rejected.
- `python3 tests/test-remote-service-upsert-no-churn.py` passed 11/11 before the audit-count assertion was added. The expanded IDNA test passed again after adding the audit count: 1/1. First default-sandbox attempt was denied at the temporary local endpoint port probe; the identical test passed using ordinary scoped loopback approval.
- Full final affected suite after the audit-count assertion: `python3 tests/test-remote-service-upsert-no-churn.py` PASS 11/11 in 1.401s.
- Expanded `tests/windows/test-v24-managed-remote-service-requests.ps1` to load the shared vector fixture. For every valid input it checks that a local record containing the Server canonical echo compares equal and a noncanonical local spelling compares unequal, prompting one-time migration without invoking PS/.NET IDNA APIs. `pwsh -NoProfile -File tests/windows/test-v24-managed-remote-service-requests.ps1 -HostnameOnly` passed under Linux PowerShell 7. This is cross-language evidence, not native Windows evidence.
- `git diff --check` and Python `py_compile` passed.

## Exact residual IDs

- F-012: rerun exact pushed HEAD on native Windows PowerShell 5.1 and 7 and native macOS; prior-head receipts are not transferable.
- F-014: implementation and named filesystem/concurrency/crash regressions are complete; exact-head lint/CI must pass before closure.
- HSI-0..4; PKG-0..5; MHJ-0..5 acceptance beyond timeout policy; A1–A15 current-head audit; N-002/N-003; retro replay; 244 behavioral-closure rows.
- F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. Commit, artifact refresh, exact closure and exact-head workflows remain pending.
