# Structural hardening continuation — phase 23

## Scope and candidate

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Starting exact pushed HEAD: `7294b6682ed8e6e076862b4b377be73ab8f8cde1`.
- F-012 implementation/test commit: `141d2d5736f257dbc61e8567bf4644d1684d062e` (local commit; artifact refresh and push pending).
- Work is limited to F-012 IDNA and repeated synchronization evidence. No other candidate, worktree, lab, installed service or external object was changed.

## RED → GREEN evidence

- Read the supplied vector source `/home/aella/drlink-validation/codex-structural-product-wide-20261204/f012-idna-vectors.json`; it contained 30 inputs. Server evaluation classified 21 as valid and 9 as invalid. Added the valid inputs with expected server canonical values and the invalid inputs to repository fixture `tests/fixtures/f012-idna-vectors.json` so CI and local validation share one contract.
- Expanded `tests/test-remote-service-upsert-no-churn.py` to iterate every valid vector through the actual Server upsert path, then repeat with the returned canonical value. The repeated call must preserve response, config revision, row version, revision snapshot count, and audit-event count. The invalid list must remain rejected.
- `python3 tests/test-remote-service-upsert-no-churn.py` passed 11/11 before the audit-count assertion was added. The expanded IDNA test passed again after adding the audit count: 1/1. First default-sandbox attempt was denied at the temporary local endpoint port probe; the identical test passed using ordinary scoped loopback approval.
- Full final affected suite after the audit-count assertion: `python3 tests/test-remote-service-upsert-no-churn.py` PASS 11/11 in 1.401s.
- Expanded `tests/windows/test-v24-managed-remote-service-requests.ps1` to load the shared vector fixture. For every valid input it checks that a local record containing the Server canonical echo compares equal and a noncanonical local spelling compares unequal, prompting one-time migration without invoking PS/.NET IDNA APIs. `pwsh -NoProfile -File tests/windows/test-v24-managed-remote-service-requests.ps1 -HostnameOnly` passed under Linux PowerShell 7. This is cross-language evidence, not native Windows evidence.
- `git diff --check` and Python `py_compile` passed.
- Adjacent exact-head CI audit: lint run `47500824318` failed two existing `tests/test-mcp-owner-default-access.py` wizard cases after the MHJ timeout prompt was added. One assertion expected the former lowercase confirmation text; two scripted wizard answer streams omitted the new blank “inherit global cap” response, shifting later answers. Updated only those test fixtures and exact prompt assertion; the two targeted regressions now PASS 2/2 (`OAuthAuthenticationSeparation.test_dynamic_scope_requires_explicit_wizard_confirmation`, `...test_managed_host_group_uses_actual_registry_and_immutable_id`). This is a test fixture correction; no authorization behavior changed.
- On exact HEAD `7294b668`, macOS client run `47500824404` and Windows PowerShell 7 job in `47500824330` succeeded; Windows PowerShell 5.1 was still running when queried. These receipts precede the F-012 vector-fixture extension and are not transferable to `141d2d57`.

## Exact residual IDs

- F-012: rerun exact pushed HEAD on native Windows PowerShell 5.1 and 7 and native macOS; prior-head receipts are not transferable.
- F-014: implementation and named filesystem/concurrency/crash regressions are complete; exact-head lint/CI must pass before closure.
- HSI-0..4; PKG-0..5; MHJ-0..5 acceptance beyond timeout policy; A1–A15 current-head audit; N-002/N-003; retro replay; 244 behavioral-closure rows.
- F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. The F-012 commit is local; wizard fixture fixes are uncommitted. Commit/push the combined evidence, refresh artifacts, then run exact closure and native Windows/macOS workflows on the resulting exact HEAD.
