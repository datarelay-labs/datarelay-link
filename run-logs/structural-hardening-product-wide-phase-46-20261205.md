# Structural hardening product-wide — Phase 46

**Scope:** independent A13 recheck at the current continuation HEAD and a focused CLI correction.

**Candidate reviewed:** `ef79748d31e158490bbd42e7162a146121796df4` (branch `feat/structural-hardening-product-wide-20261204`).

## Finding and RED

`tools/frp-enrollments` referenced `importlib.util` without importing `importlib`. Its blanket exception handler silently substituted a 30-day retention value. A non-default configured value therefore produced inaccurate operator guidance.

Added a 90-day configured-value assertion to `tests/test-show-enrollments.sh`. Before the fix, `bash tests/test-show-enrollments.sh` exited 1 at `SHOW_ENROLLMENTS_CONFIGURED_RETENTION`, reproducing the issue.

## Fix and GREEN

- Imported `importlib.util`.
- Removed the blanket exception handler and false 30-day fallback.
- Displayed the validated configured value; invalid values and an unavailable lifecycle module now produce explicit unavailable guidance.
- Added regression assertions for the configured 90-day value and visibility of an invalid value without false 30-day output.

Receipts:

- `bash tests/test-show-enrollments.sh` — PASS, `SHOW_ENROLLMENTS_UNIFIED=PASS`, `ENROLLMENT_LISTING_TESTS=PASS`.
- `python3 tests/test-enrollment-retention-policy.py` — PASS, all eight policy cases.

No retention cleanup behavior, policy, allowlist, or baseline was changed. These local receipts are not exact-head CI or artifact-closure evidence.

## Exact residual IDs

- A1–A15 independent full review and provenance: OPEN/PARTIAL; A13 has this focused current-source RED/GREEN evidence but awaits exact-head CI and complete candidate review.
- N-002 broad exception disposition; N-003 complete independent A1–A15/MHJ review; N-006: OPEN.
- 244 behavioral closure rows: OPEN/PARTIAL under the existing proof contract.
- MHJ-0..5 native/client/transport and complete-client acceptance: OPEN/PARTIAL.
- HSI-0..4 product-origin/cookie/WebSocket and owner-directed live acceptance: OPEN/PARTIAL.
- PKG-0..5 exhaustive install/update/rollback and migration acceptance: OPEN/PARTIAL.
- P-1/P-4, H-1/H-2/H-5, final candidate full non-Docker suite, final retro replay and single-HEAD final gate: OPEN/PARTIAL.
- Authenticated ChatGPT/Claude Full User E2E, Apple Silicon and Docker distro matrix: NOT_RUN. `pull_request_target`: `BLOCKED_PLATFORM_POLICY`.

**Next action:** regenerate and verify derived artifact/checksum closure, commit and push this coherent batch, then verify exact-head CI and TEST-only R2 receipts. Continue independent audit work after the receipts; no merge, release, production action, stable publication, or permission change.
