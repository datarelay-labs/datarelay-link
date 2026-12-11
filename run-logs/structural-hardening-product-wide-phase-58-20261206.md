# Structural hardening — Phase 58

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source/test commit:** `cc7762934528b1bba260f73c4949ea30ca096f62`

## N-002 sample: batch bootstrap issuance directory protection

Follow-on review found `issue_bootstrap_ticket_batch` still handled enrollment-directory chmod failure by creating the directory and continuing. This bypassed the fail-closed `ensure_secret_dir` correction from Phase 57 and allowed batch ticket issuance to continue without confirming private directory permissions.

### RED → root cause → GREEN

- Added `test_batch_ticket_issue_blocks_insecure_enrollment_directory`, which injects `PermissionError` on the enrollment directory during the actual batch issue API and verifies no ticket/enrollment JSON remains.
- RED: before the fix, the focused test reported `batch issuance accepted insecure enrollment directory`.
- Root fix: batch issuance now uses the shared `ensure_secret_dir(..., 0o700)` helper for both bootstrap and enrollment directories, matching single-ticket issuance.
- GREEN: focused regression PASS; `python3 tests/test-bootstrap-ticket.py` exited 0 with `BOOTSTRAP_TICKET_TEST=PASS`; py_compile and `git diff --check` passed.
- Source/test commit: `cc7762934528b1bba260f73c4949ea30ca096f62`.
- `bash scripts/build-release-artifacts.sh` passed on source commit cc776293: bundles, SHA256SUMS (1008 files), seven release artifact hashes, SBOM, release-manifest provenance and release governance passed.

Together Phases 57 and 58 address two issuance entry paths for the same narrow private-directory invariant. The remaining N-002 handlers and permission/error paths remain open.

## Exact residuals after Phase 58

- Current exact-head GitHub CI and R2 TEST evidence remain required after the Phase 58 artifact/evidence commit. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; policy-skipped checks are not PASS.
- A1–A15 independent current-head review/provenance, N-002 full exception disposition, N-003/N-006 and all 244 behavioral closure rows/formal proof remain OPEN/PARTIAL.
- F-014 remains PARTIAL; MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport reconnect and four-client gaps. HSI-0..4 retain authenticated product-app cookie/origin/redirect/WebSocket acceptance. PKG-0..5 retain exhaustive package path, install/update/rollback and migration acceptance.
- P-1/P-4, H-1/H-2/H-5, terminal non-Docker suite, retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. Stable publication remains NOT_RUN.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen candidate mutation occurred.
