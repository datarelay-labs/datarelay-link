# Structural hardening — Phase 57

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source/test commit:** `b755b18d88a2841c0eb1a2fef152776768aea36f`

## N-002 sample: private bootstrap secret directories

Review of `server/frp-port-allocator.py::ensure_secret_dir` found it suppressed chmod failures and continued. `issue_bootstrap_ticket` duplicated a retry-and-suppress path for the enrollment directory. These directories hold bootstrap ticket and enrollment credential material, so inability to enforce mode 0700 must stop issuance.

### RED → root cause → GREEN

- Added `test_secret_directory_mode_failure_blocks_use`, injecting `PermissionError` for bootstrap and enrollment directory chmods.
- RED: temporarily restored the old swallow behavior and executed the regression directly. It reported both `SECRET_DIRECTORY_CHMOD_FAILURE_BLOCKS_BOOTSTRAP` and `..._ENROLLMENTS` as failed assertions (two expected RED cases).
- Root fix: `ensure_secret_dir` now propagates chmod failure; ticket issuance uses that common helper for both directories and cannot proceed if either private mode cannot be applied.
- GREEN: both focused injected cases passed (2/2); `python3 tests/test-bootstrap-ticket.py` exited 0 with `BOOTSTRAP_TICKET_TEST=PASS`; `python3 -m py_compile server/frp-port-allocator.py tests/test-bootstrap-ticket.py` and `git diff --check` passed.
- Source/test commit: `b755b18d88a2841c0eb1a2fef152776768aea36f`.
- `bash scripts/build-release-artifacts.sh` passed on source commit b755b18d: bundles, SHA256SUMS (1007 files), seven release artifact hashes, SBOM, release-manifest provenance and release governance passed.

This is one narrow N-002 disposition. It does not close the full exception inventory or other A1–A15 findings.

## Exact residuals after Phase 57

- Current exact-head GitHub CI and R2 TEST receipt are still required after the artifact/evidence commit; `pull_request_target` remains `BLOCKED_PLATFORM_POLICY` and P0 derived synchronization is policy-skipped when applicable.
- A1–A15 independent current-head review/provenance, N-002 full exception disposition, N-003/N-006, and all 244 behavioral closure rows/formal proof remain OPEN/PARTIAL.
- F-014 remains PARTIAL; MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport reconnect and four-client gaps. HSI-0..4 retain authenticated product-app cookie/origin/redirect/WebSocket acceptance. PKG-0..5 retain exhaustive package path, install/update/rollback and migration acceptance.
- P-1/P-4, H-1/H-2/H-5, terminal non-Docker suite, retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. Stable publication remains NOT_RUN.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen candidate mutation occurred.
