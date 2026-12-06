# Structural hardening — Phase 61

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source/test commit:** `922b13d8c393fbfb51c9665efdb70b820374ee2b`

## N-002 sample: reject symlinked credential directories

The shared `ensure_secret_dir` helper called `mkdir(exist_ok=True)` followed by `chmod(path)`. Both follow a final-component symlink. A configured bootstrap/enrollment path could therefore change the target directory's permissions and write credential files through that link.

### RED → root cause → GREEN

- Added `test_secret_directory_symlink_is_rejected_without_changing_target`, using a temporary mode-0755 target directory and a symlink alias.
- RED: against the prior helper the focused regression reported `secret directory symlink was accepted`; that old path also changed the temporary target's mode to 0700.
- Root fix: create the requested directory if absent, then open its final component with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` where available. Apply mode with `fchmod` on the opened descriptor and verify the resulting mode bits. The helper fails closed if safe no-follow directory flags are unavailable. It never chmods through a final symlink.
- GREEN: symlink rejection and unchanged target mode passed; injected fchmod failures on bootstrap/enrollment paths passed; public batch issuance rejected enrollment and handle-index fchmod failures without leaving JSON records. Focused regressions all passed.
- `python3 tests/test-bootstrap-ticket.py` exited 0 and ended `BOOTSTRAP_TICKET_TEST=PASS` (47 printed assertions/cases). `python3 -m py_compile server/frp-port-allocator.py tests/test-bootstrap-ticket.py` and `git diff --check` passed.
- Source/test commit: `922b13d8c393fbfb51c9665efdb70b820374ee2b`.
- `bash scripts/build-release-artifacts.sh` passed on source commit 922b13d8: bundles, SHA256SUMS (1011 files), seven artifact hashes, SBOM, manifest provenance and release governance passed.

This is a tested path-boundary fix for the credential-directory sample. It does not close N-002's full exception/error inventory.

## Exact residuals after Phase 61

- Exact-head CI and R2 TEST receipts for the artifact/evidence commit remain required; `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; policy-skipped P0 synchronization is not PASS.
- A1–A15 terminal independent review, A5 full final-head retro replay, N-002 full exception-handler disposition, N-003/N-006 and all 244 per-row behavioral closure proofs remain OPEN/PARTIAL.
- F-014 remains PARTIAL. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart and four-client acceptance gaps. HSI-0..4 retain owner-authenticated application origin/cookie/redirect/WebSocket acceptance. PKG-0..5 retain exhaustive package-path and install/update/rollback acceptance.
- P-1/P-4, H-1/H-2/H-5, final non-Docker suite, terminal retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated Full User E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. Stable publication remains NOT_RUN.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen candidate mutation occurred.
