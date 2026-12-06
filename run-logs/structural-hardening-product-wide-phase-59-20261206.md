# Structural hardening — Phase 59

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source/test commit:** `ad0e50e738246fee3d8753cd90233615b6817113`

## N-002 sample: compact-handle index directory permissions

The batch issuance path also created the `handles/` index directory with a best-effort chmod. Index records bind a compact handle hash to a ticket ID, so issuance must not proceed if that directory cannot be made private.

### RED → root cause → GREEN

- Added `test_batch_ticket_issue_blocks_insecure_handle_index_directory`. It injects a directory chmod failure through the public batch API and checks rollback leaves no enrollment, ticket or index JSON.
- RED: with the old mkdir/chmod-suppress path restored, the test reported `batch issuance accepted insecure handle-index directory`.
- Root fix: `_persist_bootstrap_ticket_pair` now uses shared `ensure_secret_dir(..., 0o700)`. The exception propagates into existing pair cleanup, and issuance stops.
- GREEN: focused regression PASS; `python3 tests/test-bootstrap-ticket.py` exited 0 and ended with `BOOTSTRAP_TICKET_TEST=PASS`; py_compile and `git diff --check` passed.
- Source/test commit: `ad0e50e738246fee3d8753cd90233615b6817113`.
- `bash scripts/build-release-artifacts.sh` passed on source commit ad0e50e7: bundles, SHA256SUMS (1009 files), seven release artifact hashes, SBOM, release-manifest provenance and release governance passed.

This adds a third narrow N-002 disposition related to credential-directory mode enforcement. The complete exception inventory remains open.

## Exact residuals after Phase 59

- Exact-head GitHub CI/R2 for the latest artifact/evidence SHA remains pending. Earlier exact-head CI receipts are not transferable. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; P0 derived sync is skipped by workflow policy.
- A1–A15 independent current-head review/provenance, N-002 full exception disposition, N-003/N-006 and all 244 behavioral closure rows/formal proof remain OPEN/PARTIAL.
- F-014 remains PARTIAL; MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport reconnect and four-client gaps. HSI-0..4 retain authenticated product-app cookie/origin/redirect/WebSocket acceptance. PKG-0..5 retain exhaustive package path, install/update/rollback and migration acceptance.
- P-1/P-4, H-1/H-2/H-5, terminal non-Docker suite, retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. Stable publication remains NOT_RUN.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen candidate mutation occurred.
