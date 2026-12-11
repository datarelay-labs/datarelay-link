# Structural hardening product-wide — Phase 66 (2026-12-06)

## N-002 sample: bootstrap ticket directory enumeration failures

- RED: `test_ticket_directory_scan_failure_blocks_capacity_and_revocation` injected `PermissionError` from listing the bootstrap directory. Before the fix, capacity calculation returned zero active tickets and batch revocation returned an empty success list.
- Root fix: directory enumeration failure now raises an explicit generic refusal from both capacity calculation and batch revocation. The failure cannot look like an empty ticket set or successful revoke. Error details do not include filesystem paths or raw exception text.
- GREEN at source HEAD `272356d8262c586993994572dc3d98c9285c530b`: focused regression PASS; `python3 tests/test-bounded-zero-touch.py` PASS 11/11; `bash tests/test-enroll-bulk.sh` PASS (`ENROLL_BULK_TEST=PASS`); `python3 -m py_compile server/frp-port-allocator.py tests/test-bounded-zero-touch.py` PASS; `git diff --check` PASS; strict structure lint PASS S1–S7=0.
- This is a narrow N-002 sample disposition. N-002 remains open globally; no baseline row is removed or broadened.

## Exact residual IDs after Phase 66

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client, and complete current-head suite evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
