# Structural hardening product-wide — Phase 62 (2026-12-06)

## N-002 sample: incomplete bootstrap ticket rollback

- RED: `test_ticket_persistence_reports_incomplete_compensation` injected failure after the ticket record write and a `PermissionError` while removing the enrollment record. Before the fix, `issue_bootstrap_ticket` hid the cleanup failure and returned without identifying residual credential state.
- Root fix: `rollback_paths_or_raise` attempts all compensation paths, ignores only an already-absent file, and reports `BOOTSTRAP_TICKET_ROLLBACK_INCOMPLETE` with exception types only. It does not include paths or raw exception text. Ticket pair persistence, locator cleanup, and batch cleanup use the reporting helper; the silent `unlink_quiet` path was removed.
- GREEN: the focused regression passed; `python3 tests/test-bootstrap-ticket.py` passed (`BOOTSTRAP_TICKET_TEST=PASS`); `python3 -m py_compile server/frp-port-allocator.py tests/test-bootstrap-ticket.py` passed; `git diff --check` passed. These ran on source HEAD `e5382e9782203e86153ced7235514f6430a529a2`.
- Artifact build: `bash scripts/build-release-artifacts.sh` exited 0 on source HEAD `e5382e9782203e86153ced7235514f6430a529a2`: native runtime provenance, bundles, SHA256SUMS (1012 files), 7 release artifact hashes, SBOM, release manifest provenance and release governance passed.
- This is a narrow disposition of one N-002 sample. It does not close the exception-handler inventory or N-002 globally. CI and artifact closure for the resulting evidence commit are pending.

## Exact residual IDs after Phase 62

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 evidence must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, and four-client evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
