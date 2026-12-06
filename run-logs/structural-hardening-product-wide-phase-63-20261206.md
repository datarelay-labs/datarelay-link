# Structural hardening product-wide — Phase 63 (2026-12-06)

## N-002 sample: enforce enrollment-directory privacy at allocator startup

- RED: `test_allocator_startup_enforces_private_enrollment_directory` created an existing enrollment directory at mode `0755` and injected a no-op `os.chmod`. Before the fix, `Allocator.__init__` swallowed the chmod path and returned while the directory remained `0755`.
- Root fix: allocator startup now applies `ensure_secret_dir(..., 0700)` to the enrollment directory as well as the bootstrap directory. This uses the shared no-follow directory open and verifies mode through the opened descriptor. The redundant best-effort `mkdir`/`chmod` block is removed.
- GREEN at source HEAD `d8946a282436d0042c4dde0dfbca16e4af766b5a`: focused regression PASS; `python3 tests/test-bootstrap-ticket.py` PASS (`BOOTSTRAP_TICKET_TEST=PASS`); `python3 -m py_compile server/frp-port-allocator.py tests/test-bootstrap-ticket.py` PASS; `git diff --check` PASS.
- This is a narrow N-002 directory-permissions disposition; it does not close the N-002 handler inventory. No installed host was used.

## Independent handoff diff review

- Re-read Claude handoff commits `7c4ca228` (R2 namespace/source binding and redirect refusal) and `1fc8c94c` (AI spool retention startup validation and Managed Host Job timeout/input checks). Reviewed the implementation and test diffs at the current branch history. The namespace regex binds PR #339, a full source SHA and positive run ID; consumer manifest source binding precedes network access; HTTP redirects are not followed and partial files are removed. MHJ server-cap validation precedes reservation, malformed Agent timeout caps deny, and direct model `exec` cannot supply server-internal job arguments. No additional defect was identified by this review. This records a code review, not a new test receipt; prior focused test receipts remain as recorded in the handoff and exact-head CI is pending for this batch.

## Exact residual IDs after Phase 63

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 evidence must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, and four-client evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
