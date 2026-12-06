# Structural hardening product-wide — Phase 70 (2026-12-06)

## N-002 sample: make bootstrap wrap-key persistence complete

- RED: on the pre-fix source, `test_wrap_key_short_write_is_completed_and_write_failure_removes_partial_key` failed because a one-byte `os.write` created a truncated key while the function returned success.
- Root fix: ensure the key directory has mode 0700, loop until the full ASCII key payload is written (retrying interrupted writes), fsync before success, and remove a partial key on write/fsync/close failure. If rollback itself fails, return a bounded error containing exception types only.
- GREEN at source HEAD `d6f45e2e51c02c865f74cd9b3c29bba2e833628a`: focused short-write and partial-write-failure regressions PASS; full `python3 tests/test-bootstrap-ticket.py` PASS (`BOOTSTRAP_TICKET_TEST=PASS`); py_compile PASS; strict structure lint PASS S1–S7=0; `git diff --check` PASS.
- Narrow N-002 handler disposition only; the complete exception-handler inventory remains open.

## Exact residual IDs after Phase 70

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 final exact-HEAD reconciliation; MHJ-0..5 native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client and full-suite evidence gaps; HSI-0..4 authenticated product-app acceptance; PKG-0..5 terminal consumer/install/update/rollback acceptance; P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.

| Finding | Domain | Disposition | Invariant | Tests and evidence | Commit | Residual |
|---|---|---|---|---|---|---|
| N-002 bootstrap wrap-key short write | Credential bootstrap key persistence | FIXED (narrow sample) | Success means the complete durable key exists; failed writes leave no partial key, and rollback errors do not expose paths/raw messages | RED on old implementation; GREEN focused short-write and failure-injection cases; full bootstrap-ticket suite PASS; py_compile; structure lint S1–S7=0; diff check | `d6f45e2e51c02c865f74cd9b3c29bba2e833628a` | N-002 inventory remains OPEN; exact artifact closure and exact-head CI/R2 pending |
