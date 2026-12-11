# Structural hardening product-wide — Phase 65 (2026-12-06)

## N-002 sample: batch ticket revocation persistence failure

- RED: `test_batch_revoke_reports_persistence_failure` injected `PermissionError` from `atomic_write_json` after issuing one live batch ticket. Before the fix, `revoke_bootstrap_tickets_by_batch` returned an empty success list and left the ticket active and unrevoked.
- Root fix: continue processing other tickets, collect write error types, and raise a generic `RuntimeError` if any revocation persistence failed. The result never implies full batch success when a ticket may remain active. No exception message, secret or filesystem path is emitted.
- GREEN on source HEAD `1df58fa7a0f5d8a6f715a326096adf48f40ce51e`: new failure regression PASS; `python3 tests/test-bounded-zero-touch.py` PASS 10/10; `bash tests/test-enroll-bulk.sh` PASS (`ENROLL_BULK_TEST=PASS`, including normal mid-batch rollback); `python3 -m py_compile server/frp-port-allocator.py tests/test-bounded-zero-touch.py tools/frp-enroll-bulk` PASS; `git diff --check` PASS; structure lint PASS S1–S7=0.
- A mistaken `bash -n tools/frp-enroll-bulk` check was rejected because this is a Python program; the correct Python bytecode syntax check above passed. No shell validation claim is made for that file.
- This is one narrow disposition of incomplete revocation reporting; baseline row closure is not broadened and N-002 remains open globally.

## Previous-head CI snapshot (not transferable)

- Phase 64 exact HEAD `9f2f3ed102e2fc7d429ec3f849d28cb47244a337`: Engineering System passed; P0 derived sync skipped by policy; lint, Windows, and macOS were still running at capture; TEST-only R2 run `47598939350` was in progress. These checks do not qualify this new source commit.

## Exact residual IDs after Phase 65

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client, and complete current-head suite evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
