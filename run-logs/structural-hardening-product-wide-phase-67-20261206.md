# Structural hardening product-wide — Phase 67 (2026-12-06)

## Bulk-enrollment rollback after revoke persistence failure

- Review found that, after Phase 65/66 made batch revoke failures visible, `tools/frp-enroll-bulk` called the revoker without catching its new incomplete-state exception. A revocation write failure would therefore bypass the existing fallback file cleanup and emit a traceback.
- Root fix: catch revocation failure, continue deleting only files belonging to the just-created batch, collect cleanup error types, and report whether fallback cleanup completed or remains incomplete. The audit event records the outcome without secret material. A test-only environment hook exercises this failure branch.
- GREEN on source HEAD `a8e5179fef112c068e17eea6ae40e24397ed59e8`: `bash tests/test-enroll-bulk.sh` PASS (`ENROLL_BULK_TEST=PASS`), including injected revoke persistence failure followed by successful removal of that unused batch and no traceback; `python3 -m py_compile tools/frp-enroll-bulk server/frp-port-allocator.py tests/test-bounded-zero-touch.py` PASS; `bash -n tests/test-enroll-bulk.sh` PASS; `git diff --check` PASS.
- This recovery behavior covers only never-emitted, newly issued batch credentials. It does not alter revocation of credentials that were already published or used.

## Previous-head CI snapshot (not transferable)

- Phase 66 exact HEAD `f3c620c527229b392cbc20251cdedeee8243fc24`: Engineering System success; P0 skipped by policy; lint, Windows, and macOS in progress; TEST-only R2 run `47599644858` queued/in progress. None of these receipts qualify the Phase 67 commit.

## Exact residual IDs after Phase 67

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client, and complete current-head suite evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
