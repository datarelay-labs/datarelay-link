# Structural hardening product-wide — Phase 73 (2026-12-06)

## A1–A15 focused current-source refresh

- Source under test: exact pushed HEAD `20ffb26d093fec0f8a5b7cdea9447d030c965e47`.
- A1: malformed Basic OAuth endpoint regression PASS 1/1 at parent source `68ab394c5999f3f52fe9ebe7c6d0ed7a05842740`, with corrected sbin PATH and isolated loopback/nginx fixture (Phase 71).
- A2/A6: transaction ownership PASS 11/11 (Phase 72). A3: transition registry PASS 2/2; structure tests 13/13; v2 analyzer/rules contract 16/16; strict S1–S7 scan zero (Phase 72).
- A4: baseline inventory check PASS: 244 rows, 244 unique IDs. This does not independently re-prove every source-file/implementation-commit binding.
- A5: retro manifest verification PASS 35 entries; report tests PASS 7/7. Full replay remains pending.
- A7–A9: AI claim revalidation PASS 28/28; AI job safety PASS 41/41 with approved isolated loopback fixture; authorization equivalence PASS 3/3.
- A10: server epoch protocol PASS 11/11; Remote Service distributed atomicity PASS 48/48 with approved isolated loopback fixture.
- A11: Restore Client inventory PASS 17/17. A12/A14: Managed Host retirement PASS 12/12.
- A13: public enrollment listing and lifecycle assertions PASS; enrollment retention policy assertions PASS (all named markers emitted).
- A15: schema transaction boundary PASS 5/5; AI schema-once PASS 8/8; JSON1 independence PASS 5/5.
- Initial attempts for the socket-dependent A7–A9 and A10 suites were denied before fixture setup; the same suites passed with normal loopback approval. They are not product failures.
- GitHub exact-head CI on `20ffb26d093fec0f8a5b7cdea9447d030c965e47` at capture: Engineering System `47601969187` success; lint `47601968893`, Windows `47601968926`, macOS `47601968910`, and TEST-only R2 `47601961486` in progress; P0 `47601968953` skipped by policy. No in-progress or skipped job is counted as PASS.
- These tests are focused refreshes only and do not satisfy N-003, every baseline behavioral proof, full current-head suite, or final gate.

## Exact residual IDs after Phase 73

- N-002 full exception-handler inventory; N-003 independent behavioral review; N-006 current-head review; independent source-file/implementation-commit binding verification; full retro replay; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 final exact-HEAD reconciliation; MHJ-0..5 native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client and full-suite evidence gaps; HSI-0..4 authenticated product-app acceptance; PKG-0..5 terminal consumer/install/update/rollback acceptance; P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
