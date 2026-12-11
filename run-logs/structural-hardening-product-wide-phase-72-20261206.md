# Structural hardening product-wide — Phase 72 (2026-12-06)

## A2/A6 transaction and A3 analyzer contract current-source refresh

- Source under test: exact pushed HEAD `d1ab144d91b4371f328a50a46e3d314e1ea46715`.
- A2/A6: `python3 tests/test-batch-transaction-ownership.py` PASS 11/11 (1.233s), exercising nested rollback isolation and caller-owned transaction sentinels.
- A3: `python3 tests/test-transition-registry-contract.py` PASS 2/2; `python3 tests/test-structure-lint.py` PASS 13/13; `python3 tests/test-structure-lint-rules-v2.py` PASS 16/16; `python3 tools/structure_lint.py --check` PASS with S1–S7 all zero.
- These are focused current-source revalidations. They do not close N-003, the 244 behavioral proof rows, or the final formal rule gates.

## Exact residual IDs after Phase 72

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A4–A5 and A7–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial. A1–A3/A6 have focused current-source evidence only.
- F-014/F-015/F-012 final exact-HEAD reconciliation; MHJ-0..5 native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client and full-suite evidence gaps; HSI-0..4 authenticated product-app acceptance; PKG-0..5 terminal consumer/install/update/rollback acceptance; P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
