# Structural hardening — Phase 60

**Date:** 2026-12-06  
**Exact source HEAD:** `f571084d90e6044d3277528445815c71c7dae225`  
**Branch/worktree:** `feat/structural-hardening-product-wide-20261204`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`

## Current-head independent focused audit refresh

These are real repository tests on the exact source HEAD above. The first network-fixture attempts were denied at `socket()` by the sandbox; the same test commands were rerun through the owner-authorized isolated loopback-fixture approval. No product or installed host was contacted.

| Finding(s) | Exact command/evidence | Result |
|---|---|---|
| A1 | `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-endpoint-e2e.py -k malformed_basic` | PASS 1/1 under scoped loopback approval |
| A2, A6 | `python3 tests/test-batch-transaction-ownership.py` | PASS 11/11 |
| A3 | `python3 tests/test-structure-lint-rules-v2.py`; `python3 tools/structure_lint.py --check` | PASS 16/16; S1–S7 all 0 |
| A4 | Read-only audit of all original ledger rows, their referenced implementation commits and source paths | 244 rows, 244 unique IDs, zero unresolved/mismatched source/commit bindings |
| A5 | `python3 tools/retro_detect.py --verify-manifest`; `python3 tests/test-retro-detect-report.py` | PASS, manifest 35 entries; report tests 7/7. Full terminal current-head replay remains OPEN. |
| A7–A9 | `python3 tests/test-v24-ai-claim-revalidation.py`; `python3 tests/test-v24-ai-job-safety.py`; `python3 tests/test-ai-access-eval-equivalence.py` | PASS 28/28, 41/41, 3/3. The job-safety suite passed after scoped loopback approval; its initial sandbox-denied run is not counted. |
| A10 | `python3 tests/test-server-epoch-protocol.py`; `python3 tests/test-v24-remote-service-distributed-atomicity.py` | PASS 11/11 and 48/48; distributed suite rerun under scoped loopback approval after sandbox denial |
| A11 | `python3 tests/test-v24-restore-client-inventory.py` | PASS 17/17 |
| A12, A14 | `python3 tests/test-v24-managed-host-retirement.py` | PASS 12/12 |
| A13 | `bash tests/test-show-enrollments.sh`; `python3 tests/test-enrollment-retention-policy.py` | PASS; public listing and configured retention cases succeeded |
| A15 | `python3 tests/test-schema-migration-transaction-boundaries.py`; `python3 tests/test-ai-jobs-schema-once.py`; `python3 tests/test-v24-ai-jobs-json1-independence.py` | PASS 5/5, 8/8, 5/5 |

A1–A15 have current-head focused evidence for their listed behavioral tests. This is not a claim that every broader audit sub-obligation is closed: A5 still needs complete final-head replay; A3 still needs final structural analyzer adoption/review; the 244 rows still need the specified terminal behavioral proof and formal rule closure. Only S4 remains formally closed under the existing proof contract.

## Exact residual IDs after Phase 60

- The 244 baseline rows remain individually tracked and unique; terminal per-row behavioral proof on the final candidate remains OPEN/PARTIAL. No baseline entries or waivers were removed or broadened.
- A5 terminal full retro replay and N-002 full exception-handler disposition remain OPEN. N-003 (independent A1–A15/MHJ review) and N-006 (final current-head review) remain OPEN.
- F-014 remains PARTIAL for sweeper/consume crash race, removal-counter crash consistency and capacity characterization.
- MHJ-0..5 retain real/native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart and four-client acceptance gaps. HSI-0..4 retain owner-authenticated app origin/cookie/redirect/WebSocket acceptance. PKG-0..5 retain exhaustive package-path, consumer, install/update/rollback and migration acceptance.
- P-1/P-4, H-1/H-2/H-5, final non-Docker suite, final exact-head CI/R2, terminal retirement/restore/package hashes and final gate remain outstanding. Authenticated Full User E2E, Apple Silicon and Docker distro matrix remain NOT_RUN; `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; stable publication remains NOT_RUN.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen candidate mutation occurred.
