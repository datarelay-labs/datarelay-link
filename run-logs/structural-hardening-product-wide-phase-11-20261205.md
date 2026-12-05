# Product-wide structural hardening — Phase 11 defect closure

## Candidate and scope

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Defects discovered while extending the authorized local full suite from source/test candidate `0f322b825fda7778d4cdde83355ca1dffc5e2d12`.
- Frozen E2E candidate/PR #338, PR #331/#332, other worktrees, installed services and lab hosts were not touched.
- Tested implementation commit: `8d911373` (`fix: close structural suite transaction gaps`). Ledger receipts F-008–F-010 are bound to this commit.

## RED → fix → GREEN

| Finding | Cause and fix | GREEN evidence |
|---|---|---|
| F-008 | Product egress architecture scanner recursively included `.venv` dependencies and flagged a vendored `pip`/`chardet` string as a product port. Excluded the local pinned dependency tree from that repository scan. | `bash tests/test-egress-port-architecture.sh` exit 0; both `EGRESS_DEFAULT_PORT_CONSISTENCY` and `CORE_001_EGRESS_PORT_ARCHITECTURE` PASS. |
| F-009 | `drlink_agent_jobs.py` is imported transitively by all four named runtime roles but absent from their restart helper arrays. Added it to allocator, access, egress and MCP Bridge closures. | `python3 tests/test-upgrade-restart-closure.py` PASS 8/8. |
| F-010 | AI disaster-recovery reconciliation transitioned rows outside a caller-owned write transaction, violating the common state-transition contract. Made the reconciliation method use a reentrant `ControlPlane.batch()` encompassing schema preparation and all transitions. | RED reproduced in `UnifiedDisasterRecoveryTests.test_07_ai_nonterminal_reconciled`; targeted rerun PASS 1/1; `python3 tests/test-v24-unified-disaster-recovery.py` PASS 11/11. |

Adjacent current-source validations: `python3 tests/test-v24-restore-client-inventory.py` PASS 17/17; `bash tests/test-egress-port-architecture.sh` PASS; `python3 tests/test-upgrade-restart-closure.py` PASS 8/8; `python3 tools/structure_lint.py --check` PASS S1–S7=0.

## Full-suite status

The first fail-fast `bash tests/run-all.sh` stopped at F-008. After that fix, a diagnostic tail extracted from the runner was invoked without fail-fast; it continued through later commands and printed `RUN_ALL=PASS` even though F-010 failed. That diagnostic tail is not accepted as a full-suite PASS. The F-009 and F-010 failures were separately fixed and their affected suites passed. A single clean full fail-fast run remains required at final qualification after implementation batches are complete.

## Exact residual IDs and next action

- `A1–A15`: focused refresh from Phase 10; revisit on final exact HEAD and preserve full independent N-003/244-row behavioral closure requirement. Manifest verification alone does not close A5's complete replay.
- `N-002`: exception inventory/sample disposition remains open.
- `MHJ-0–MHJ-5`: platform/client acceptance and separately defined rule execution cap remain open/partial; no owner policy decision or unavailable native runtime is inferred.
- `HSI-0–HSI-4`: open/partial; generic cookie collision is reproduced, real Remote Service behavior and remaining acceptance are outstanding.
- `PKG-0–PKG-5`: not started; owner authorized TEST namespace R2 Actions upload/download/verify only, after HSI.
- `244 behavioral rows`: provenance audit is complete, but all per-row behavioral proof and strict formal closure requirements remain to be satisfied.
- Exact-head GitHub CI and final fail-fast `tests/run-all.sh` on the final implementation commit remain outstanding.

Next: update checksummed artifacts, commit and push this coherent local regression batch, verify exact-head CI, then resume independent remaining HSI/MHJ acceptance work before PKG, revisiting previous independent residuals each phase. No release or final-gate claim is made.
