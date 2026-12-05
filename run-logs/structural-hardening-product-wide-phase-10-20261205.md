# Product-wide structural hardening — Phase 10 continuation

## Bound worktree and source candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Source/test HEAD audited: `b297512eee4852febdcc1d81a5a207443a74d2be` (clean and upstream-synced before this report/ledger evidence update).
- Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, PR #338, PR #331/#332, other worktrees and lab/installed services were not touched.

## A1–A15 current-HEAD focused behavioral refresh

The focused regression receipts and exact commands are recorded in the ledger section `2026-12-05 exact-HEAD A1–A15 regression refresh`. Results:

- OAuth malformed Basic HTTP response: 1/1 PASS after the initial default-sandbox loopback bind denial; the approved retry was limited to the disposable localhost fixture.
- Nested transaction ownership 11/11, typed AI claim revalidation 28/28, publication epoch/reference validation 11/11, restore inventory/rollback 17/17, Managed Host retirement 12/12, enrollment retention guidance 4/4, schema migration boundaries 4/4, analyzer v2 contracts 16/16: PASS.
- Retro manifest: 35 entries valid. This is not a full current-HEAD defect replay.
- Ledger provenance audit: 244/244 rows resolve to an implementation commit that modifies the represented source file; zero missing commits and zero mismatches.
- Strict structural scan: S1–S7 = 0. Formal structural-rule closure remains only what the existing behavioral proof contract supports.

## Phase exit disposition and exact residual IDs

This bounded phase advanced current-HEAD behavioral evidence but does not close the product-wide workstream.

- `A1–A15`: focused current-HEAD regression refresh complete; independent full audit `N-003` and the complete 244-row behavioral proof contract remain open. A5 has manifest validation only here, not a full current-HEAD replay of all retro verifiers.
- `N-002`: broad exception-handler inventory/sample disposition remains open.
- `MHJ-0–MHJ-5`: remain open/partial. Linux Bridge/Agent behavior, quotas, 10/29/31/60/300-second durations and lost-start replacement-Bridge recovery have prior receipts. Residuals: owner policy decision for a separate rule-level execution cap; negotiated PTY/ConPTY; native Windows/macOS and remote Agent acceptance; real transport disconnect/reconnect and Agent restart; four actual MCP-client acceptance.
- `HSI-0`: generic same-host cookie collision reproduced; real Remote Service cookie behavior is not proven. `HSI-1–HSI-4` remain open.
- `PKG-0–PKG-5`: open and sequenced after HSI. Owner-authorized R2 TEST namespace Actions acceptance remains required; stable/official promotion is out of scope and unauthorized.
- Exact-head GitHub lint run `47439987238` was still in progress when this phase evidence was written. Windows, macOS and Engineering System succeeded on the source/test HEAD; P0 derived synchronization was skipped by policy. Exact final-head CI and full non-Docker qualification remain open.

### CI completion update

- `lint` run `47439987238` completed successfully, including Fast deterministic PR gate.
- Windows `47439987233`, macOS `47439987208`, and Engineering System `47439987540` succeeded.
- P0 derived synchronization `47439987243` was skipped by workflow policy. Within lint, full local non-Docker suite, standalone bundle/SHA/SBOM, and retro-detection jobs were skipped by workflow conditions; these are NOT_RUN, not PASS.
- This CI set is for source/test HEAD `b297512eee4852febdcc1d81a5a207443a74d2be`. The report/ledger/checksum evidence update creates a new candidate and requires fresh exact-head CI.

## Next action

Finish current exact-HEAD CI evidence, then continue the first safe outstanding MHJ acceptance item that does not require an owner policy decision or unavailable native platform. Revisit A1–A15/N-002/N-003 and the 244-row behavioral contract as new exact-HEAD evidence is added; then proceed to HSI-0..4 and PKG-0..5 in the mandated order. No merge, deployment, production/live-config, permission/auth or release action occurred.
