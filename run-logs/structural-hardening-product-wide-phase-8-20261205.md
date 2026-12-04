# Product-wide structural hardening — Phase 8 continuation

## Bound worktree and candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Starting HEAD: `371caf7d46e1540ef84d2626cbd1c58e4e147ec6`; clean and equal to upstream.
- Frozen E2E candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, PR #338, #331/#332, deployments, shared hosts, and other worktrees were not touched.

## Work completed

- Added an actual local Bridge/Agent regression for a start result lost after dispatch, followed by recovery from a replacement Bridge using the persisted Control Plane. Confirmed one execution, output recovery, and job/audit correlation. The intentional lost-result audit is `RECOVERY_REQUIRED`, never `ALLOW`. Commits: `c3ecdd16`, `659f9f03`.
- Bound the test receipt into the tracked ledger (`5d82b2f3`, `a981c490`). Corrected HSI-0 reproduction provenance to the exact browser receipt HEAD `fc62a6bc` (`55703978`).
- Strict structure ratchet on source/test HEAD `a981c490`: S1–S7=0. Mechanical inventory comparison against the original frozen-candidate baseline: 244 IDs, no missing/extra; counts match S1=35 S2=91 S3=10 S5=17 S6=91. Only S4 is formally closed.
- Refreshed `SHA256SUMS` and ran exact-HEAD artifact closure at `b930560b`: derived bundles, checksum parity, manifest provenance, ordering, and overall integrity all PASS. The source-stamp difference is expected for this test/ledger/checksum-only batch.

## Current exact-head workflow state

At `b930560b8f8e8c9d0857ce16eebeb0583f9007e4`, the GitHub `pull_request` event has lint, Windows client, macOS client, and Engineering System queued; P0 derived bundle sync skipped. These workflows must be verified before current-CI qualification is reported.

## Phase exit status and exact residual IDs

This continuation is not a final-gate exit. Remaining IDs and next action:

- `A1–A15`: FIXED in prior ledger rows; full independent re-audit N-003 and behavioral closure evidence at the required exact candidate remain incomplete.
- `MHJ-0–MHJ-5`: OPEN/PARTIAL. Outstanding: owner choice for separate rule-level job timeout policy; PTY/ConPTY; native Windows/macOS/remote Agent; real transport and Agent disconnect/restart acceptance; four actual MCP clients. Continue deterministic eligible acceptance without redoing the completed 10/29/31/60/300-second matrix.
- `HSI-0`: PARTIAL generic browser cookie collision reproduction; real Remote Service cookie behavior remains unproven. `HSI-1–HSI-4`: OPEN.
- `PKG-0–PKG-5`: OPEN, queued after HSI. TEST R2 actions are authorized only in `test/` via GitHub Actions; stable/official publish remains unauthorized.
- `N-002` broad exception-handler inventory/sample disposition and `N-003` independent audit remain OPEN. `F-006–F-008` have fixes and prior exact-head receipts; verify the current exact-head Fast PR run.

Next action: verify all workflow results at `b930560b`, then continue the first runnable MHJ residual; proceed to HSI and then PKG in order. No merge, release, production, permission/auth, live-config, or frozen-candidate action occurred.
