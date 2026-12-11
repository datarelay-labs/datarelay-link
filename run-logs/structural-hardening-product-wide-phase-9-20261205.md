# Product-wide structural hardening — Phase 9 continuation

## Bound worktree and candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Starting HEAD: `b321a0cad3ab51a6e8841700f6c83ae9c5bc6470`, clean and upstream-synced.
- Test change: `tests/test-ai-access-mcp-e2e.py` now allows 30 seconds for the worker join after the test's 10-second command. This addresses the latest Claude note that the old 10-second join left no scheduler/request-teardown margin. No product behavior changed.
- RED/GREEN status: this is a test robustness follow-up, not a reproduced product defect. The unchanged focused test passed at the updated source after ordinary loopback approval; the default sandbox attempt failed during fixture bind with `PermissionError` before reaching assertions.
- Commit `7b79dc357dc42a10f016f668c42ffc64feac2238` was pushed to the assigned PR #339 branch. Receipt: `python3 tests/test-ai-access-mcp-e2e.py MCPBridgeE2ETests.test_timeout_bounding_policy_timing_revocation_rotation` -> PASS 1/1, 14.283s. `scripts/verify-sha256sums.sh` -> PASS; `git diff --check` -> PASS before commit.

## Current workflow state

- At exact HEAD `757bff7dd61d4c56c49f5f4847bd942b4f0cb000`, `tests/test-change-closure-artifacts.sh` passed derived bundle parity, checksum parity, release-manifest provenance and artifact ordering (`DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`); `scripts/verify-sha256sums.sh` passed; `python3 tools/structure_lint.py --check` passed S1–S7=0. The expected source-stamp warning identifies `e07cfba2` as the bundle build source, while this HEAD changes only a test, ledger, phase report and checksums.
- Corrected-PATH TLS lifecycle on this exact HEAD: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py` -> PASS 37/37 in 72.786s, including the loopback live frontend SNI import/purge test. The default sandbox attempt had three pre-assertion loopback socket denials; the identical rerun with ordinary scoped approval passed. Host nginx service/config was untouched.
- Exact-HEAD GitHub `pull_request` runs: lint `47439067358` and Windows `47439067448` were in progress at last lookup; macOS `47439067477` succeeded; Engineering System `47439068049` succeeded; P0 derived synchronization `47439067377` was skipped by workflow policy. This does not qualify the exact-head workflow set yet.
- PR #339 remains open and draft. No merge, release, deployment, production, live-config, permission/auth, shared-host, or frozen-candidate action occurred.

## Phase exit status and exact residual IDs

This is a bounded continuation, not a final-gate exit. Remaining work:

- `A1–A15`: prior implementation rows are FIXED; current independent full re-audit and final behavioral closure remain open under `N-003`.
- `N-002`: broad exception-handler inventory/sample disposition remains open.
- `N-003`: full independent A/MHJ re-audit remains open.
- `MHJ-0–MHJ-5`: OPEN/PARTIAL. Remaining: separate rule-level execution cap decision (do not reuse synchronous `exec_timeout`), PTY/ConPTY, native Windows/macOS/remote Agent behavior, actual transport and Agent disconnect/restart acceptance, and four real MCP-client acceptance. Do not duplicate the already recorded 10/29/31/60/300-second matrix.
- `HSI-0`: generic collision is reproduced; actual Remote Service cookie behavior remains open. `HSI-1–HSI-4`: OPEN.
- `PKG-0–PKG-5`: OPEN and sequenced after HSI. TEST-only R2 actions are authorized from GitHub Actions under `test/`; official/stable promotion remains unauthorized.
- Final same-HEAD gates remain incomplete: current exact-HEAD CI, independent audit disposition, 244 behavioral proof contract, required non-Docker suites, artifact closure, and roadmap acceptance.

Next action: wait for and verify the in-progress exact-HEAD workflows on `757bff7dd61d4c56c49f5f4847bd942b4f0cb000`; then continue the first runnable requirement in the A/MHJ audit sequence without repeating unchanged passing tests. HSI and PKG remain in their assigned order.
