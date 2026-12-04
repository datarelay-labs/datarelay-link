# Structural hardening, product-wide — Phase 4

## Scope and exact candidate

- Selected worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Frozen owner E2E candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c` and draft PR #338 were not checked out or modified. No deployment, shared E2E host, merge, or release action was performed.
- Phase changes are on this branch. Retro replay evidence is from `1f5cdb60ccc43d35b357e29d7b426ff508dd6957`; the fresh Fast PR run was on `2055a6d92592a4db4ab5daa41019223336ca3267`.

## Baseline review and dispositions

The structural baseline at the owner's frozen candidate contained 244 entries: S1=35, S2=91, S3=10, S4=0, S5=17, S6=91, S7=0. The tracked remaining-work ledger at `run-logs/structural-hardening-product-wide-ledger.md` preserves all 244 IDs and records each row's domain, disposition, invariant, verification, commit and evidence. All original rows are disposed as fixed, with no remaining baseline IDs. In particular, all 91 S6 swallowed-error findings were reviewed individually across their recorded domains. Their invariant is that callers must not report success when an operation failed; recoverable paths remain bounded and have regression evidence. The current strict scanner reports zero findings for S1–S7.

Formal closure remains exactly as registered: only S4 is in `closed_rules`, backed by its existing behavioral evidence. The zero scanner counts and row dispositions do not close S1/S2/S3/S5/S6/S7.

## Retro-detection replay

The original 34 registry entries were replayed using their canonical pre-fix trees and verifiers: 32 detected the expected pre-fix invariant failure, two remained explicit waivers, and none had an unusable verifier. Replay was extended to all 35 registered entries after adding `RETRO-FAILURE-DIAGNOSTICS`; at exact replay HEAD `1f5cdb60ccc43d35b357e29d7b426ff508dd6957`, the outcome was 33 DETECTED, two WAIVED, zero UNUSABLE. Focused replay showed IA-29/36 detecting the removed lock inode and F-14 detecting the rollback artifact on defective trees, with the fixed-tree verifiers passing. The added regression verifies an earlier failure remains visible when later routine output follows.

The two waivers are distinct and unchanged:

- `IA-24b`: test-only fixture portability adjustment; no product defect exists for a verifier to detect. The affected distributed atomicity test remains part of its normal suite.
- `F-06`: owner-only real Full User E2E scenario. The live UI scenario was not run in this phase and is not represented as passed.

## Validation and limits

- Canonical 35-entry retro replay: 33 DETECTED, 2 WAIVED, 0 UNUSABLE at `1f5cdb60...`.
- Strict `tools/structure_lint.py --check`: passed with S1–S7 all zero; formal closure remains S4 only.
- `tests/test-orphan-suite-coverage.sh`: passed (430 top-level and 68 Windows candidates); the retro diagnostic regression is registered in Fast PR.
- `scripts/verify-sha256sums.sh`: passed after refreshing tracked hashes.
- Fresh `bash tests/run-fast-pr.sh` on `2055a6d9...`: **FAILED** on one timing assertion in `tests/test-mcp-bridge-held-claim.py::test_claim_with_wait_ms_returns_as_soon_as_a_job_is_queued` (2.13 seconds versus a 1.0-second bound). The focused test then passed all 6 cases in 11.668 seconds with the approved local loopback fixture. An unsandboxed focused rerun failed at fixture setup with `PermissionError: [Errno 1] Operation not permitted`; it is not a product result. The full gate is therefore retained as FAILED, not converted to PASS on the focused rerun.
- Fresh `bash tests/run-fast-pr.sh` on exact pushed HEAD `77ff33aa8bb4a9282d1c89601d935c2b82402a2d`: **PASS** (`FAST_PR=PASS`). The held-claim timing case passed in the full run (11.580 seconds for all six bridge tests). This exact-head full confirmation supersedes the earlier transient gate failure for final gate status; the earlier run and focused diagnostic remain recorded above.
- The Fast PR host-guarded tests explicitly skipped (including Apple Silicon-only coverage); they are not passed. Actual ChatGPT/Claude user-interface E2E and the owner's Full User E2E were not run. No claim of E2E PASS is made.

## Phase exit

All 244 original finding IDs, including S6=91, have dispositions and no residual baseline IDs remain. The exact outstanding evidence limitations are the full Fast PR timing failure above, host-guarded skips, and owner-only E2E waiver F-06. No structural rule beyond S4 is formally closed.
