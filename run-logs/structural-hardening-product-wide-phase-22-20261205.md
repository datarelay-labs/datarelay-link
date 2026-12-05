# Structural hardening continuation — phase 22

## Scope and candidate

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Starting HEAD: `21a8e4ef56554cdf2530fa299f1c4ef0b3caeb21`; worktree was clean and upstream-synced.
- Implementation commit: `3a00724751303319e45cd617db5e596e6d2d5522`, pushed to the existing PR #339 branch.
- This phase implements the F-014 cross-ControlPlane staged-result race closure only. PR #339 remains the coordination target. No frozen candidate, other worktree, lab, installed service, production, permission, auth, release or merge action was touched.

## Finding and invariant

F-014 NEW-3: when one ControlPlane commits a completed AI job and a second ControlPlane concurrently recovers or consumes its staged output, disappearance of the stage pathname must be reconciled against durable DB state. A valid already-published output or completed consume must not make the original completion fail. The recovery `repaired` counter must count an actual rename once.

## RED → GREEN evidence

- RED 1: `python3 tests/test-v24-ai-job-safety.py AiJobSafetyTests.test_complete_publish_tolerates_recovery_and_consume_on_second_plane` failed with `FileNotFoundError` when the competing plane recovered and consumed the exact result before the original publish.
- RED 2: `AiJobSafetyTests.test_two_planes_recover_same_stage_and_consume_repeatedly` synchronized two recoverers at `os.replace` and found a false `repaired=2` count for one rename.
- Fix: completion and recovery re-read the row after a missing stage pathname. Recovery accepts byte-identical published output, treats a concurrent consumed row as complete, isolates a changed row, or marks the still-current available row `output_lost`. The metric increments only for a rename performed by that recovery call.
- GREEN: the three focused cases `test_two_planes_recover_same_stage_and_consume_repeatedly`, `test_complete_publish_tolerates_recovery_and_consume_on_second_plane`, `test_complete_publish_is_idempotent_when_recovery_wins_race` passed 3/3.
- GREEN: `python3 tests/test-v24-ai-job-safety.py` passed 36/36, including six kill-9 crash points, startup error isolation, target-job-only consume, data integrity, sweeper, retention, caps and symlink-leaf checks. The default sandbox first denied its localhost fixture bind; the same complete command was rerun using the ordinary scoped loopback approval authorized by the owner. No test result from the denied attempt is counted.
- Added named filesystem cases required by the handoff: `test_read_only_spool_filesystem_fails_before_leaving_stage` injects `EROFS` and confirms no stage remains; `test_final_spool_symlink_is_rejected_and_swept_without_touching_target` confirms explicit loss, link-only cleanup and an unchanged external target. Both focused cases passed 2/2.
- Final affected suite after these additions: `python3 tests/test-v24-ai-job-safety.py` PASS 38/38 in 41.208s, including all prior crash and concurrency cases.
- `python3 -m py_compile lib/drlink_control_plane.py tests/test-v24-ai-job-safety.py` and `git diff --check` passed.
- `bash scripts/build-release-artifacts.sh` passed for source `3a007247` (980-file checksum inventory, SBOM, release-manifest provenance and governance checks). The first exact closure attempt correctly reported `DERIVED_BUNDLE_STALE` because the newly generated outputs were still uncommitted; commit the refresh, then rerun closure against that exact HEAD.

## Exact residual IDs

- F-014: implementation and named regression coverage complete; exact-head lint/CI is required before closure per HANDOFF.
- F-012: exact current-head Linux, Windows PowerShell 5.1/7, and macOS vector/repeat-sync receipts for all configured IDNA vectors.
- HSI-0..4; PKG-0..5; MHJ-0..5 acceptance beyond the implemented timeout policy; A1–A15 current-head re-audit; N-002/N-003; retro replay; the 244 behavioral-closure rows.
- F-013 remains `BLOCKED_PLATFORM_POLICY`; this does not stop independent work.

No final-gate file is created. The two filesystem regression cases and updated receipts are in the current follow-up changes; their commit, artifact refresh, exact closure and exact-head CI remain pending.
