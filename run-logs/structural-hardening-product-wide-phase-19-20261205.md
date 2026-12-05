# Structural hardening product-wide — phase 19 (F-014 initial recovery batch)

## Scope and state

- Selected repo/worktree/branch: this repository, `feat/structural-hardening-product-wide-20261204`.
- Frozen owner E2E candidate `5e562292`, PR #338 and other worker/lab state were not touched.
- Exact source under test: working tree based on `0c8ef86c0a565b9e43cfd91067eef0ea0bb94c37`; implementation commit/push is pending at report creation.
- Owner’s newest ordered directive in `HANDOFF.md`: F-014 → F-012 → F-015 → MHJ → remaining HSI → PKG-R2 → A1–A15 audit → final gate. This batch starts F-014.

## F-014 RED → fix → GREEN

- RED: a failure after `ai_jobs.status='done'` committed but before `os.replace(stage, final)` left a completed job with only an unreferenced random stage file. The previous schema had no committed output size, digest, stage identity or explicit loss state.
- Fix: additive `ai_jobs` output metadata columns are written in the same transition CAS that marks `done`. Server initialization rolls forward a committed stage only after exact size/SHA-256 verification; absent or mismatched output is marked `output_lost`. Output consumption checks regular-file type, size, SHA-256 and JSON and raises an explicit error instead of silently returning the bounded SQLite summary. Stage files use 0600, the spool directory is tightened to 0700, writes are fsynced, replacement/unlink is followed by directory fsync, and stage creation uses `O_NOFOLLOW`. A bounded sweeper removes stale unreferenced temporary files without following symlinks. The shared ai_jobs transition-column registry was extended for the metadata.
- GREEN: `python3 tests/test-v24-ai-job-safety.py` — final PASS 18/18, 24.071s, exact working-tree code with periodic bounded claim-time sweep. Includes existing claimant/timeout/revocation cases plus post-CAS publish failure and restart roll-forward, digest corruption to `output_lost`, and stale orphan removal while preserving a fresh stage. Fixture uses a local ephemeral management listener. Initial unapproved run failed before assertions at loopback bind (`PermissionError`); identical command ran through ordinary scoped loopback approval and passed.
- Adjacent: `python3 tests/test-transition-registry-contract.py` — PASS 2/2; `python3 tests/test-ai-jobs-schema-once.py` — PASS 8/8; `python3 tests/test-v24-ai-jobs-json1-independence.py` — PASS 5/5. `python3 tools/structure_lint.py --check` — PASS S1–S7=0 after checking guarded update rowcount. `git diff --check` — PASS. `python3 -m py_compile` — PASS for changed Python files.
- `bash scripts/build-release-artifacts.sh` — PASS before and after the implementation commit (bundles, SHA256SUMS, release metadata, SBOM and governance); final build binds `SOURCE_HEAD=acb67cc6d026b96438ece7f2915d8aca72f4e37b`. Artifact closure passed on the pre-commit working tree. A later closure attempt against committed source HEAD `acb67cc6` correctly failed `SHA256SUMS_STALE` because the post-commit artifact refresh had not yet been committed; this is not recorded as a PASS. Commit the artifact refresh, then rerun closure on its exact HEAD.
- A first intermediate test run exposed missing transition registry columns and timed out two product cases because completion was rejected; registry was corrected and the final 18/18 run passed. This failure is retained as RED evidence, not counted as green.

## Exact residual IDs

- `F-014`: PARTIAL. Not yet run: actual `kill -9` crash matrix covering before/during stage write, stage-before-CAS, CAS-before-replace, replace-before-consume and consume interruption; legacy output migration semantics; all symlink/ancestor path cases; precise corrupt-JSON error case; result/output total/file-count caps; unconsumed spool TTL aligned to job retention; periodic sweep scheduling and persistent/auditable cleanup/expiry/rejection counters; separate longer-duration matrix. These remain OPEN in the ledger.
- `F-012`, `F-015`, `MHJ-0..5`, remaining `HSI-0..4`, `PKG-0..5`, `A1..A15` independent re-audit, `N-002/N-003`, 244 behavioral-closure evidence, retro current-HEAD verifier audit, and final exact-HEAD gate remain OPEN/PARTIAL per ledger. No final gate is claimed.
- `F-013`: `BLOCKED_PLATFORM_POLICY`; no workflow/event bypass attempted.

## Next action

Finish the remaining F-014 spool invariants and fault-injection tests, then proceed to F-012 and F-015 per the newest owner order. Keep exact residual IDs in the ledger; regenerate derived artifacts and verify exact-head CI after source changes. No merge, deployment, production, stable package publication, or release.

## F-014 bounds and retention follow-up (implementation commit `a32d633e`)

- Added persisted seven-day result expiry, 4 MiB/result, 1 GiB total and 4,096 available-result caps. Capacity is checked under the same SQLite writer transaction as `done`; overflow completes the job with explicit `output_expired` state and does not publish partial output. Spool status returns counts/available bytes by durable state; expiry/rejection and removal counts are logged without result contents.
- Added per-minute sweep invocation from claims and the Bridge's existing periodic job sweep, expiry cleanup and bounded stale temporary cleanup. Added component-wise symlink rejection and no-follow bounded spool reads. Documented limits and expiry in `docs/MANAGED_HOST_LONG_JOBS.md`.
- RED/GREEN: latest `python3 tests/test-v24-ai-job-safety.py` — PASS 23/23, 30.473s. The standalone POSIX `-k kill9` case passed six actual child-process SIGKILL points: before/during stage write, after stage before CAS, after CAS before replace, after replace, and during consume unlink. Restart verified valid output roll-forward or explicit `output_lost`; orphan stages were removed after the test aged them beyond TTL. Bounds cases cover size/total cap and status counts, expiry and expiry-before-consume, matching-digest invalid JSON and symlink ancestor rejection. `python3 tests/test-mcp-managed-host-jobs.py -k sweeper` — PASS 5/5, 42.390s. `py_compile` passed for changed Python; adjacent schema/transition suites and S1–S7 lint passed (schema once 8/8, JSON1 independence 5/5, transition contract 2/2; structure lint S1–S7=0).
- Commit `a32d633e` contains this follow-up implementation and tests. Its derived artifacts were built before that commit and need regeneration against the committed SHA. Push and exact-head CI are pending; the preceding pushed commit `fa7edddb5d221c772e339d2c535151da95d5658e` artifact closure PASS does not transfer to this follow-up code.

## F-014 migration, retention, and cleanup-retry follow-up (source commit `d58d998b`)

- Added startup reconciliation for legacy `done` rows, including digest/size adoption for valid prior spool files and explicit loss for missing/corrupt files. Added bounded configurable retention (`DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS`, default seven days; accepted range 60 seconds–one year), retry state when expiry unlink fails, a persisted removal counter, and concurrent published-cap coverage.
- RED/GREEN: `python3 tests/test-v24-ai-job-safety.py` — PASS 26/26 (32.377s), including the six actual SIGKILL checkpoints from the previous follow-up, migration, retention range, denied-unlink retry, and four concurrent writers. Prior adjacent receipts still apply to their unchanged source areas; exact artifact closure and CI for this new code are pending.
- Ledger F-014 row now captures current local receipts and exact residuals. Source commit `d58d998b851d299bd0f27dc011ec46edfff1f11b` is committed; derived artifacts were regenerated against this source and their release-artifact validator passed. Artifact commit, push, exact-HEAD CI, and PR #339 coordination update remain pending.

### F-014 exact residual IDs

- `F-014`: PARTIAL. The six-point kill-9 matrix and legacy-row migration/recovery tests pass locally. Still open: transient staged-byte oversubscription under adversarial concurrent large writers, sweeper/consume crash race beyond current fault points, removal-counter crash consistency, and non-production load characterization for configured limits. These are not PASS by code inspection.
- All other structural/roadmap residual IDs remain as listed above and in the ledger; next by the latest owner directive is F-014 evidence/commit/CI closeout, then HSI priorities, PKG-R2, remaining MHJ, and A1–A15 re-audit.
