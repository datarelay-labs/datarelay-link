# Product-wide structural hardening — Phase 7 continuation

## Bound worktree and candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Starting HEAD: `1365c913b1ab0fba42624e9c65f40607603d5847`; clean and equal to the then-known upstream.
- Implementation batch: `f5f30feb6814e15d98d8bedab83ffd112046bef3`, pushed to the existing PR #339 branch.
- Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, PR #338, #331/#332, deployments, shared hosts, live configuration, and other worktrees were not touched.

## Audit findings closed in this phase

- F-006: Fast PR now sets `DRLINK_FAST_PR=1` only for the Managed Host job suite. The two real 60s/300s full-path tests skip only in that mode; `run-all.sh` runs them normally. `DRLINK_FAST_PR=1 python3 tests/test-mcp-managed-host-jobs.py` passed 26 tests with only those two skipped. Directly running both duration cases plus quota regression passed 3/3 in 368.880s.
- F-007: added a full Bridge-path quota regression. With seven active reservations, a real `job_start` succeeds as the eighth; the next public `job_start` is denied. Public `job_stop` observes terminal state and releases capacity, and a replacement job completes. The test passed in both Fast-mode and direct long-case selection.
- F-008: replaced the fixed 200ms delay in `test_timeout_bounding_policy_timing_revocation_rotation` with a bounded wait for the newly created AI job row to leave `queued` and reach `running`, then revokes the rule. Targeted HTTP E2E passed 1/1 in 14.234s. The first iteration of the new wait found an old completed job due timestamp ties and a 1s request could finish before observation; selecting the newly created row by ID and extending its test command to 10s resolved the fixture race.

## Validation

- The initial HTTP-fixture attempt was denied at the loopback bind before test assertions. The same affected suites were rerun via the normal scoped loopback approval.
- `python3 -m py_compile tests/test-ai-access-mcp-e2e.py`, `tests/test-mcp-managed-host-jobs.py`, and `git diff --check` passed. Artifact closure at `1365c913` passed bundle/checksum parity, manifest provenance, and artifact ordering. After the phase report was added, exact committed-HEAD closure at `0e071efa` caught a stale `SHA256SUMS` entry for the newly tracked report; the checksum was regenerated, and `scripts/verify-sha256sums.sh` passed. The final exact-HEAD artifact closure must be rerun after the checksum-fix commit. The closure script's temporary Git worktree required the normal Git-metadata approval.
- The first exact-head lookup for `f5f30feb6814e15d98d8bedab83ffd112046bef3` returned no workflow runs. The evidence-only follow-up head `844bc49c3d94239dea9b99e7ececc42befff709f` then completed its exact-head workflows: lint run 47431210882 success (Fast deterministic PR gate passed; non-Docker and retro jobs skipped by workflow policy), Windows client run 47431210899 success, macos-client run 47431211194 success, Engineering System run 47431211578 success, and P0 derived bundle synchronization run 47431211072 skipped. No skipped job is counted as PASS.
- Corrected-PATH rerun requested by the owner: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py` at `844bc49c3d94239dea9b99e7ececc42befff709f` exited 0, 37 tests OK in 68.055s, including `/usr/sbin/nginx` loopback frontend SNI import/purge. No host nginx service/config was touched.
- Exact-head CI run receipts and current local TLS receipt are now recorded in the ledger and PR #339. The exact-head local derived closure and SHA256SUMS check passed on `844bc49c`.

## Exact residuals and next action

- F-001 through F-005 remain as prior ledger dispositions; F-002 exact-head CI still needs confirmation on the eventual candidate.
- A1–A15 remain subject to the contract's independent re-audit and the 244 baseline behavioral-closure evidence at one exact HEAD; the ledger retains all 244 IDs.
- MHJ-0..5 are not fully closed: re-audit Agent/Bridge integration; rule-level execution cap is not implemented because it requires a policy-model decision; native Windows/macOS/remote Agent and four-client applicability remain NOT_RUN where no real target exists. Revisit all MHJ residuals from the ledger and Claude handoff; do not duplicate completed work.
- HSI-0..4 and PKG-0..5 remain OPEN and in order. PKG live acceptance is authorized only for TEST namespace actions in GitHub Actions; stable publication remains unauthorized.
- Next: verify workflows for `f5f30feb`; then make independent progress on the first unfinished MHJ item and re-audit the F-006..F-008 changes on the exact pushed HEAD. No merge/release/production/permission/auth change or frozen-candidate action occurred.
