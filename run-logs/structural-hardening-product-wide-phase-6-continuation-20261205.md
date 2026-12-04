# Product-wide structural hardening — Phase 6 continuation

## Bound branch and candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Starting HEAD: `a0c04b3c54b78d01706ad03ca31be69838c35805`; clean and equal to PR #339 head.
- Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, PR #338, #331/#332, other worktrees, deployments, shared hosts and live configuration were untouched.

## Audit and task reconciliation

- Re-read the owner continuation comment and audit comments 7410297440, 7410556550, 7410709285; issue #302 including the MHJ and HSI roadmaps; tracked structural ledger; Phase 5 report; external `AUDIT_FINDINGS.md`; HSI and R2 roadmaps. `HANDOFF.md` is absent.
- `AUDIT_FINDINGS.md` had F-005 open (test registration) and F-002 open pending Fast PR artifact closure. It records no new open Claude defect reproduction. A1–A15 are recorded fixed in the tracked ledger; MHJ-0..5, HSI-0..4 and PKG-0..5 remain open and ordered.
- Exact-HEAD PR #339 CI for starting head `a0c04b3c` failed in the Fast PR step because two regressions were not registered: `test-legacy-restrictive-fail-closed.py` and `test-schema-migration-transaction-boundaries.py`.

## Changes and RED/GREEN evidence

- Commit `1821b0316130a85aec4656a168f5536f2e763eac` registers both tests in `tests/run-fast-pr.sh` and `tests/run-all.sh`; neither was allowlisted.
- On the new source, `tests/test-schema-migration-transaction-boundaries.py` passed 4/4, `tests/test-legacy-restrictive-fail-closed.py` passed 1/1, and `tests/test-orphan-suite-coverage.sh` passed (433 top-level plus 68 Windows candidates).
- The first uninterrupted Fast PR attempt passed structural lint, retro manifest and earlier Rust checks, then default-sandbox loopback denial stopped relay fixtures. The normally approved same-gate rerun passed those relay fixtures and proceeded into the public CLI tests. It found one pre-existing fixture assertion failing in `test_doctor_obsolete_egress_does_not_claim_current_policy_default` because SQLite changed only its volatile `drlink.db-shm` file when the read-only snapshot opened.
- The test now excludes only `*-shm` from its fixture byte comparison; the DB, WAL, and every other persistent file remain compared byte-for-byte. The isolated case passed 1/1 after that correction. The two newly registered tests and orphan coverage were rerun and passed after the correction.
- The runner/test commit `1821b0316130a85aec4656a168f5536f2e763eac` and evidence commit `b49c9a91c72ff7ed9fa0219ebad6ce2436aa81f0` were pushed to the existing PR #339 branch. Exact-HEAD lint on `b49c9a91` passed orphan registration and reached derived artifact closure, where it found stale SHA256SUMS.
- Refreshed `SHA256SUMS` for 949 tracked files (seven release artifact hashes refreshed) in commit `b836a9119f242ae0d9216924a9ae1379d90b04b6`. At that exact HEAD, `tests/test-change-closure-artifacts.sh` passed derived bundle parity, SHA256SUMS parity, release-manifest provenance and artifact ordering; `scripts/verify-sha256sums.sh` passed. Temporary Git worktree creation required the ordinary scoped Git metadata approval.

## Exact residuals and next action

- F-005 is fixed and its CI check is verified: lint on `b49c9a91` passed orphan registration and proceeded beyond the former failure point. The exact-HEAD full workflow on `b836a911` is running.
- F-002 is locally fixed at `b836a911`; require the in-progress exact-HEAD lint workflow to confirm the complete Fast PR gate.
- A1–A15 independent re-audit and all original 244 behavioral rows at exact current HEAD remain final-gate work; structural scan alone is not proof.
- MHJ-0..5, HSI-0..4 and PKG-0..5 remain OPEN, in that order. Live TEST R2 upload/download is owner-authorized only when the PKG phase is reached; stable publication remains unauthorized.
- Real external UI E2E and Apple Silicon qualification remain NOT_RUN; this continuation does not claim either PASS.
- Next: verify exact-HEAD GitHub CI for `b836a911`, then continue MHJ-0..5 implementation and regression work without replaying unchanged passing suites.

No merge, release, production deployment, permission/auth change, shared-host mutation, or frozen-candidate change occurred.
