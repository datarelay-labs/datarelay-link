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
- Commit was pushed to the existing PR #339 branch. GitHub confirmed PR head equals `1821b0316130a85aec4656a168f5536f2e763eac`; exact-HEAD workflows were not yet visible at checkpoint time.

## Exact residuals and next action

- F-005 implementation and local tests are fixed; require a successful exact-HEAD lint run to verify.
- F-002 remains OPEN until Fast PR reaches and passes derived-artifact closure on a source-final HEAD after the last implementation change.
- A1–A15 independent re-audit and all original 244 behavioral rows at exact current HEAD remain final-gate work; structural scan alone is not proof.
- MHJ-0..5, HSI-0..4 and PKG-0..5 remain OPEN, in that order. Live TEST R2 upload/download is owner-authorized only when the PKG phase is reached; stable publication remains unauthorized.
- Real external UI E2E and Apple Silicon qualification remain NOT_RUN; this continuation does not claim either PASS.
- Next: verify exact-HEAD GitHub CI for `1821b031`, then continue MHJ-0..5 implementation and regression work without replaying unchanged passing suites.

No merge, release, production deployment, permission/auth change, shared-host mutation, or frozen-candidate change occurred.
