# Structural hardening continuation — phase 20 (PKG-R2 safety and receipt workflow)

## Scope and candidate

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source commit: `d11871ce5bc81e5e67ec8004dc127ac5d6cbd6dc`.
- Frozen PR #338 candidate `5e562292`, PRs #331/#332, and other worker/lab state were not touched.
- PR #339 remains a draft. No merge, release, production, shared host, permission, or live configuration action occurred.

## PKG-R2 progress

- Added an exact upload namespace guard: `test/pr-339/<40 lowercase hex source SHA>/<numeric GITHUB_RUN_ID>`. The manifest SHA must match its namespace, and the CLI also requires `GITHUB_SHA` and `GITHUB_RUN_ID` to match before creating an S3 client or uploading.
- Same-run retry still verifies full existing-object size and SHA before reuse, with conditional `If-None-Match: *` on creation. No object can be overwritten.
- Split secret hygiene into a pre-upload scan of tracked source, manifest, and pinned runtime, and a post-upload scan of the captured uploader log before printing it. Credentials are supplied only through each scan step's environment.
- RED on older exact source `11a93556`: Windows R2 consumer failed with `WinError 17` because its staging file and final output were on different disks. Fix already present by this phase in `aa2786a5`: stage under the output filesystem. Focused regression PASS 1/1; package test suite PASS 7/7 at the prior tested source.
- New RED/GREEN for this batch: `python3 tests/test-package-distribution.py` PASS 9/9 (10.256s) under the ordinary loopback fixture approval. Added tests reject malformed/wrong source/run namespace values and enforce the workflow's pre-scan/upload/post-scan ordering. `python3 tools/structure_lint.py --check` PASS S1–S7=0; `python3 -m py_compile tools/r2_test_upload.py tests/test-package-distribution.py`, workflow YAML parse and `git diff --check` PASS.
- Artifact closure at source commit `d11871ce` first failed with the expected `SHA256SUMS_STALE` result after code changes. `bash scripts/build-release-artifacts.sh` then passed all bundle, checksum, SBOM, manifest provenance, governance, and version checks for `d11871ce`; derived artifacts and phase evidence are pending their artifact refresh commit and exact closure rerun.
- R2-4 push frequency was not changed. Owner approval is required for workflow lifecycle changes. Recommendation recorded in the tracked ledger: make the R2 workflow manually dispatched for a selected final candidate SHA, rather than automatically mirroring approximately 200 MB per matching push.
- Exact-head CI currently queued for source `d11871ce`: lint `47495398701`, Windows `47495398773`, macOS `47495398722`, Engineering System `47495399121`; R2 TEST run `47495391068` queued. P0 derived-bundle workflow `47495398782` was skipped by policy. None is reported as PASS.

## Exact residual IDs and next action

- `PKG-0`: PARTIAL — exhaustive OS consumer/fallback inventory, Zero-Touch and rollback call-site reconciliation.
- `PKG-1`: PARTIAL — broad installer/update integration remains.
- `PKG-2`: PARTIAL — exact-head live TEST upload/download/secret-scan receipt for the new identity and scan ordering; current Windows/macOS consumer matrix must complete on a current exact HEAD.
- `PKG-3`: PARTIAL — Linux Server help-only path exists; complete native install, update and rollback acceptance remains.
- `PKG-4`: OPEN — public GitHub package-transfer references remain to be dispositioned.
- `PKG-5`: PARTIAL — old-Agent and full cross-platform consumer acceptance remain.
- `R2-4`: proposal only; push trigger/lifecycle unchanged pending owner approval. Stable channel publication remains NOT_RUN.
- `F-014`: PARTIAL — consume/sweep crash interleavings, removal-counter crash consistency, bounded large-capacity load characterization, exact-head CI/independent audit.
- `F-012`: PARTIAL — exact current-head Linux/Windows PS 5.1+7/macOS repeated-sync receipts with all IDNA vectors and zero revision/request churn must be consolidated; earlier native receipts are on prior HEADs.
- `F-015`: pending exact current-head compatibility and preflight evidence for `.internal` support, `.local`/localhost rejection, existing-row restore behavior, and legacy preflight warning.
- `HSI-0..4`: PARTIAL/OPEN — real owner-authenticated Remote Service application cookies/origins, parent-domain and WebSocket behavior, lifecycle acceptance, final audit/exact-head gate remain; fixture-only browser/nginx results stay scoped to fixtures.
- `MHJ-0..5`: OPEN/PARTIAL — owner-selected timeout policy is not fully wired through Server, Agent and Rule; PTY/platform and real transport/client acceptance also remain.
- `A1..A15`: source fixes are individually marked FIXED in the ledger, but the independent final re-audit on current exact HEAD remains. `N-002/N-003`, 244-behavioral-closure evidence refresh, retro verifier exact-head review and the final gate remain outstanding.
- `F-013`: `BLOCKED_PLATFORM_POLICY` for GitHub `pull_request_target` startup failure; do not bypass or let it stop independent work.

Next: finish the PKG-R2 exact-head run and cross-platform jobs after artifact refresh; then return to the ordered remaining MHJ and A1–A15 audit while revisiting F-014/F-012/F-015/HSI residuals. Do not create the final-gate file until every named gate has a receipt on one exact HEAD.
