# Structural hardening continuation — phase 26

## Scope

- Repository/worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`, PR #339.
- Starting pushed exact HEAD: `b387d1141cb39f1f6990b2676a849b7f1a9d6585`.
- Scope: close the R2 trigger gap for artifact refreshes and bind the R2 Windows wrapper regression to exact workflow execution. No stable/official object was written.

## Implementation and test evidence

- Added `SHA256SUMS` and `release-manifest.json` to `package-r2-test.yml` push filters because the workflow includes both in its uploaded package manifest.
- Added a workflow regression asserting those artifact changes trigger a fresh TEST upload/download and Windows/macOS consumer matrix.
- Carried forward the PKG-3 R2 Windows consumer change: the downloaded `dist/bootstrap-client.ps1 -Help` wrapper runs under both native Windows PowerShell 5.1 and PowerShell 7 before the existing inner-installer help checks.
- `python3 tests/test-package-distribution.py` PASS 11/11 in 13.614s with ordinary approved localhost TLS fixtures. Workflow YAML parse PASS (two jobs); `git diff --check` PASS.
- Artifact closure first failed on `dbbfe8d7`: `SHA256SUMS_STALE`. `scripts/verify-sha256sums.sh` showed the phase 25 report hash was absent. The report had been committed after the first checksum generation, so the generator's tracked-file scan had not included it. After staging/tracking the report, regenerated checksums, and pushed `b387d114`, `scripts/verify-sha256sums.sh` PASS and `tests/test-change-closure-artifacts.sh` PASS (`DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`).
- New workflow run `47503535841` is the R2 TEST run from `dbbfe8d7`; its exact outcome is pending. It predates the checksum-trigger fix, so it cannot qualify the corrected trigger or current artifact manifest.

## Exact residual IDs

- PKG-0: exhaustive package fetch-path reconciliation across Server, Agent, upgrade, rollback and Zero-Touch remains open.
- PKG-1: manifest/download primitives are implemented; qualified end-user integration and stable layout remain partial. Stable promotion NOT_RUN pending separate approval.
- PKG-2: verify current exact-head R2 upload/download, official HTTPS digest/size checks, secret scan, stable sentinel, and immutable receipt after the artifact path filter change.
- PKG-3: verify actual R2-downloaded Windows bootstrap under PowerShell 5.1 and 7; Agent installation/update/rollback and Zero-Touch runtime acceptance remain open.
- PKG-4: installer/upgrader GitHub package transfer disposition remains open.
- PKG-5: local negative fixtures pass; verify current live cross-platform receipts and retain the immutable artifacts; old-Agent and full lifecycle acceptance remain open.
- F-014 exact-head Fast PR/lint; HSI-0..4 final review (Chromium rerun NOT_RUN: `/bin/bash: chromium: command not found`, exit 127); MHJ-0..5 broader acceptance; A1–A15 current-head re-audit; N-002/N-003; retro replay and all 244 behavioral-closure rows remain open. F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. Stage this report before regenerating checksum metadata, then push and verify the new exact-head CI and R2 run.
