# Structural hardening continuation — phase 27

## Scope

- Repository/worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`, PR #339.
- Starting pushed exact HEAD: `4d4e43333ace0ede81b86232574711aa039e1e8c`.
- Scope: PKG-5 cross-platform consumer failure isolation. No live R2 was contacted locally; no stable/official object was written.

## RED → fix → GREEN

`tools/r2_test_consumer_smoke.py::download_profile` previously moved each verified package into the visible output tree immediately. If a later manifest object failed, earlier files remained and a caller could mistake a partial profile for a complete one.

- RED: `test_cross_platform_consumer_failure_does_not_publish_partial_profile` simulated success for the first verified object and a failure on the second. The old behavior failed the final assertion because the output directory already existed.
- Fix: reject an already-existing destination, download and verify all selected objects in a sibling temporary directory on the same filesystem, then use one directory rename to publish the complete profile.
- GREEN: `python3 tests/test-package-distribution.py` PASS 12/12 in 14.368s under ordinary approved localhost TLS fixture access. `python3 -m py_compile tools/r2_test_consumer_smoke.py tests/test-package-distribution.py` PASS; `git diff --check` PASS.
- Exact R2 workflow `47503845034` (run 39, source `4d4e4333`) and exact CI run `47503852630` were still running when this phase began. They do not contain this consumer change; a new push will trigger the next package workflow because `tools/r2_test_consumer_smoke.py` is a configured path.

## Exact residual IDs

- PKG-0: exhaustive package fetch-path reconciliation across Server, Agent, upgrades, rollback and Zero-Touch remains open.
- PKG-1: immutable manifest/download primitives are implemented; broad end-user integration and qualified stable layout remain partial. Stable promotion NOT_RUN pending separate approval.
- PKG-2: verify current exact-head Linux TEST upload/readback, official HTTPS size/hash verification, secret scan, stable sentinel, cross-platform consumers and retained receipts.
- PKG-3: native PowerShell 5.1/7 downloaded bootstrap wrapper check is pending in R2; Agent install/update/rollback and Zero-Touch runtime acceptance remain open.
- PKG-4: installer/upgrader GitHub package transfer disposition remains open.
- PKG-5: re-run live R2 cross-platform consumers on the fix; old-Agent and full install/update/rollback acceptance remain open.
- F-014 exact-head Fast PR/lint; HSI-0..4 final review (Chromium rerun NOT_RUN: `/bin/bash: chromium: command not found`, exit 127); MHJ-0..5 broader acceptance; A1–A15 current-head re-audit; N-002/N-003; retro replay and all 244 behavioral-closure rows remain open. F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. Stage the report before generating checksum metadata; push and verify the new exact-head CI plus R2 workflow.
