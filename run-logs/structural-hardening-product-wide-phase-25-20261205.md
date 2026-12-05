# Structural hardening continuation — phase 25

## Scope

- Repository/worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`, PR #339.
- Starting pushed exact HEAD: `6d2040a5df631eba45d41558c00d673dfb9d1e14`.
- Scope: PKG-3 Windows R2 TEST bootstrap consumer. No production or stable object, host, permission, or other worktree was changed.

## Change and deterministic evidence

The R2 cross-platform workflow already fetched and verified the pinned manifest plus selected Windows bootstrap/installer artifacts, but it executed only `windows/install-client.ps1 -Help`. It did not exercise the actual downloaded first-party `dist/bootstrap-client.ps1` wrapper.

Updated `.github/workflows/package-r2-test.yml` to invoke that downloaded wrapper with `-Help` under both native Windows PowerShell 5.1 and PowerShell 7, retaining the existing inner-installer help checks. Added `test_windows_r2_consumer_executes_downloaded_bootstrap_on_both_powershells` to bind the matrix commands and exit handling. No install command is invoked.

- `python3 tests/test-package-distribution.py` PASS 10/10 (11.269s), using an approved temporary localhost TLS fixture; no live R2 was contacted locally.
- Focused new workflow regression PASS 1/1.
- PyYAML parse of `.github/workflows/package-r2-test.yml` PASS (2 jobs).
- Full native PowerShell 5.1/7 execution of the new wrapper commands is pending the next owner-branch R2 TEST workflow. Earlier run `47501778618` on `1bf95058` completed the previous consumer commands but predates this change.

## Exact residual IDs

- PKG-0: exhaustive package fetch-path reconciliation across Server, Agent, upgrades, rollback and Zero-Touch; inventory rows PKG-0a..0n plus two remaining reconciliation rows are not closed.
- PKG-1: immutable manifest/download primitives and TEST design exist; broad end-user integration and qualified stable layout remain partial. Stable promotion is NOT_RUN pending separate approval.
- PKG-2: verify the next exact workflow’s Linux upload/readback, official HTTPS downloads, secret hygiene and stable sentinel; old cross-platform receipts are prior-head only.
- PKG-3: verify new Windows bootstrap wrapper execution; macOS/Windows actual installs, Agent update/rollback and Zero-Touch package runtime consumer remain open.
- PKG-4: remove or explicitly disposition GitHub package-download dependencies in installer/upgrader paths; GitHub source/metadata use remains distinct.
- PKG-5: run the next exact workflow and retain receipt metadata; broader installer/update/rollback and old-Agent acceptance remain open.
- Prior work remains active: F-014 exact-head lint; HSI-0..4 final review (Chromium rerun NOT_RUN on this runner: `/bin/bash: chromium: command not found`, exit 127); MHJ-0..5 broader acceptance; A1–A15 current-head re-audit; N-002/N-003; retro replay and all 244 behavioral-closure rows. F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. Regenerate SHA/release metadata for the workflow/test/ledger changes, commit and push, then inspect the exact new-head CI and R2 workflow receipts.
