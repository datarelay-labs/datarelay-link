# Structural hardening product-wide — Phase 182

## Repair recorded Remote Service Wizard test failure

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Source/test commit: `f212807a6398f6a4e5122d672556c5c50ca7b80a`
- PR #339: https://github.com/datarelay-labs/datarelay-link/pull/339

### RED → GREEN

- RED on prior HEAD `ea0926887c36a32c1a88cbdae682c47afbb20653`: `python3 -I tests/test-cli-feature-scenario-remediation.py CliFeatureScenarioRemediation.test_remote_service_edit_keeps_disabled_default_until_review` failed at the Public hostname prompt because the test's constant text mock returned `this-host`. Product validation correctly rejects that non-FQDN.
- GREEN: the regression now returns `this-host` only for Destination and `none` for Public hostname, and errors on any unexpected text prompt. The same focused test passed.
- Owning test file: `python3 -I tests/test-cli-feature-scenario-remediation.py` PASS, 100 tests in 216.300s.
- macOS layout probe: `bash tests/test-macos-frpctl-modules.sh` PASS on this Linux host's Darwin-layout simulation. This is not native macOS evidence.
- `git diff --check`: PASS.
- Pushed source/test commit `f212807a6398f6a4e5122d672556c5c50ca7b80a` to the assigned branch.
- Exact-head combined status and `pull_request`/`push` workflow queries returned empty immediately after push. CI is NOT_REPORTED, not PASS.

## Exact residual IDs

- Current #45 execution method: finish P0 #302 terminal integration, then ACR/SRE (SRE-1 → SRE-3; ACR-1 → ACR-2/ACR-3; ACR/SRE-4), CLI simplification, Remote Service UX, and CLI-DISC-001..008.
- DEFECT-CI-B: native macOS failure in `tests/test-macos-frpctl-modules.sh` remains unroot-caused; this phase only passes the Linux Darwin-layout simulation.
- P0 exact candidate freeze/full test/exhaustive audit/batch-fix loop remains outstanding.
- Structural remaining work: A1–A15, N-002/N-003/N-006, 244 behavioral proof rows (formal closure only S4), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, applicable user acceptance, and final same-candidate qualification remain open/partial per the ledger.
- No full CI wait, artifact regeneration, E2E, shared host, deployment, merge, Ready, release, or production action was performed.
