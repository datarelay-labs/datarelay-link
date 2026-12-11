# Phase 233 — remove the retired dual-role ownership prerequisite

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `2a6da9cb0120bb6b7a5ee8b34cfb0fee5132fc1c`.
- Frozen `5e562292`, PR #338, #331/#332, other worktrees, deployments and shared test hosts were not touched.

## Finding and fix

- The active `docs/DATA_RELAY_ROADMAP.md` deferred privilege-hardening rationale still required “dual-role file ownership audits,” despite the owner decision that supported hosts have one role and Dual-role Legacy Recovery is excluded.
- RED: `test_roadmap_does_not_retain_dual_role_ownership_as_a_requirement` failed against the previous roadmap text.
- GREEN: removed that retired prerequisite, retained the separate Amazon Linux 2/older systemd compatibility validation, and stated the scope disposition. This does not remove any current role guard or ownership check.

## GREEN receipts

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py`: PASS 20/20.
- `bash tests/test-orphan-suite-coverage.sh`: PASS, 444 top-level + 68 Windows candidates.
- `bash tests/test-release-docs.sh`: PASS (`RELEASE_DOCS_TEST=PASS`).
- `git diff --check`: PASS.
- Bounded active-doc scan found the `BOTH` feature token in the FCS template with its separate-host definition, the roadmap scope note as a negative disposition, and the CLI Master’s explicit unsupported statement. No positive combined-role product instructions appeared in the scanned current docs; historical audit/evidence was excluded from this claim.
- Exact `2a6da9cb` PR #339 head matched after push; combined statuses and push/PR workflow run arrays were empty. No GitHub CI PASS is claimed.

## Exact residuals

- SRE-3 updater dispatch was independently verified in Phase 232; remaining restore/uninstall/coexistence path review and full same-role lifecycle integration remain OPEN.
- SRE-1 native supported-platform and integrated acceptance remains PARTIAL/NOT_RUN.
- ACR/SRE-4 product/docs integration, native lifecycle acceptance, real retained MCP ALLOW/DENY, exact-candidate independent audit and applicable full user gates remain OPEN/NOT_RUN.
- ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 actual applicable user outcomes; CLI simplification; Remote Service UX; CLI-DISC-001..008; HSI-0..4; MHJ-0..5; PKG-R2/P-1/P-4/H-4 and H-1/H-2/H-5 remain open/partial.
- A1–A15 current-candidate dispositions; N-002/N-003/N-006; the 244 behavioral rows except formal S4 closure; retro current-HEAD verification; final artifact/CI qualification and final non-Docker candidate gates remain open/partial. No structural baseline or allowlist was changed.

No full regression, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action, or permission/authentication change was performed.

## Next action

Continue owner-ordered ACR/SRE-4 integration by reviewing remaining active restore/uninstall role-conflict behavior and their existing tests; keep positive coexistence code out of scope while retaining explicit fail-closed conflict detection and normal same-role data preservation.
