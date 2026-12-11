# Phase 234 — distinguish direct CLI/Bundle workflows from retained Native MCP

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `8139fd44` (`docs: clarify direct CLI and retained MCP scope`).
- Frozen `5e562292`, PR #338, #331/#332, other worktrees, deployments and shared test hosts were not touched.

## Finding and fix

- Active `docs/DATA_RELAY_ROADMAP.md` wording conflated an AI-generated canonical CLI/copy-paste bundle workflow with retained Native MCP behavior.
- RED: the added regression failed against the prior roadmap wording (`AI-generated canonical CLI / copy-paste bundle workflow`).
- GREEN: clarified that the shared Change Plan applies to direct CLI and declarative ConfigurationBundle workflows, generic external tools may help formulate their inputs, and retained Native MCP behavior is separately scoped. Updated the required acceptance wording to require direct CLI/Bundle real-user evidence and Native MCP evidence where applicable.

## GREEN receipts

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py`: PASS 21/21.
- `bash tests/test-orphan-suite-coverage.sh`: PASS, 444 top-level + 68 Windows candidates.
- `bash tests/test-release-docs.sh`: PASS (`RELEASE_DOCS_TEST=PASS`).
- `git diff --check`: PASS.
- Commit pushed to existing branch. Exact-head GitHub query attempted via `gh pr view 339` / `gh pr checks 339` but failed with `error connecting to api.github.com`; CI state is UNKNOWN, no CI PASS claimed.

## Exact residuals

- This closes only the roadmap terminology regression. ACR-1 external docs/image review and ACR-2 runtime/caller convergence remain OPEN/PARTIAL; ACR-3 applicable actual user outcomes remain OPEN/NOT_RUN.
- SRE-3 remaining restore/uninstall/coexistence review and native same-role lifecycle acceptance remain OPEN; SRE-1 native/platform and SRE-4 integrated acceptance remain PARTIAL/NOT_RUN.
- CLI simplification, Remote Service UX and CLI-DISC-001..008 remain OPEN.
- HSI-0..4, MHJ-0..5, PKG-R2/P-1/P-4/H-4, H-1/H-2/H-5 remain OPEN/PARTIAL.
- A1–A15 current-candidate dispositions; N-002/N-003/N-006; 244 behavioral rows except formal S4 closure; retro current-HEAD verification; artifact/final candidate qualification remain OPEN/PARTIAL.
- No full regression, exhaustive audit, artifact refresh, E2E, merge, Ready, release, production action or permission/authentication change was performed.

## Next action

Continue owner-ordered ACR/SRE convergence and CLI simplification using focused regressions only; revisit independent unfinished rows rather than stopping at this report.
