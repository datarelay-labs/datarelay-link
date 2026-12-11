# Structural hardening product-wide — Phase 183

## Make Darwin-layout frpctl role detection hermetic

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Source/test commit: `ae8e921f`
- PR #339: https://github.com/datarelay-labs/datarelay-link/pull/339

### RED → GREEN

- RED evidence: portable workflow run `47797296122`, job `146554163549`, checked out PR merge SHA `a6f90ac91bc908f286cd76f52ebc9048e62ec6b8`. `tests/test-macos-frpctl-modules.sh` failed at `frpctl help`, returning `Help is managed on the DRLink Server`.
- Root cause: the test staged `frp_ctl_grammar.py`, `frp_ctl_repl.py`, and the catalog, but omitted `frp_doctor.py`; the product role detector then depended on an external runner-global installation. The failing job was the `portable` workflow on Ubuntu exercising a Darwin filesystem-layout fixture, not a native macOS runner.
- GREEN: copied `frp_doctor.py` into the isolated macOS state library. `bash tests/test-macos-frpctl-modules.sh`: PASS (`MACOS_FRPCTL_MODULES_TEST=PASS`); `bash -n tests/test-macos-frpctl-modules.sh`: PASS; `git diff --check`: PASS.
- Pushed source/test commit `ae8e921f` to the existing PR #339 branch.
- Exact-head combined status and `pull_request`/`push` workflow queries for `ae8e921f` returned empty. CI is NOT_REPORTED, not PASS.
- Native macOS Agent/lifecycle acceptance remains NOT_RUN; the Ubuntu Darwin-layout test is not substituted for it.

## Exact residual IDs

- P0 #302 terminal integration and candidate freeze/full test/exhaustive audit/batch repair remain outstanding; this phase did not wait on whole CI or run full qualification.
- ACR/SRE: ACR-1/2/3 and ACR/SRE-4 convergence; SRE-1 native/platform lifecycle acceptance; SRE-3 ordinary lifecycle integration remain open/partial.
- CLI simplification, Remote Service UX live/server/Agent/macOS/offline-timeout acceptance, and CLI-DISC-001..008 actual role/user reconciliation remain open.
- Structural roadmap: A1–A15, N-002/N-003/N-006, 244 behavioral proof rows (formal closure only S4), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5 and applicable real-user acceptance remain open/partial per the ledger.
- Frozen candidate `5e562292...`, PR #338/#331/#332, other worktrees, deployments and shared hosts remain untouched. No full audit/test, E2E, merge, Ready, release or production action.
