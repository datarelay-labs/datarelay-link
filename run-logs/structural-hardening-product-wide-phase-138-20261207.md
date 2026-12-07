# Structural hardening product-wide — Phase 138

## Same-session completion inventory refresh

- Extended the existing real PTY regression with an isolated dispatcher fixture that returns an updated grammar payload after a successful set command.
- The test starts the REPL with an existing Rule inventory, stages a new Rule in the fixture payload, dispatches a harmless stubbed `set ai-access trigger`, then verifies the same live PTY completes `refreshed` to `refreshed-rule` without a second dispatch.
- **Focused verification:** `bash tests/test-frpctl-pty-completion.sh` PASS on GNU Readline, including `PTY_MUTATION_REFRESHES_COMPLETION_INVENTORY=PASS` and final `FRPCTL_PTY_COMPLETION_TEST=PASS`; `git diff --check` PASS before commit.
- The REPL already refreshes completion inventory after successful mutations; this regression proves the dynamic update boundary in an isolated fixture. No live Server, product state, or human E2E is involved. This does not prove failed mutation behavior, every resource category, or installed cross-platform behavior.
- **Source/test commit:** `fd38ca69` (`Test same-session completion inventory refresh`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for complete dynamic inventory coverage across resource categories and failure paths, installed inventory freshness, help/Tab/parser/menu/document parity beyond covered stages, filesystem path behavior, actual Server/Agent novice journeys, native macOS/libedit, and frozen-candidate defect collection/acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate verification remain open as tracked.

**Next action:** continue dynamic selector coverage for the other existing catalog-backed resource families, then revisit the independent owner-ordered roadmap work. No full-candidate qualification before freeze.
