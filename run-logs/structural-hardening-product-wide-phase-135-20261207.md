# Structural hardening product-wide — Phase 135

## Quoted path at the real REPL completion seam

- Added a real PTY case to the existing CLI completion regression for `test configuration "Bundle Drafts/current bundle.json"`.
- **RED/behavior check:** the isolated stub records only after Enter; the test fails if Tab dispatches early, changes the quoted buffer, or if the stub receives split path arguments.
- **GREEN:** `bash tests/test-frpctl-pty-completion.sh` PASS on GNU Readline, including `PTY_QUOTED_PATH_TAB_PRESERVES_SINGLE_OPERAND=PASS` and the full `FRPCTL_PTY_COMPLETION_TEST=PASS` marker.
- **Implementation:** `f5db3873` (`Test quoted path completion in the real REPL`), pushed to PR #339.
- The test uses an isolated stub and does not access a filesystem path, mutate product state, or claim human E2E.
- **Exact-head CI:** combined status lookup returned no checks. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed role-specific command inventory, live selector freshness/ambiguity, complete parser/help/?/menu/docs parity, filesystem-path existence and path-option behavior, real Server/Agent novice journeys, complete defect collection and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate qualification remain open as tracked.

**Next action:** continue selector prefix and help-stage reconciliation, then revisit independent unfinished P0 and structural implementation.
