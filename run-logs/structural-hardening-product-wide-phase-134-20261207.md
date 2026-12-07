# Structural hardening product-wide — Phase 134

## Quoted path parsing

- Added deterministic parser coverage for quoted paths containing spaces in ConfigurationBundle test/apply and Server backup commands.
- Added an unmatched-quote case that must raise `ParseError` before command dispatch.
- Registered in Fast PR and the affected public-surface scenario; the orphan-suite meta-test requires the case.
- **GREEN:** focused navigation/inventory set PASS 7/7; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `44ffeee2` (`Guard quoted path parsing in public CLI`), pushed to PR #339.
- **Exact-head CI:** combined status lookup returned no checks. No CI PASS is claimed. The test uses parser-only fixtures and does not claim filesystem, PTY, or user E2E acceptance.

## Exact residual IDs

CLI-DISC-001..008 remain open for file/path Tab behavior, live inventory freshness, duplicate/ambiguous prefixes, full help/?/menu/wizard/error/parser/docs semantics, no-dispatch/no-mutation and role/security checks, actual novice Server/Agent journeys, complete defect collection and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, and final frozen-candidate qualification remain open as tracked.

**Next action:** continue filesystem-path and quoting behavior at the actual REPL completion seam, then revisit independent unfinished P0 and structural work.
