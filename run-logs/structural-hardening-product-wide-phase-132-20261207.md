# Structural hardening product-wide — Phase 132

## Role-aware positional selector discovery

- Added a deterministic catalog/grammar matrix for positional argument stages across visible commands and each allowed Server/Agent role.
- Representative isolated inventories cover dynamic selector sources; metadata-provided enums are checked directly; selectors without enumerated completion are checked for grammar acceptance. Filesystem `path` arguments are explicitly outside this matrix.
- Registered the test in Fast PR and the affected public-surface scenario; the orphan-suite meta-test requires it.
- **GREEN:** focused navigation/inventory set PASS 5/5; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `2cf620af` (`Check role-aware positional selector discovery`), pushed to PR #339.
- **Exact-head CI:** combined status lookup returned no checks. No CI or live user acceptance is claimed. Fixture evidence is unit-level only.

## Exact residual IDs

CLI-DISC-001..008 remain open for live inventory freshness, new/existing/ambiguous/duplicate prefix behavior, empty and populated catalogs, complete tail-field/enum/value stages, file-path completion and quoting, help/?/menu/wizard/error/document/one-shot/REPL parity, no-mutation/security checks, actual novice Server/Agent journeys, complete defect collection and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate qualification remain open as tracked.

**Next action:** inspect and cover tail-field/enum/value Tab stages and their no-mutation PTY behavior, then revisit independent unfinished P0 and structural work.
