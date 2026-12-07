# Structural hardening product-wide — Phase 139

## Role-aware question help for tail fields and enums

- Added a `?` help matrix for every catalogued tail-field stage, supplying representative selector arguments valid for each Server/Agent role. The regression checks all 35 declared fields and every enumerated value in the resulting context help.
- **Registration RED/GREEN:** the orphan-suite guard was extended to require the new case in Fast PR. Focused verification: `python3 tests/test-cli-navigation-consistency.py PublicCommandInventory.test_question_help_exposes_every_tail_field_and_enum_for_role` PASS (35 field stages plus enum values); `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parse PASS; `git diff --check` PASS.
- No product implementation change was needed; existing context help exposes these fields and values under role-valid selectors. The result is static catalog evidence, not installed CLI or real-user acceptance.
- **Source/test commit:** `bc355d52` (`Cover question help tail fields and enums`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for dynamic inventory and selector behavior beyond the isolated cases, complete help/Tab/parser/menu/document parity, filesystem path behavior, actual Server/Agent novice journeys, native macOS/libedit evidence, and final frozen-candidate defect collection/acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and the final frozen-candidate verification loop remain open as tracked.

**Next action:** continue the owner-ordered CLI-DISC reconciliation and return to independent unfinished P0/structural work after this bounded help slice. No full-candidate qualification before freeze.
