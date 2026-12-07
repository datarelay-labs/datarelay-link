# Structural hardening product-wide — Phase 137

## Role-aware `?` help path inventory

- Added a matrix over every non-hidden catalog command, each allowed Server/Agent role, and all public command-path prefixes: 293 prefix/role stages. It checks that `?` returns non-empty help, exposes every allowed next command token, and lists static first-argument choices according to the role-specific completion contract (including Agent-only diagnostic scope).
- **Registration RED/GREEN:** `tests/test-orphan-suite-coverage.sh` initially failed because the new case was absent from Fast PR. Registered the focused case in `tests/run-fast-pr.sh`, the public-surface affected scenario in `.engineering/tests.yaml`, and the orphan-suite guard. After registration: `python3 tests/test-cli-navigation-consistency.py PublicCommandInventory.test_question_help_exposes_every_public_path_and_role_argument_choice` PASS (293 stages); `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parse PASS; `git diff --check` PASS.
- No product implementation change was needed; existing `?` help exposes the covered public path/choice inventory. This is static role-aware evidence, not installed CLI, live inventory freshness, or user E2E.
- **Source/test commit:** `3552e771` (`Cover public question help path inventory`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed inventory freshness, complete help/Tab/parser/menu/document semantics beyond the enumerated path/choice stages, dynamic selectors and filesystem paths, actual Server/Agent novice journeys, native macOS/libedit evidence, and frozen-candidate defect collection/acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and the final frozen-candidate verification loop remain open as tracked.

**Next action:** continue the owner-ordered CLI-DISC inventory/reconciliation work, then revisit independent unfinished P0 and structural items; do not begin full-candidate qualification before freeze.
