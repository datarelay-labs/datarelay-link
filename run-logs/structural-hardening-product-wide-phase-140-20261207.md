# Structural hardening product-wide — Phase 140

## Role-aware question help for positional arguments

- Added a matrix over all non-hidden catalog commands and allowed Server/Agent roles, reaching each positional argument stage with representative valid prior selectors. It verifies that static choices are listed, dynamic Managed Host choices are shown from the fixture, and other dynamic/path arguments retain useful syntax guidance.
- **Registration RED/GREEN:** the orphan-suite guard requires the new case in Fast PR. Focused verification: `python3 tests/test-cli-navigation-consistency.py PublicCommandInventory.test_question_help_exposes_every_positional_argument_stage` PASS (78 positional argument stages); `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parse PASS; `git diff --check` PASS.
- No product implementation change was needed. This proves catalog-driven `?` help has a non-empty, role-appropriate contract at the tested argument stages; it does not establish installed inventory freshness or novice workflow success.
- **Source/test commit:** `418b0971` (`Cover question help positional argument stages`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for dynamic/live inventory and selector lifecycle beyond current isolated cases, complete help/Tab/parser/menu/document parity, filesystem path behavior, real Server/Agent novice workflows, native macOS/libedit, and final candidate defect collection/acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate verification remain open as tracked.

**Next action:** reselect the next owner-ordered runnable slice, including independent unfinished structural/P0 work; continue CLI-DISC coverage after that without starting full candidate qualification before freeze.
