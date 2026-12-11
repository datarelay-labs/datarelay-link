# Structural hardening product-wide — Phase 124

## ConfigurationBundle menu actions

- **RED:** `FrpctlMenuBehaviour.test_configuration_menu_explains_bundle_review_apply_and_export` failed because Test, Diff, Apply and Export were bare menu labels.
- **Root cause:** the shared Agent Configuration navigation tree omitted descriptions for its four Bundle operations.
- **Fix:** menu descriptions distinguish read-only validation from apply, explain diff against current Agent configuration, identify review/apply, and describe Bundle export.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_configuration_menu_explains_bundle_review_apply_and_export` PASS 1/1; `git diff --check` PASS.
- **Implementation:** `1913234e` (`Describe Agent ConfigurationBundle menu actions`), pushed to PR #339.
- **Exact-head CI:** no CI result has yet been verified for this commit.

## Exact residual IDs

CLI-DISC-001..008 remain open for full role-appropriate command/stage inventory, help/Tab/menu/parser/document reconciliation, actual Server/Agent user journeys, complete defect collection, and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked. No user-gate PASS is claimed.

**Next action:** continue CLI-DISC through a source-backed root/selector/help/Tab gap, then reselect independent unfinished P0 and structural implementation.
