# Structural hardening product-wide — Phase 123

## Agent Autostart menu effects

- **RED:** `FrpctlMenuBehaviour.test_autostart_menu_explains_next_boot_effect_without_stopping_runtime` failed because the Autostart submenu showed bare Show/Enable/Disable labels.
- **Root cause:** the shared Agent navigation tree omitted descriptions for all three existing Autostart commands.
- **Fix:** menu descriptions now state that enable/disable affect automatic startup after the next boot and that disabling leaves the current runtime running.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_autostart_menu_explains_next_boot_effect_without_stopping_runtime` PASS 1/1; `git diff --check` PASS.
- **Implementation:** `108cd793` (`Clarify Agent autostart menu effects`), pushed to PR #339.

## Exact residual IDs

CLI-DISC-001..008 remain open for full role-appropriate command/stage inventory, help/Tab/menu/parser/document reconciliation, actual Server/Agent user journeys, complete defect collection, and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked. No CI result is claimed for this commit at report creation.

**Next action:** continue CLI-DISC through a source-backed root/selector/help/Tab gap, then reselect independent unfinished P0 and structural implementation.
