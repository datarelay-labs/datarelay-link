# Structural hardening product-wide — Phase 125

## Server access policy menu scope

- **RED:** `FrpctlMenuBehaviour.test_server_access_menus_distinguish_rule_edits_from_global_enforcement` failed for Remote Access, Internet Access and AI Access because the menus did not describe Rule-local versus global scope.
- **Root cause:** menu entries exposed the enable/disable and Rule editor commands without the scope distinctions already present in canonical help.
- **Fix:** the three Server menus now label Rule listing and create/edit separately from global enforcement. Remote Access states that disabling enforcement means ALLOW ALL; Internet Access states that it means DENY ALL. AI Access text states global scope and that changing enforcement does not edit a Rule, without asserting an undocumented result.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_server_access_menus_distinguish_rule_edits_from_global_enforcement` PASS 1/1; `git diff --check` PASS.
- **Implementation:** `5ea80468` (`Explain Server access policy menu scopes`), pushed to PR #339.

## Exact residual IDs

CLI-DISC-001..008 remain open for full role-appropriate command/stage inventory, help/Tab/menu/parser/document reconciliation, actual Server/Agent user journeys, complete defect collection, and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked. No policy mutation, live user-gate PASS, or CI PASS is claimed.

**Next action:** continue CLI-DISC stage/surface coverage with a focused public gap, then revisit independent unfinished P0 and structural work.
