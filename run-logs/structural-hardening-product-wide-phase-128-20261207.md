# Structural hardening product-wide — Phase 128

## Complete navigation action descriptions

- **RED:** new `FrpctlMenuBehaviour.test_every_navigation_action_has_a_purpose_description` found eight navigation trees with blank actionable descriptions: Agent service/update aliases; Server client aliases; network/service/permission object paths; and Server ConfigurationBundle actions.
- **Root cause:** menu guidance had been added only to selected branches; the canonical navigation tree lacked a completeness invariant.
- **Fix:** documented remaining actionable menu rows and added a tree-wide regression requiring descriptions for every command, workflow and submenu. Back/Help/Exit remain exempt.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py` PASS 56/56 in 86.012 seconds; `git diff --check` PASS.
- **Implementation:** `dd3d350d` (`Document every CLI navigation action`), pushed to PR #339.
- **Exact-head CI:** GitHub pull-request workflow lookup for `dd3d350d` returned no runs at capture. No CI PASS is claimed.

## Exact residual IDs

The canonical menu-description sub-slice is complete. CLI-DISC-001..008 remain open for complete Server/Agent public command and discovery-stage inventory; root/resource/selector/tail/value Tab behavior; help/?/nested help/menu/wizard/error/document/one-shot/REPL consistency; state-safety checks; real Server/Agent novice user journeys; full finding accumulation; and exact-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked.

**Next action:** continue the CLI-DISC leaf/selector/help/Tab inventory with a reproduced source-backed gap, then revisit independent unfinished P0 and structural work.
