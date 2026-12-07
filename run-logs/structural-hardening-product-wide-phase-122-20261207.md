# Structural hardening product-wide — Phase 122

## Agent lifecycle and System menu guidance

- **RED:** `FrpctlMenuBehaviour.test_agent_and_system_menus_explain_lifecycle_and_diagnostic_actions` failed because rendered Agent and System menus showed bare lifecycle and diagnostic labels without explanations.
- **Root cause:** the shared navigation tree had blank descriptions for existing Agent lifecycle and System actions. The renderer correctly prints descriptions when present.
- **Fix:** added concise descriptions for Agent status, pause/resume/restart impact, autostart, Remote Service synchronization, and System status/info/diagnostics/support/version/update/uninstall. Pause/restart text discloses possible active-connection interruption; command behavior is unchanged.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_agent_and_system_menus_explain_lifecycle_and_diagnostic_actions` PASS 1/1; `git diff --check` PASS.
- **Implementation:** `8562fcf9` (`Explain Agent lifecycle menu actions`), pushed to PR #339.
- **Exact-head CI:** PR and push workflow lookups for `8562fcf9` returned no runs at capture. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for full role-appropriate command/stage inventory, help/Tab/menu/parser/document reconciliation, actual Server/Agent user journeys, complete defect collection, and same-candidate acceptance. The current change covers only Agent/System menu descriptions. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain as listed in the tracked ledger. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

**Next action:** continue CLI-DISC stage/surface coverage with a focused reproducible gap, then revisit independent unfinished P0 and structural work.
