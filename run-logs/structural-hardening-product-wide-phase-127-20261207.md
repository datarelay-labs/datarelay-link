# Structural hardening product-wide — Phase 127

## Server lifecycle and recovery child menus

- **RED:** `FrpctlMenuBehaviour.test_server_lifecycle_and_recovery_child_menus_describe_every_action` failed for host groups, enrollments, Server settings, backup, updates, diagnostics, revisions and certificates because actionable entries had no descriptions.
- **Root cause:** the Server child navigation trees exposed consequential lifecycle/recovery paths as labels without purpose or scope.
- **Fix:** menu entries now describe group membership/deletion checks; enrollment issue/revoke/cleanup; public/bootstrap hostname settings; consistent backup and restore validation; verified product/engine updates; diagnostics/support collection; read-only revision comparison; rollback; and certificate status/prerequisites/issue/import/renew operations.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_server_lifecycle_and_recovery_child_menus_describe_every_action` PASS 1/1; `git diff --check` PASS.
- **Implementation:** `e6129a60` (`Describe Server lifecycle and recovery menus`), pushed to PR #339.
- **Exact-head CI:** GitHub pull-request workflow lookup for `e6129a60` returned no runs at capture. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for full Server/Agent command and stage inventory, leaf-level help/Tab/menu/parser/document reconciliation, role-appropriate actual user journeys, full finding collection and same-candidate acceptance. Remaining Server submenu inventory and all leaf/stage coverage remain open. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked.

**Next action:** continue the remaining CLI-DISC Server submenu/leaf discovery work, then revisit independent unfinished P0 and structural implementation.
