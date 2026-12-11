# Structural hardening product-wide — Phase 130

## Role-specific public command inventory

- The catalog has 117 command entries. `commands_help(role)` is the actual public reference generator; it filters by role and omits hidden entries.
- Added `PublicCommandInventory.test_help_commands_matches_role_and_hidden_catalog_inventory`, which compares each command's rendered usage line against Server/Agent role and hidden metadata.
- Registered the inventory case in Fast PR and the affected public-surface scenario. The orphan-suite regression requires it to remain registered.
- **GREEN:** three focused navigation/inventory cases PASS 3/3; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `d342e283` (`Verify role-specific public command inventory`), pushed to PR #339.
- **Exact-head CI:** combined status and pull-request workflow lookup returned no checks/runs for `d342e283`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed-version full command/stage inventory, root/resource/selector/tail/value Tab behavior, help/REPL/parser/docs semantics, state-safety, Direct Server/Agent novice journeys, complete defect collection and exact-candidate acceptance. Current evidence covers catalog-generated help inventory and navigation routes only. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, and final frozen-candidate qualification remain open as tracked.

**Next action:** continue CLI-DISC root/resource/selector and Tab-stage reconciliation, then revisit independent unfinished P0 and structural implementation.
