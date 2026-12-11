# Structural hardening product-wide — Phase 131

## Role-aware Tab reachability for command paths

- Enumerated the 117-command catalog by visible role and path-token stage.
- Added `PublicCommandInventory.test_every_public_command_path_token_is_reachable_by_tab_for_its_role`; it checks all **293** preceding-stage candidates across Server and Agent and excludes hidden commands.
- Registered the focused matrix in Fast PR and the affected public-surface scenario; the orphan-suite meta-test requires it.
- **GREEN:** focused navigation/inventory set PASS 4/4; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `20617803` (`Guard Tab reachability for public command paths`), pushed to PR #339.
- **Exact-head CI:** combined status lookup returned no checks for `20617803`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for positional selector/new-name/current-inventory/prefix behavior, tail-field and enum/value stages, quote/path handling, full help/?/menu/wizard/parser/document consistency, state-safety, actual Server/Agent novice journeys, complete defect collection and same-candidate acceptance. The 293 checks cover only canonical command-path tokens. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate qualification remain open as tracked.

**Next action:** test and reconcile positional selector/new-name Tab behavior across the public catalog, then revisit independent unfinished P0 and structural work.
