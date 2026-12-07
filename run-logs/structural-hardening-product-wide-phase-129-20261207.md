# Structural hardening product-wide — Phase 129

## Fast PR and public-surface registration

- **RED:** after making `test-orphan-suite-coverage.sh` require menu completeness and command/workflow route integrity in Fast PR, it failed: `test-cli-navigation-consistency.py` was not registered.
- **Fix:** Fast PR now runs the two focused navigation contract cases; the public-surface scenario invokes the same cases; the orphan-suite meta-test asserts the file and both test methods remain registered.
- **GREEN:** focused cases PASS 2/2; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `636b9de3` (`Run menu coverage in public surface gates`), pushed to PR #339.
- **Exact-head CI:** pull-request workflow lookup for `636b9de3` returned no runs. No CI PASS is claimed; full Fast PR was not run during DEV.

## Exact residual IDs

The canonical menu-description slice and its focused CI registration are implemented. CLI-DISC-001..008 remain open for full Server/Agent command and discovery-stage inventory, root/resource/selector/tail/value Tab behavior, help/REPL/parser/docs parity, state-safety acceptance, direct novice journeys on Server and Agent, complete defect collection, and same-candidate acceptance. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5, final frozen-candidate qualification, and applicable user lanes remain open as tracked.

**Next action:** continue the remaining CLI-DISC selector/help/Tab matrix, then revisit independent unfinished P0 and structural implementation.
