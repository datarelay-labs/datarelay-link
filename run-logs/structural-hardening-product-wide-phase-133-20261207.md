# Structural hardening product-wide — Phase 133

## Tail-field and enum Tab stages

- Added a deterministic matrix over all non-hidden commands with `tail_fields`, checking each declared field and every enumerated value for each allowed role.
- Representative isolated selector fixtures supply preceding positional arguments. The matrix checks 35 field stages and all enum choices.
- Registered in Fast PR and the affected public-surface scenario; the orphan-suite test requires it.
- **GREEN:** focused navigation/inventory set PASS 6/6; `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `.engineering/tests.yaml` parses; `git diff --check` PASS.
- **Implementation:** `746a0a02` (`Verify CLI tail field and enum Tab stages`), pushed to PR #339.
- **Exact-head CI:** combined status lookup returned no checks for `746a0a02907a0204f902d29124d017a959845da6`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for filesystem path/quoting and whitespace behavior, dynamic inventory freshness, duplicate/ambiguous-prefix behavior, `?`/nested help/menu/wizard/parser/document consistency, no-dispatch/no-mutation/security acceptance, actual Server/Agent novice journeys, full defect collection and exact-candidate acceptance. Current matrices cover command path tokens, representative positional selectors, declared tail fields/enums, catalog help visibility and menu routes only. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate qualification remain open as tracked.

**Next action:** continue path/quoting, ambiguous-prefix and live inventory tests with isolated sources, then revisit independent unfinished P0 and structural work.
