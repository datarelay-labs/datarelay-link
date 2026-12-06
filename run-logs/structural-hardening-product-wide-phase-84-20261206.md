# Structural hardening product-wide — Phase 84 (2026-12-06)

## A3 structural analyzer: broad exception success reporting

| Requirement | Domain | Disposition | Invariant | RED → GREEN evidence | Source/evidence | Residual |
|---|---|---|---|---|---|---|
| A3 / S6 analyzer coverage | Structural ratchet and exception handling | FIXED (narrow rule extension; no product exception was removed) | A broad exception handler that logs a warning/error and then returns literal `True` is reported by S6; fail-closed predicates that return `True` without an affirmative failure warning are not treated as success reports | RED: `python3 -I tests/test-structure-lint.py StructureLintRules.test_s6_broad_handler_must_not_report_success_after_failure` failed because the old scanner returned no S6 finding. GREEN: the focused class passes 13 tests, including the warning-then-success negative and fail-closed-true clean cases. `python3 tools/structure_lint.py --check` PASS (S1–S7 zero); `python3 -I tests/test-structure-lint.py` PASS 15/15; `python3 -I tests/test-structure-lint-rules-v2.py` PASS 16/16. Existing rules-v2 cases verify non-first `status` assignment and SQL `COMMIT` detection. | Analyzer version 6; baseline adoption exposed four candidates, reviewed in `ControlPlane._legacy_unmigrated` (2), `legacy_restrictive_unmigrated`, and `frp_ctl_repl._looks_secret`. Each returns `True` to preserve a restrictive/fail-closed decision; none logs a warning/error that claims a failed operation succeeded. Narrow regression preserves these semantics. The four reviewed false-positive entries were pruned after the behavior-specific test; no product code, allowlist, waiver, or closure rule changed. | S6 remains open under the behavioral proof contract; no formal rule closure is claimed. A1–A15 terminal review, N-003/N-006, all 244 behavioral rows, MHJ/HSI/PKG acceptance and final exact-head gate remain open. |

### Residual IDs after Phase 84

- A3/S6: targeted analyzer blind spot fixed and regression-tested; formal structural closure remains only S4.
- A1–A2, A4–A15: retain Phase 78 focused evidence but remain subject to final exact-head independent re-audit and N-003/N-006 disposition.
- All 244 baseline behavioral rows remain individually tracked; only the existing S4 formal closure stands. No row is closed by this analyzer change.
- MHJ-0..5, HSI-0..4, PKG-0..5, F-014/F-012, P-1/P-4, retro replay, retirement/restore/package checks and final exact-head qualification remain as recorded in Phase 83.
- No E2E, external UI, native Apple Silicon, Docker distro, production, shared host, merge, release, permission or stable-publication action was performed in this phase.
