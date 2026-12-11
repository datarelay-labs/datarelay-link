# Structural hardening product-wide — Phase 110

## SRE-3 regression suite alignment with the retired combined-role surface

The exact-head lint workflow for `4fc9f614b8d2e90482331756efeed181f578af41` failed in `tests/test-cli-reconciliation-role-parser-regression.py` (job `146281945098`) on three assertions. The failures expected the removed `both` role to retain `test remote-access`, Server-only `system status`, and combined diagnostics completions. `SRE-2`/dual-role recovery is excluded by owner scope; supported behavior is the Server or Agent role, and dispatch rejects conflicting identity before command execution.

Updated the regression to assert the supported Server and Agent roles only. No product command, role classifier, permission, or dispatch behavior changed.

RED evidence: GitHub lint/Fast PR run `47712734604` on exact source HEAD `4fc9f614b8d2e90482331756efeed181f578af41`; three failures in the role-parser regression (`test_agent_system_help_recommends_usable_status`, `test_current_remote_access_test_stays_supported`, and subtest `test_diagnostics_completion_matches_role_ownership` for role `both`).

GREEN evidence:

- `python3 tests/test-cli-reconciliation-role-parser-regression.py` — PASS 12/12 (279.297s).
- `python3 tests/test-cli-navigation-consistency.py` — PASS 48/48 (98.563s), the previously unrun post-fix check.
- `git diff --check` — PASS.

The role-parser suite is registered in both `tests/run-fast-pr.sh` and `tests/run-all.sh`. The earlier exact-head navigation check is a focused SRE-3 receipt; neither suite constitutes full product qualification.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15 final candidate dispositions; N-002/N-003/N-006; F-014/F-012 final exact-candidate review; 244 behavioral proof rows (only S4 formally closed); MHJ-0..5 applicable acceptance; HSI-0..4 remaining owner-app acceptance; PKG-0..5 remaining acceptance; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 mixed-scenario convergence and actual eligible user lanes; ACR/SRE-4; SRE-1 native/Windows/concurrency acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

Exact-head CI for `4fc9f614` remains mixed: lint failed as described above, macOS and Engineering System succeeded, Windows was in progress at lookup, and P0 artifact synchronization was skipped by policy. This phase does not claim aggregate CI PASS or full qualification.
