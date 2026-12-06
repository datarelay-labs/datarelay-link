# Structural hardening product-wide — Phase 111

## ACR-3 final-gate verifier: remove obsolete blanket AI-mirror counter

The canonical Full User E2E contract now records `RETAINED_AI_MCP_REQUIRED` per scenario and requires retained evidence only where the product behavior exercises AI Identity/Access, OAuth, or Native MCP. The pre-release verifier had already migrated its TSV schema and validated each required scenario, but still required the legacy aggregate `use_cases_without_ai_mirror=0`. That obsolete field made a report carrying the canonical schema fail for a counter no longer defined by the current contract.

Removed the legacy aggregate counter from `FULL_ZERO_FIELDS`. The validator still requires valid per-scenario retained-AI/MCP dispositions, requires PASS when the scenario flag is YES, validates A-016 traceability, and preserves direct-only O-013/O-014 handling.

RED evidence: added `EvidenceInputIntegrityTests.test_full_report_does_not_require_retired_blanket_ai_mirror_counter`; before the source fix, it failed with `FULL_USER_E2E_PASS1: use_cases_without_ai_mirror must be 0` when that retired field was absent.

GREEN evidence on source commit `f5df25da8b7da9912ecbf607152101ec244f69a6`:

- `python3 tests/test-pre-release-exhaustive-gates.py` — PASS 58/58 (3.428s), including the new no-legacy-counter regression and existing required-scenario/trace checks.
- `python3 -m py_compile scripts/check-pre-release-exhaustive-gates.py tests/test-pre-release-exhaustive-gates.py` — PASS.
- `git diff --check` — PASS.

No user E2E evidence or release qualification is claimed. Development remains under the focused-test method; no full test/audit, artifact regeneration, or merge was performed.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15 final candidate dispositions; N-002/N-003/N-006; F-014/F-012 final exact-candidate review; 244 behavioral proof rows (only S4 formally closed); MHJ-0..5 applicable acceptance; HSI-0..4 remaining owner-app acceptance; PKG-0..5 remaining acceptance; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 remaining mixed-scenario convergence and actual eligible user lanes; ACR/SRE-4; SRE-1 native/Windows/concurrency acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

Exact-head GitHub workflows for `f5df25da` will be recorded after push; no CI result is claimed here.
