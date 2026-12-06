# Structural hardening product-wide — Phase 109

## ACR-3 Full User scenario-ledger verifier schema convergence

The final-gate verifier still required generic `AI_REQUIRED`/`AI_RESULT` columns after the canonical Full User E2E contract had migrated to `RETAINED_AI_MCP_REQUIRED`/`RETAINED_AI_MCP_RESULT`. This meant the current contract could not pass its own machine validator and preserved ambiguous AI scope in the release gate.

Updated `scripts/check-pre-release-exhaustive-gates.py` to validate and enforce the canonical retained-AI/MCP columns. Updated fixture headers and fail-closed mutation coverage, and added a regression proving the old generic column names are rejected. Direct-only O-013/O-014 and applicable retained AI/MCP requirements remain enforced.

RED evidence: `python3 tests/test-pre-release-exhaustive-gates.py` failed 18/56 after the canonical contract migration, including missing-column errors for `AI_REQUIRED,AI_RESULT` and downstream false-empty scenario results.

GREEN evidence:

- `python3 tests/test-pre-release-exhaustive-gates.py` — PASS 57/57.
- `git diff --check` — PASS.

This is machine-contract evidence only; no Full User E2E, FCS persona, actual retained AI/MCP user lane, or release qualification is claimed.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15; N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral proof rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 remaining mixed-scenario FCS/release schema convergence and actual eligible Direct/AI/MCP lanes; ACR/SRE-4; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded by owner scope.

Next development action: continue the next unfinished P0/A1–A15/ACR/SRE item in roadmap order with focused regression only; do not wait on current exact-head CI before advancing independent DEV work.
