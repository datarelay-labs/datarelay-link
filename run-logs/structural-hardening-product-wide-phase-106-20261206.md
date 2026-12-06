# Structural hardening product-wide — Phase 106

Source commits: `286e03db` (`fix: preserve direct-only bundle acceptance in verifier`), `aaf76973` (`feat: validate full e2e command traceability`), and `ef36941c` (explicit A-006 AI/MCP regression fixture).
The ledger and phase report are recorded separately from product-artifact digests; source commits above bind the implementation and focused receipts.

## ACR-3 verifier convergence

The Full User E2E evidence validator now enforces the already-canonical direct-only disposition for O-013 and O-014: each row must use `AI_REQUIRED=NO`. The fixture separately retains A-006 as `AI_REQUIRED=YES` with a passing AI/MCP result, so this change does not suppress applicable AI/MCP acceptance.

RED/GREEN:

- RED: `python3 tests/test-pre-release-exhaustive-gates.py` failed the new O-013 regression because the old validator accepted `AI_REQUIRED=YES`.
- GREEN: `python3 tests/test-pre-release-exhaustive-gates.py` — PASS 52/52.
- `git diff --check` — PASS.
- No Full User E2E, release gate, full CI, or actual persona lane was run or claimed.

## A-016 evidence schema validation

The Full User E2E contract now defines `ledger/cli-command-traceability.tsv`; the exact-HEAD release verifier requires it. Each row is bound to an existing scenario and matching use case and must retain a passing Direct result with evidence. Retained AI/MCP behavior requires PASS plus evidence, while an inapplicable row requires an explicit reason. Scenarios marked `AI_REQUIRED=YES` cannot be waived; O-013/O-014 require Direct-only scenario status and reason-coded A-016 N/A rows.

RED/GREEN:

- RED: deleting the A-016 trace ledger from the focused evidence fixture was accepted by the prior validator.
- GREEN: `python3 tests/test-pre-release-exhaustive-gates.py` — PASS 55/55.
- `python3 -m py_compile scripts/check-pre-release-exhaustive-gates.py` — PASS.
- `git diff --check` — PASS.
- The test fixture also proves actual AI/MCP required scenarios cannot use the N/A disposition.

## Exact residual IDs

- P0 #302 and structural hardening: integrated terminal acceptance, independent A1–A15 dispositions, N-002/N-003/N-006, F-014/F-012 final-candidate confirmation, all 244 behavioral proof rows (S4 alone formally closed), MHJ/HSI/PKG remaining acceptance, and final non-Docker same-HEAD verification remain open.
- ACR-1 external docs feedback/image review remains open.
- ACR-2 caller migration and dual-role legacy validator disposition remain open.
- ACR-3 FCS evidence schema and mixed-scenario evidence-field convergence remain open; actual Full User E2E and retained AI/MCP persona lanes remain NOT_RUN.
- SRE-1 native/Windows/service activation acceptance and SRE-3 integrated qualification remain open; SRE-2 is excluded by owner decision.
- ACR/SRE-4, CLI simplification, UX-02/03/06, Remote Service CLI UX, and CLI-DISC-001..008 remain open.

Next development action: continue ACR-3 FCS/release evidence schema convergence with focused regressions, then return to remaining P0 and SRE work according to the owner-directed order. Development-stage full regression, exhaustive audit, full CI wait, and artifact regeneration remain deferred until the integrated candidate is frozen.
