# Structural hardening product-wide — Phase 104

Source implementation commits: `43819659e989b0329c539237401c7dd121ca5fbc`, `5a423949556019babd803f65596cec366ba0b2c6`
Evidence/report commit: pending

## ACR-3 A-016 and Lane H convergence

Aligned the canonical Full User E2E A-016 mapping with retained AI Identity/Access and Native MCP behavior while removing product-specific AI one-shot, AI configuration adviser, and Export→AI→Reapply scenarios. A-016 now names direct Bundle export/edit/test/diff/apply/reapply. Lane H is direct ConfigurationBundle work. The CLI-only generator explicitly converts A-016 into its direct-only profile and strips AI/MCP-only mapping rows there; the canonical Full User E2E retains applicable AI/MCP acceptance.

RED/GREEN evidence:

- RED: A-016 regression failed against prior text containing `AI one-shot` and `Export -> AI -> Reapply`.
- GREEN: `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 9/9.
- `python3 tests/test-cli-only-e2e-contract.py` — PASS 13/13.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `git diff --check` — PASS.
- Commits `43819659` and `5a423949` are pushed to the existing PR #339 branch. PR workflow lookup for `5a423949` returned no runs at capture; no CI PASS is claimed.

## Exact residual IDs

- ACR-1 external documentation feedback/image review and any publication remain open.
- ACR-2 remaining runtime/help references and validator/caller migration remain open; retain applicable distinct Direct and AI/MCP evidence.
- ACR-3 FCS/release gate schemas and remaining generated evidence fields are not yet converged; all applicable real AI/MCP/user lanes and Full User E2E remain NOT_RUN.
- ACR/SRE-4 integrated documentation/runtime/artifact reconciliation remains open.
- P0 #302 performance/structural acceptance, A1–A15 independent terminal dispositions, N-002/N-003/N-006 and current-candidate retro replay remain open.
- SRE-1 native Windows/install activation/interrupted-state/concurrent native installation acceptance remains open; SRE-3 integrated candidate qualification remains open.
- MHJ-0..5 remote/native Agent, external client, disconnect/restart, and applicable PTY/ConPTY acceptance remains open/partial.
- HSI-0..4 product-app origin/cookie/redirect/refresh and forwarded-client-IP acceptance remains open/partial; H-1/H-2/H-5 real browser acceptance and shared-443 nginx stream testing remain NOT_RUN where prerequisites are absent.
- PKG-0..5 exhaustive package callsite and full Windows/macOS Agent install/update/rollback acceptance remains open/partial; official/stable publication remains unauthorized and NOT_RUN.
- UX-02/03/06, Remote Service CLI UX, CLI-DISC-001..008 remain open.
- The 244 baseline behavioral rows remain at their existing dispositions; only S4 is formally closed. Full non-Docker run-all, retirement 12/12, restore 17/17, single frozen candidate, exhaustive audit, and all final same-HEAD gates remain deferred.
