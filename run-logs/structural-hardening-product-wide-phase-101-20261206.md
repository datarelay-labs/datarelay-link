# Structural hardening product-wide — Phase 101

Source implementation commit: `8e3cc73b3b15526e1231a3c1aa2d78244ef706c7`
Evidence/report commit: pending

## ACR-3 direct O-013/O-014 contract migration

Converted O-013 from an AI-generated one-resource command workflow to direct discovery and use of the public CLI. Its contract covers new Resource creation, partial edit preservation, incomplete/malformed input rejection without state mutation, `show`/`test`, real service traffic, and read-only discovery behavior. Converted O-014 from AI-generated/export-to-adviser Bundle steps to direct operator preparation and ConfigurationBundle test/diff/apply. It retains reapply `NO CHANGE`, independent Bundle B revalidation, invalid-final-resource atomicity, separate Agent/Server operations, and real traffic.

Both stable IDs remain in the canonical 116-ID Full User E2E. The CLI-only projection now includes them: 102 direct IDs and 14 AI/MCP-only exclusions. Its criteria catalog grows from 321 to 332 groups. The generator, inventory, delta triage, generated document, criteria, documentation index, blocker audit, procedure, role protocol, AGENTS.md, and regressions were updated together. Actual retained AI Identity, AI Access, OAuth, MCP-client and other applicable AI/MCP acceptance remains in the Full User E2E. The direct CLI-only derivative also now removes U-003's AI Access-only expiry substep; the canonical Full User E2E retains it.

Baseline RED reproduction at `b1bc3026129a2a0a7a6c753d1986f99cc36f9de0`: O-013 text required “AI generates one canonical drlink command”; O-014 required “AI-generated Bundle”; both IDs were explicitly excluded from the CLI-only inventory. GREEN focused evidence on the content committed at `8e3cc73b`:

- `python3 tests/test-cli-only-e2e-contract.py` — PASS 13/13.
- `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 7/7.
- `python3 tests/test_cli_only_e2e_generated_contract.py` — PASS 5/5.
- `python3 tests/test-zero-touch-doc-contract.py` — PASS 10/10.
- `python3 tests/test-e2e-owner-preflight-procedure.py` — PASS 29/29.
- `bash tests/test-release-docs.sh` — PASS.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `git diff --check` — PASS.

An initial procedure-suite run exposed two outdated first-adviser assertions after the approved direct-workflow migration and a disposable fixture that attempted to write under the sandbox's read-only `$HOME`. The test now asserts the applicable direct/AI-MCP contract, and its temporary inventory uses the writable repository temp root. The final full procedure suite passed; no sandbox permissions were changed. Exact-HEAD GitHub checks were not yet created at the first lookup (`pull_request=[]`, `push=[]`); check later without waiting during DEV. No user-lane O-013/O-014 execution was performed, so that acceptance remains NOT_RUN.

## Phase residuals

- ACR-3 is PARTIAL. Remaining direct-to-contract alignment, other obsolete adviser/mirror fields and references, FCS/release gate convergence, and retained actual AI/MCP role evidence are open. The two converted O IDs are not a Full User E2E PASS.
- ACR-1 external documentation feedback and image review remain open. ACR-2 runtime/tooling retirement and ACR/SRE-4 integration remain open.
- SRE-1 remains PARTIAL: native Windows role preflight/acceptance, service activation, interrupted/legacy marker coverage, and full native dual-role no-mutation evidence remain open. SRE-3's focused Linux/CLI/lifecycle changes are implemented; full candidate qualification remains deferred.
- P0 #302 remainder, A1–A15, N-002/N-003/N-006, UX-02/03/06, Remote Service CLI UX, and CLI-DISC-001..008 remain open.
- MHJ-0..5, HSI-0..4, and PKG-0..5 retain their existing open acceptance. Native user E2E and exact candidate acceptance remain NOT_RUN where no receipt exists.
- The original 244 behavioral rows remain OPEN/PARTIAL except existing formal S4 closure. Full test/exhaustive audit, artifact refresh, one-candidate freeze, final same-HEAD gates, merge, Ready and release were not performed under the integrated DEV method.
