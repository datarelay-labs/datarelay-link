# Structural hardening product-wide — Phase 103

Source implementation commit: `121a2fca6a53210236f5879ce8c99ec808f4ec91`
Evidence/report commit: pending

## ACR-3 Full User E2E contract alignment

Removed obsolete AI configuration adviser and Export→AI→Reapply instructions from the canonical Full User E2E UC-10 and historical request checklist. UC-10 now describes direct operator editing and ConfigurationBundle validation, diff, atomic apply, idempotent reapply, and recovery. The CLI-only derived contract was regenerated from the canonical source. Existing AI Identity, AI Access, MCP-client, OAuth, and applicable AI/MCP mirror requirements remain explicit.

RED/GREEN evidence:

- RED: `python3 tests/test-cli-only-e2e-document-parity.py CLIDerivationContractTest.test_configuration_workflow_does_not_require_ai_configuration_adviser` failed against the prior source.
- GREEN: same focused regression — PASS.
- `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 8/8.
- `python3 tests/test-cli-only-e2e-contract.py` — PASS 13/13.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `git diff --check` — PASS.

Source commit `121a2fca` is pushed to the existing PR #339 branch. GitHub workflow lookup for pull_request and push events returned no runs at capture. No overall CI result is claimed; continue independent DEV work without waiting.

## Exact residual IDs

- ACR-1: external public documentation feedback/image review and publication remain open; no external docs were edited or published.
- ACR-2: remaining runtime/help references and validator/caller migration remain open; shared Direct/AI role evidence requirements are retained where applicable.
- ACR-3: remaining Full User E2E/FCS/release gate and generated evidence schema convergence remain open; O-013/O-014 user execution remains NOT_RUN.
- ACR/SRE-4 integration remains open.
- SRE-1: native Windows parity/acceptance, interrupted/legacy marker coverage, and native concurrent-install/no-mutation acceptance remain open. SRE-3 full integrated candidate qualification remains open.
- P0 #302 remaining performance/structural acceptance, A1–A15 independent terminal review, N-002/N-003/N-006, and final retro replay remain open.
- MHJ-0..5 remote/native agent, external client, disconnect/restart, and applicable PTY/ConPTY acceptance remain open/partial.
- HSI-0..4 owner-app origin/cookie/redirect/refresh and forwarded-client-IP acceptance remain open/partial. H-1/H-2/H-5 browser cases remain NOT_RUN where no real owner app/client receipt exists; shared-443 nginx stream test remains NOT_RUN when the isolated stream module is unavailable.
- PKG-0..5 Windows/macOS full Agent install/update/rollback and exhaustive package-path reconciliation remain open/partial; stable/official publication remains unauthorized and NOT_RUN.
- UX-02/03/06, Remote Service CLI UX, and CLI-DISC-001..008 remain open.
- The 244 behavioral rows retain their existing per-row states; only S4 is formally closed. Full non-Docker run-all, retirement 12/12, restore 17/17, exact candidate freeze, full audit, and final same-HEAD gates remain deferred to the integrated freeze.
