# Structural hardening product-wide — Phase 105

Source implementation commit: `f3b99db359a031bc11cc15eef27bb450c0f5f892`
Evidence/report commit: pending

## ACR-3 A-016 evidence schema

Changed A-016 from a blanket AI-assisted record for every public CLI command to a Direct record for each applicable command plus retained AI/MCP evidence only where a scenario exercises AI Identity, AI Access, OAuth, or Native MCP. Non-applicable scenarios carry an explicit reason. Ordinary CLI/Bundle workflows no longer require an external configuration adviser or mirror. The CLI-only generated projection removes the retained AI/MCP evidence field and keeps Direct-only semantics; canonical actual AI/MCP acceptance remains in the Full User E2E.

RED/GREEN evidence:

- RED: the new A-016 schema assertions failed against the prior contract.
- GREEN: `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 9/9.
- `python3 tests/test-cli-only-e2e-contract.py` — PASS 13/13.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`).
- `git diff --check` — PASS.
- Commit `f3b99db3` is pushed to PR #339. GitHub pull_request workflow lookup returned no runs at capture; no CI pass is claimed.

## Exact residual IDs

- ACR-1 external docs feedback/image review remains open; external docs not changed or published.
- ACR-2 AI-only runtime/help caller migration remains open; shared Native MCP/AI Access behavior and retained role evidence must remain.
- ACR-3: FCS/release verifier and remaining generated-evidence schema convergence remain open; mixed-scenario adviser/mirror substeps are not fully reconciled; actual Full User E2E and AI/MCP persona lanes remain NOT_RUN.
- ACR/SRE-4 integration remains open.
- P0 #302 performance/structural terminal acceptance and independent A1–A15 disposition remain open; N-002/N-003/N-006 and final retro replay remain open.
- SRE-1 native Windows/service activation/interrupted-state/concurrent-install acceptance remains open; SRE-3 integrated qualification remains open.
- MHJ-0..5 remote/native Agent, external client, disconnect/restart, and applicable PTY/ConPTY acceptance remains open/partial.
- HSI-0..4 app origin/cookie/redirect/refresh and forwarded-client-IP acceptance remains open/partial; H-1/H-2/H-5 actual browser and shared-443 stream qualification remain NOT_RUN where prerequisites are absent.
- PKG-0..5 exhaustive package paths and full Windows/macOS Agent install/update/rollback remain open/partial; stable/official publication remains unauthorized and NOT_RUN.
- UX-02/03/06, Remote Service CLI UX, CLI-DISC-001..008 remain open.
- All 244 behavioral rows retain their recorded dispositions; only S4 is formally closed. Full non-Docker run-all, retirement 12/12, restore 17/17, exact candidate freeze, full audit, and final same-HEAD gates remain deferred.
