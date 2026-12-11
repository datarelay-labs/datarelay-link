# Structural hardening product-wide — Phase 160

## ACR-2 generated CLI-only authority terminology

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `87c8200291550d9cd3b0951d9355f8b8571a0e2e`, pushed to the existing PR #339 branch and verified as its exact head.

### RED / GREEN

- RED: `E2EProcedureGuard.test_full_user_and_cli_only_contracts_use_generic_cli_authority` failed because generated `docs/CLI_ONLY_E2E_SCENARIOS.md` called the authority “private CLI Master”.
- GREEN: updated `tools/generate_cli_only_e2e_contract.py` to emit “CLI Reference”, regenerated the derived CLI-only contract, and strengthened the guard against the retired label.
- `python3 tests/test-e2e-owner-preflight-procedure.py` — PASS 22/22.
- `python3 tests/test-v24-doc-consistency.py` — PASS 11/11.
- `python3 tools/generate_cli_only_e2e_contract.py --check` — PASS; 116 canonical IDs, 102 direct CLI IDs, 14 AI/MCP exclusions.
- `python3 tests/test-cli-only-e2e-document-parity.py` — PASS 10/10.
- Focused stale-label scan and `git diff --check` — PASS.
- Exact-HEAD GitHub workflow/check-run lookup at capture returned empty arrays. No CI PASS is claimed.

## Exact residuals

- ACR-2 remains open beyond these terminology/caller slices; retain all behavior and continue the remaining active caller inventory.
- ACR-1 external public-doc/image review and ACR-3 actual Full User E2E/applicable AI-MCP evidence remain open.
- ACR/SRE-4 integrated acceptance remains open.
- SRE-1 native role-conflict/no-mutation, cross-process install race, interruption boundaries, and Windows Agent parity remain open.
- SRE-3 integrated single-role CLI/lifecycle acceptance remains open.
- A1–A15, N-002/N-003/N-006, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and all 244 behavioral proof rows except S4 formal closure remain open or partial as tracked.
- UX-02/03/06 final user acceptance, Remote Service UX, CLI-DISC-001..008 live journeys/native macOS, and final full candidate verification remain open.
- P0 implementation is complete; candidate freeze and final verification remain open.
- Excluded by owner scope: Docker, Web UI, UAG, SRE-2/Dual-role Legacy Recovery.

No full suite, exhaustive audit, artifact refresh, E2E, host/service/configuration action, merge, Ready, or release was performed in this development phase.
