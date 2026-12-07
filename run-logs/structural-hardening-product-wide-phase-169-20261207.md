# Structural hardening product-wide — Phase 169

## ACR-2: retire the obsolete AI-specific CLI Master redirect

- Source commit: `8826adda9ced673777c322bb5c6527c287340666`, pushed to the existing PR #339 branch.
- Verified that active documentation, code, and generated-contract callers already use `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`; the old AI-specific path was an unreferenced three-line redirect.
- RED: added `DocConsistencyV24.test_retired_ai_specific_cli_master_path_is_absent`; it failed while the retired file existed.
- Change: removed only `docs/DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md`; added the guard so the retired path cannot return. The generic CLI Master and all retained AI/MCP product behavior remain.
- GREEN: `python3 tests/test-v24-doc-consistency.py` PASS 12/12; `bash tests/test-release-docs.sh` PASS (`RELEASE_DOCS_TEST=PASS`); `python3 tools/generate_cli_only_e2e_contract.py --check` PASS (116 original IDs / 102 CLI IDs / 14 AI-MCP exclusions); focused Full User/CLI-only generic-authority guard PASS 1/1; active path reference scan and `git diff --check` PASS.
- Derived checksum/SBOM refresh is deferred until integrated freeze, per execution method. Exact-source CI for `8826adda` is pending; no CI PASS claimed.

## Exact residual IDs

- ACR-1 external public-doc review and ACR-2 remaining runtime/caller convergence remain open; ACR-3 actual applicable user outcomes and ACR/SRE-4 integration remain open.
- SRE-1 native concurrent lifecycle race, Windows/macOS parity, interrupted-operation boundaries and full acceptance remain open. SRE-3 integration remains open.
- CLI simplification, Remote Service UX, CLI-DISC-001..008, A1–A15 independent audit, N-002/N-003/N-006, F-014/F-012, all 244 behavioral rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5 and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, release-artifact refresh, live E2E, production/shared-host action, merge, Ready, deployment or release was performed.
