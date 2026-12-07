# Structural hardening product-wide — Phase 171

## ACR-2: remove obsolete CLI Master rewrites from contract generation

- Source commit: `c7467eb3bf3fa5f2b457ce81772ac674cfd814ba`, pushed to the existing PR #339 branch.
- RED: the strengthened generic-reference regression failed because the CLI-only generator still contained three compatibility substitutions for the retired `CLI/AI Master` label.
- Change: removed only those dead rewrites. The generator consumes the current canonical Full User E2E, which no longer contains the retired label.
- GREEN on exact source `c7467eb3bf3fa5f2b457ce81772ac674cfd814ba`: `python3 tests/test-v24-doc-consistency.py` PASS 12/12; `python3 tools/generate_cli_only_e2e_contract.py --check` PASS with 116 original / 102 CLI / 14 AI-MCP exclusion IDs; `python3 tests/test-cli-only-e2e-document-parity.py` PASS 10/10; `git diff --check` PASS. Generated output was unchanged.
- No product artifact refresh, exhaustive audit or Full User E2E was performed during DEV.

## Exact residual IDs

- ACR-1 external public-doc review; ACR-2 remaining runtime/caller convergence; ACR-3 actual applicable user outcomes; ACR/SRE-4 integration; SRE-1 native concurrent lifecycle race/Windows/macOS parity/interruption acceptance; and SRE-3 integration remain open.
- CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 independent audit; N-002/N-003/N-006; F-014/F-012; all 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, release-artifact refresh, live E2E, production/shared-host action, merge, Ready, deployment or release was performed.
