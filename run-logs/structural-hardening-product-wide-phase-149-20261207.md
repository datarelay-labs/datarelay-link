# Structural hardening product-wide — Phase 149

## ACR-1 / ACR-3 native-only product deployment scope

- **RED:** The pre-change README described Docker Server deployment as later-release roadmap work, and the canonical Full User E2E contract prohibited LXC/LXD but did not prohibit creating Docker/container hosts as a substitute for native E2E. The CLI-only generated contract inherited only the LXC/LXD limit.
- **Root cause:** Product deployment scope changed to native-only after those documentation and generated-contract statements were written; the E2E scope and test-only container distinction were not propagated.
- **Structural fix:** Updated `AGENTS.md`, English/Korean README, canonical Full User E2E, E2E procedure/method, release validation, and the CLI-only contract generator/source. Regenerated `docs/CLI_ONLY_E2E_SCENARIOS.md`. Container-only distro matrices/security fixtures remain explicitly test-only evidence, and their evidence labels were preserved. Added an owner-scope regression and registered it in Fast PR. No tracked host inventory exists in this checkout; no external/private inventory or test host was changed.
- **GREEN:** `python3 tools/generate_cli_only_e2e_contract.py --check` PASS (`ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14`); `python3 tests/test-e2e-owner-preflight-procedure.py` PASS 20/20; `python3 tests/test-cli-only-e2e-document-parity.py` PASS 10/10; `python3 tests/test-v24-doc-consistency.py` PASS 10/10; `bash tests/test-release-docs.sh` PASS; `bash -n tests/run-fast-pr.sh` and `git diff --check` PASS.
- No E2E host or lab resource was created, used, modified or cleaned. No package checksum, distribution artifact, release manifest or SBOM was regenerated.
- Source/doc/test commit: `a719c8865b1e70b51a300705b615cd64cb19daba`.
- PR #339 head verified at the source SHA. Exact-head combined status returned `statuses=[]`; push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

ACR-1 remains partial for external public-doc repository/image review; those assets are outside this checkout and were not published or changed. ACR-3 local scope/generator convergence is implemented; actual user E2E and retained applicable AI/MCP evidence remain NOT_RUN. ACR-2 and ACR/SRE-4 remain open. SRE-1 remains partial for native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity. SRE-3 remains open for integrated single-role qualification and ordinary lifecycle preservation. CLI simplification, Remote Service CLI UX, CLI-DISC-001..008, P0 #302 terminal acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
