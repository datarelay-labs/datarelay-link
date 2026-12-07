# Structural hardening product-wide — Phase 164

## Discover optional Agent hostname editing

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `62332d91a4a3745faabf4711eba98241e9c287df`.
- The common new Remote Service path remains four answers. Its Review screen now states that the public hostname is optional and can be set through Edit. This keeps the optional field discoverable after removing its routine prompt.

### RED / GREEN

- RED: strengthened the existing common-path test to require optional-field guidance; it failed because Review only showed `Public Hostname: -`.
- GREEN: `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 15/15 and `python3 tests/test-v24-managed-remote-service-wizard.py` PASS 9/9. `git diff --check` PASS.

## Exact residual IDs

- Remote Service UX remains open for live Server/Agent LAN SSH, offline/timeout, negotiated `hostname_v1`, native platforms, and Full User E2E acceptance.
- CLI-DISC-001..008 remain open for installed live inventory, native macOS/libedit, full novice workflows, and frozen-candidate acceptance; this closes only the Agent Wizard optional-field discovery subcase of CLI-DISC-002.
- ACR/SRE-4, ACR-1/2/3 residual convergence, SRE-1 native/Windows/race acceptance, SRE-3 integration, P0 final artifact closure, A1–A15, N-002/N-003/N-006, F-014/F-012 exact-candidate review, all 244 baseline behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and final full-test/exhaustive-audit/batch-fix/reverification remain open in the ledger.
- Excluded: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

No live host, full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, deployment, or production change was performed.
