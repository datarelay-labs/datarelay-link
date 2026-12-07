# Structural hardening product-wide — Phase 170

## SRE-3: align the Server-upgrade comment with single-role behavior

- Source commit: `acdd0932ec4328b6c7b5a0e27ad23a772385527d`, pushed to the existing PR #339 branch.
- RED: `ReleaseRecoveryDualRoleAuditDocsClosure.test_server_upgrade_has_no_dual_role_client_migration_claim` failed on prior source `8826adda`; `lib/frp-server-upgrade.sh` claimed a “dual-role legacy frpc” would be preserved and that a client-unit cleanup remained, although no such path exists in the implementation.
- Change: state the actual behavior—retire legacy Server units only after replacement health; Agent lifecycle belongs to its separate installer. No lifecycle code or data behavior changed.
- GREEN on exact source `acdd0932ec4328b6c7b5a0e27ad23a772385527d`: focused regression PASS 1/1; `bash -n lib/frp-server-upgrade.sh` PASS; `git diff --check` PASS.
- This closes an inaccurate claim only. It is not evidence of native upgrade behavior.

## Exact residual IDs

- SRE-3 role dispatch and lifecycle integration remains open. SRE-1 native simultaneous installation race, Windows/macOS parity, interrupted-operation boundaries and full acceptance remain open.
- ACR-1 external public-doc review; ACR-2 runtime/caller convergence; ACR-3 real applicable user outcomes; ACR/SRE-4; CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 independent audit; N-002/N-003/N-006; F-014/F-012; all 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, release-artifact refresh, live E2E, production/shared-host action, merge, Ready, deployment or release was performed.
