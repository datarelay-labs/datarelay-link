# Structural hardening product-wide — Phase 161

## Remote Service Wizard optional-hostname validation

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source commit: `2352bed0e602fc6f705d4a3c744602bfb1d3e3e2`; focused compatibility regression commit: `427e163650441d4001479b54c2d0e2bfb54c2a93`.
- The ordinary new-service path no longer asks for an optional public hostname. The existing Review → Edit path exposes that field, applies the shared hostname validation before Review, and displays/stores the canonical IDNA form. No command, menu or resource was added.

### RED / GREEN

- RED on prior HEAD `73ef909bac82f6bce6ca5a2fed22db315df944d3`: `bad/name` reached Apply and raised `ControlPlaneError`; the four-answer common-path regression also failed because the Wizard demanded an extra hostname answer.
- GREEN: `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 15/15, including malformed-input retry, shared IDNA normalization, unchanged common-path prompt count, and preservation of an unchanged legacy `localhost` value on edit.
- `python3 tests/test-v24-managed-remote-service-wizard.py` PASS 8/8.
- `python3 tests/test-hsi-service-hostnames.py` PASS 24/24.
- `git diff --check` PASS.
- No live host, deployment, config, production, permission/auth, or user-gate action was performed.

## Exact residual IDs

- Remote Service UX remains open for live Server/Agent LAN SSH, offline/timeout, native platform, and full user acceptance; other CLI-DISC-001..008 live inventory/user/native-macOS acceptance remains open.
- UX-02/03/06 implementation exists; canonical Surface Reconciliation and Full User E2E remain NOT_RUN for the future frozen candidate.
- ACR-1/2/3 residual convergence, ACR/SRE-4, SRE-1 native/Windows/race acceptance, SRE-3 integration, P0 #302 terminal acceptance, A1–A15, N-002/N-003/N-006, F-014/F-012 exact-candidate review, all 244 baseline behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and final candidate full-test/exhaustive-audit/batch-fix/reverification remain open as tracked in the ledger.
- Excluded: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

No artifact refresh, full suite, exhaustive audit, E2E, merge, Ready, release, deployment, or production change was performed.
