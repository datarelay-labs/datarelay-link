# Product-wide structural hardening — Phase 17

## Scope and starting state

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`.
- Starting HEAD: `198d3511b1aca7030ee21c43bd6f1fd26ea42b55`, clean and synced with origin.
- Owner priority: complete HSI acceptance first; then PKG-R2, remaining MHJ, A1–A15 re-audit and final gate. Frozen candidate `5e562292` / PR #338 and PRs #331/#332 were not touched.

## HSI database validation batch

- RED: added `HsiServiceHostnames.test_control_and_reserved_hostnames_are_rejected_before_database_write`; before the fix, four subcases accepted `CONTROL.EXAMPLE.COM.`, `localhost`, `api.localhost`, and `api.internal`. The first accepted value changed the service-row count from 0 to 1.
- Root cause: hostname normalization validated DNS syntax only, and `set_published_service` compared only other service rows. A hostname colliding with server control endpoints could persist and fail later when frontend config was rendered.
- GREEN: commit `67e34c1b` validates reserved/internal DNS suffixes in the common hostname normalizer and compares normalized submitted hostnames with server public/control, bootstrap and MCP TLS hostnames inside the authoritative setter before row writes. Existing service hostname uniqueness and DB unique index remain intact.
- `python3 tests/test-hsi-service-hostnames.py HsiServiceHostnames.test_control_and_reserved_hostnames_are_rejected_before_database_write` -> PASS 1/1 after fix.
- `python3 tests/test-hsi-service-hostnames.py` -> PASS 16/16.
- `python3 tools/structure_lint.py --check` -> PASS, S1–S7=0.
- `python3 -m py_compile lib/frp_hostname.py lib/drlink_control_plane.py tests/test-hsi-service-hostnames.py` -> PASS.
- `git diff --check` -> PASS before commit.
- `./scripts/build-release-artifacts.sh` -> PASS; bundles, release manifest, SHA256SUMS, SBOM, and release governance all verified with source stamp `67e34c1bb8308c4a92c68d9bd83bc25f8d2dd8cf`.
- `scripts/verify-sha256sums.sh` -> PASS (965 files).
- `bash tests/test-change-closure-artifacts.sh` was attempted and stopped at its detached-worktree setup: `fatal: could not create directory of '/home/aella/datarelay-link-dev/.git/worktrees/repo': Read-only file system`. No retry through another route; this closure test is NOT_RUN for this candidate.

## Residual IDs

- HSI-0 remains PARTIAL: generic browser cookie collision is proven; actual Remote Service app-route session behavior is not.
- HSI-1 remains PARTIAL: opt-in exact-SNI passthrough exists; backend Host/SNI enforcement, comprehensive negative live nginx stream cases and product acceptance remain.
- HSI-2 remains PARTIAL: set-time normalized duplicate/reserved/control-host rejection now has RED/GREEN evidence. Restore/rollback value acceptance and cross-platform lifecycle evidence remain.
- HSI-3 remains OPEN: required same-Chromium-profile two-service application login/refresh/logout and independent cookie acceptance remain.
- HSI-4 remains OPEN: full exact-HEAD required CI and independent audit remain.
- F-012 Linux/Windows/macOS IDNA differential and repeat-sync evidence remains OPEN.
- PKG-0..5, MHJ-0..5 residuals, A1–A15 independent re-audit, N-002/N-003 and the 244 behavioral-closure contract remain open as recorded in the ledger.

## Next action

Continue HSI in owner order: F-012 canonical server-value comparison and repeat-sync tests, then PROXY protocol compatibility/default review, idle timeout review, isolated live nginx stream test, and Chromium application-session test. No final gate is claimed.
