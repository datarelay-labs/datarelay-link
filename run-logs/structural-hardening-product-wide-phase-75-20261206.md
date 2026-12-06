# Structural hardening product-wide — Phase 75 (2026-12-06)

## PKG-0e / PKG-4 qualified FRP updater package origin

- Owner-authorized branch/PR: `feat/structural-hardening-product-wide-20261204`, PR #339. Frozen candidate/PR #338 was not touched.
- Before the fix, the new regression prepared the exact qualified Server artifact but `tools/frp-update` attempted its public release download path and failed; RED reproduced on the pre-change implementation.
- Source commit: `222edb9428a8de54950b86d0c19eca916204c679` (`Use qualified artifacts for FRP updates`), pushed to the existing PR #339 branch.
- Server updater now stages the qualified installed artifact and validates the release-pinned SHA256. If absent, it fails closed and does not make a curl request unless `FRP_UPDATE_ALLOW_GITHUB_FALLBACK=1` is explicitly set for that invocation. Agent updater uses the existing paired Server HTTPS artifact origin and the paired SHA256SUMS metadata; its integration path still needs a dedicated test.
- GREEN receipts against the exact source content at `222edb9428a8de54950b86d0c19eca916204c679`: `bash -n tools/frp-update tests/test-frp-update.sh`; `bash tests/test-frp-update.sh` PASS (including `SERVER_FRP_UPDATE_USES_QUALIFIED_LOCAL_PACKAGE` and `SERVER_FRP_UPDATE_FAILS_CLOSED_WITHOUT_QUALIFIED_PACKAGE`, plus the complete existing updater suite); `bash tests/test-release-docs.sh` PASS; `git diff --check` PASS.
- `bash scripts/build-release-artifacts.sh` PASS after the source commit: 1025-file SHA256SUMS, seven artifact hashes, SBOM/provenance/source identity and release governance all PASS, source/ref `222edb9428a8de54950b86d0c19eca916204c679`.
- An initial `bash tests/test-change-closure-artifacts.sh` from the uncommitted generated-artifact tree reported `FAIL DERIVED_BUNDLE_STALE: regenerate bundles during implementation`; artifact closure must be re-run after committing the generated artifacts. This failure is not represented as PASS.
- Exact-head PR CI and TEST-only R2 run for `222edb94` are pending capture. Stable/official publication remains NOT_RUN.

## Exact residual IDs after Phase 75

- PKG-0..5 remain PARTIAL/OPEN: add Agent paired-Server updater integration coverage; finish TEST namespace acceptance and full consumer/install/update/rollback qualification; exact-head R2 and CI still pending. No stable pointer/publication is authorized.
- HSI-0..4 remain PARTIAL/OPEN: app-origin/redirect/cookie/auth acceptance, concurrent login/refresh, 3600-second soak and independent review remain open.
- MHJ-0..5 remain OPEN/PARTIAL pending full current-head platform/transport/job qualification and independent review.
- A1–A15 focused checks exist, but N-003/N-006 full independent review, complete A4 binding audit, final retro replay and terminal acceptance remain open.
- N-002 full inventory, all 244 behavioral proof rows/formal closures, P-1/P-4, H-1/H-2/H-5, final same-head non-Docker suite, retirement/restore/package hashes and final gate remain open/partial.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY. No frozen candidate, shared host, production, live config, permission, merge or release was changed.
