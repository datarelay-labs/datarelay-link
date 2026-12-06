# Structural hardening product-wide — Phase 82 (2026-12-06)

## Zero-touch fixture repair, complete-run receipt, and HSI idle timeout

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Root cause: the full non-Docker run on `897dd8af21c28ffe3470870367dda819bd80be70` failed in `tests/test-zero-touch-bootstrap.sh`, not the pending-enrollment test. The live allocator/client zero-touch fixture symlinked protected enrollment, bootstrap and registry paths. Product code correctly refused them with `NotADirectoryError`.
- Fix: test-only change in `5186fc895332a92f4e48d683bf1c70456f5fdb7a` configures the allocator to share real temporary enrollment/bootstrap/registry paths with the test's live CLI tree. No product security check or allowlist changed.
- GREEN: `tests/test-zero-touch-bootstrap.sh` and `tests/test-pending-enroll-recovery.sh` both passed in focused adjacent execution and in the complete run. The latter retains exact replay, one-time ticket use, cleanup, secret separation, malformed response, and manual-code supersession coverage.
- Full-run command at exact source `5186fc895332a92f4e48d683bf1c70456f5fdb7a`: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash tests/run-all.sh`. It completed scheduled suites and reached `RELEASE_CHAIN_CONVERGES`; terminal exit code 1 due solely to `SHA256SUMS stale on a clean tree`. This is NOT a full-suite PASS. Scheduled checks included installer/update/rollback/uninstall, CLI, allocator, MCP/OAuth, access/egress, transaction, server/client bundle, nginx frontend, structural and release regressions. Some cases explicitly skipped platform/native requirements; external MCP UI, Apple Silicon runtime and Docker distro matrix remain NOT_RUN.
- HSI-4 actual loopback soak at the same source used isolated nginx stream TLS SNI `svc-a.test`: 3600s idle timeout; stream remained open at 3590.001s and closed at 3600.065s. Result JSON reported `PASS`; process exit code 0. No host nginx service/config was touched. Receipt: `/tmp/hsi-idle-soak-5186fc895332/result.json`.
- CI at `5186fc89`: Engineering System PR run `47620100151` SUCCESS; Windows `47620099814` SUCCESS; macOS `47620099729` SUCCESS; P0 derived sync `47620099874` SKIPPED by policy. Fast PR/lint `47620099738` FAILED at stale `SHA256SUMS`. `pull_request_target` `47620098165` is `BLOCKED_PLATFORM_POLICY` (`startup_failure`) with no workflow bypass.
- Artifact refresh at `5186fc89` initially passed `scripts/build-release-artifacts.sh` (`SHA256SUMS=PASS`, `SBOM=PASS`, `RELEASE_ARTIFACTS=PASS`), but the first `tests/test-change-closure-artifacts.sh` correctly failed `SHA256SUMS_STALE`: the newly added Phase 82 report was untracked during bundle enumeration. `DERIVED_BUNDLE_PARITY` passed. Rebuilding after committing all evidence and rerunning artifact closure is the next action; no stale checksum is waived.
- After the report was tracked, the artifact-only commit `bd9e7f1460fbbed3ff051ad8f8953912e7ef335c` passed `tests/test-change-closure-artifacts.sh`: `DERIVED_BUNDLE_PARITY`, `SHA256SUMS_PARITY`, `RELEASE_MANIFEST_PROVENANCE`, `RELEASE_ARTIFACT_ORDERING`, `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. The expected source-head-in-bundle versus artifact-only HEAD warning was emitted; integrity still passed. The tracked ledger is being updated with this receipt and must be included in another final artifact rebuild/closure.

## Exact residual IDs

- N-002 full inventory; N-003/N-006; all 244 behavioral closure rows; formal structural closure beyond S4; A1–A15 complete proof contract.
- MHJ-0..5 remaining native Windows/macOS, remote Agent, PTY/ConPTY, external MCP and disconnect/restart acceptance.
- HSI-0..4 owner-authenticated app-origin/cookie/redirect/refresh and forwarded-client-IP acceptance; H-1/H-2/H-5 app-specific acceptance. HSI-4 soak currently proves behavior at `5186fc89`; later final HEAD needs same-head proof.
- PKG-0..5 cross-platform install/upgrade/rollback and exact-head acceptance. TEST namespace only; stable/official publication not authorized.
- F-014 crash/recovery/capacity; final F-012 audit; P-1/P-4 cross-platform install/rollback; full retro replay; retirement 12/12; restore 17/17; package hash parity.
- Refresh artifacts, run artifact closure, fix stale checksum evidence through the normal build, push, verify exact-head CI and TEST R2, then obtain a full-run terminal PASS on a settled exact candidate. External MCP UI, Apple Silicon, Docker distro matrix remain NOT_RUN. No final-gate file yet.

No frozen candidate, other worktree, lab host, production service, credential/permission, live config, stable R2, merge or release was touched.
