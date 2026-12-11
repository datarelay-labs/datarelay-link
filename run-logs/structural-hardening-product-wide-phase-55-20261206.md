# Structural hardening — Phase 55

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source commit:** `296c939c177b4b22839bd18b67b013f111c67a60`

## N-002 sample: effective-status snapshot permission failure

Review of `server/frp-egress-gateway.py::_write_effective_config` found that failure to apply mode `0600` was silently ignored. The snapshot contains runtime status and paths but no credentials. Continuing traffic is therefore the intentional behavior, while silently implying the least-privilege mode succeeded is not.

### RED

Added `EgressPolicyTests.test_effective_snapshot_chmod_failure_is_reported_without_secrets` with an injected `PermissionError`. Before the fix, `python3 tests/test-egress-control.py EgressPolicyTests.test_effective_snapshot_chmod_failure_is_reported_without_secrets` failed: the snapshot was written, but stderr had no permission-failure diagnostic.

### Root fix and bounded exception disposition

The `chmod` exception now emits only its exception type and a concise diagnostic. The gateway continues serving traffic because this is a non-secret status snapshot, but operators can observe that its intended mode was not applied. No snapshot contents or secrets are logged, and no permission or access boundary is changed. This is a narrow disposition for this one reviewed handler, not closure of the full N-002 inventory.

### GREEN evidence

- Focused injected regression: PASS 1/1.
- `python3 tests/test-egress-control.py`: PASS 111/111 in 94.293s using isolated loopback fixtures. The runner emitted fixture socket `ResourceWarning`s but had no failed tests.
- `python3 -m py_compile server/frp-egress-gateway.py tests/test-egress-control.py`: PASS.
- `bash tests/test-orphan-suite-coverage.sh`: PASS (438 top-level + 68 Windows candidates).
- `python3 tools/structure_lint.py --check`: PASS S1–S7=0.
- `git diff --check`: PASS.
- `bash scripts/build-release-artifacts.sh`: PASS on source commit `296c939c177b4b22839bd18b67b013f111c67a60`; bundle generation, 1005-file SHA256SUMS, seven release artifact hashes, SBOM/provenance and release governance all passed.
- The first `bash tests/test-change-closure-artifacts.sh` attempt stopped before assertions because its temporary `git worktree add` targeted shared metadata under `/home/aella/datarelay-link-dev/.git/worktrees/repo`, which is outside this worktree's writable scope. No external metadata changed. Replaced it with a temporary `git clone --shared` checkout: the clone keeps its own refs/worktree in `/tmp`, reads existing Git objects without copying the multi-gigabyte object store, and does not write shared Git metadata. The first no-hardlinks clone experiment was stopped before checkout after it began copying 4.7 GB; that attempt is not a test result.
- Exact artifact closure at candidate `cf631b998bc672d38749f1bb5577419852426238`: `bash tests/test-change-closure-artifacts.sh` PASS — derived bundle parity, SHA256SUMS parity, release-manifest provenance, release artifact ordering, and `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. Expected warning: the generated artifacts bind to source commit `296c939c`, preceding the docs/artifact closure commit.

### Exact residual IDs

- `N-002` full exception-handler inventory and dispositions remains OPEN; this phase closes only the effective-status snapshot chmod handler. `N-003` independent A1–A15/MHJ re-audit, `N-006` current-head review, and all 244 baseline behavioral proof rows/formal closure remain OPEN/PARTIAL.
- `F-014` remains PARTIAL pending sweeper/consume crash-race coverage, removal-counter crash consistency, production-scale capacity characterization and final independent/exact-head qualification.
- `MHJ-0..5` remain OPEN/PARTIAL for applicable native Windows/macOS/remote Agent, PTY/ConPTY, real transport disconnect/restart and four-client acceptance.
- `HSI-0..4` remain PARTIAL/OPEN for owner-authenticated app cookie/origin/redirect/WebSocket acceptance and final exact-head review.
- `PKG-0..5` remain PARTIAL/OPEN for exhaustive consumer/install/update/rollback acceptance, cross-platform live TEST receipts and package-download dependency disposition. Stable/official publication remains NOT_RUN by owner restriction.
- `P-1/P-4`, `H-1/H-2/H-5`, full final-head non-Docker suite, retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.
- No production, shared installed host, live configuration, permission change, stable publication, merge/release, or frozen-candidate mutation occurred.
