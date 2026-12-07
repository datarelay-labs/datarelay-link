# Structural hardening product-wide — Phase 168

## SRE-1: shared role lock at both installer entry paths

- Branch/worktree: `feat/structural-hardening-product-wide-20261204` in the assigned product-wide worktree.
- Source commit: `4cf37ae0d31c33bd9ec4fc6192f0a4dd6f897a3d`; pushed to the existing PR #339 branch.
- RED: applied the new regression to a disposable archive of prior source `fc0cdaf8`. The Server entry path ignored the held lock, reached Server preparation, and failed later for missing public IP (`FAIL server installer did not report shared lock contention`; expected exit 1).
- Fix: an explicit `DRLINK_HOST_ROLE_LOCK_FILE` enables the actual shared `flock` path in Server and Agent test roots. Default sequential fixtures continue to avoid host locks. The held lock and all install roots were under a temporary directory.
- GREEN at exact source `4cf37ae0d31c33bd9ec4fc6192f0a4dd6f897a3d`: `bash tests/test-single-role-preflight.sh` PASS, including `SERVER_AGENT_ENTRY_SHARED_LOCK_NO_MUTATION=PASS`, both installation-order opposite-role refusals, Server restore/shared lock cases, portable stale-lock fail-closed and `SINGLE_ROLE_PREFLIGHT=PASS`. `bash -n install-server.sh install-client.sh tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS.
- The test establishes lock contention behavior only. A simultaneous native Server/Agent installation race and Windows/macOS acceptance remain open.

## P0 evidence/product-artifact separation confirmation

- Existing implementation is in `e7594dca` and `73b7f2d9`: `run-logs/` is excluded from `SHA256SUMS`, release-manifest artifact entries and SBOM inventory; `scripts/generate-evidence-manifest.py` separately binds evidence to a candidate SHA and emits a digest.
- `bash tests/test-release-artifact-ordering.sh` exercised on the clean source tree at `fc0cdaf8` with a temporary development marker so its terminal clean-tree artifact convergence check was explicitly skipped. The regression passed evidence exclusion, evidence digest change, candidate binding, SBOM exclusion, manifest path rejection and product-file tamper detection. Result: `RELEASE_ARTIFACT_ORDERING=PASS`; `RELEASE_CHAIN_CONVERGES=NOT_RUN` in this DEV phase (artifact refresh is deferred until integrated freeze).
- `scripts/generate-evidence-manifest.py --candidate-sha fc0cdaf8f41bb27b1e6f543ed569c30407391a6b --output run-logs/.phase-evidence-manifest.json` succeeded with evidence digest `9715cc8fb8afeb2b689c8b0d2fe17f9cfb904f53893d53c600f60ecc48128807`; the temporary manifest was removed. This confirms the candidate-bound evidence path without changing tracked state.
- Exact-source R2 TEST workflow `47780504806` later completed SUCCESS on source `4cf37ae0d31c33bd9ec4fc6192f0a4dd6f897a3d`: manifest/build, pre/post secret scans, TEST namespace upload, official HTTPS download/size/SHA verification, isolated Linux Server install, stable sentinel absence, and Windows/macOS platform package downloads/verifications all passed. Receipt artifacts: Linux digest `7b09e41e8657e2d1a1cf649c686067fa6fbd0284ccbe76b7e653a9a8fdcd989b`; Windows `a90f5c5967219e0c0715d3f6c71a020f038b3fc9ee9bd6fdec8cf59c9aacfe6d`; macOS `9bba818b93073ea425de34eda010147ac20a279547d5c1a4a095f446479845c7`. These are TEST namespace receipts; stable publication remains outside scope.

## Exact residual IDs

- SRE-1 remains open for actual concurrent native install race coverage, Windows/macOS parity, interrupted-operation boundaries and full single-role lifecycle acceptance.
- SRE-3 and ACR/SRE-4 integration remain open.
- P0 evidence separation implementation is present; integrated freeze artifact convergence and negative product-integrity qualification remain part of final candidate verification.
- ACR-1 external public-doc review; ACR-2 runtime/caller convergence; ACR-3 real applicable user lanes; CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 independent audit; N-002/N-003/N-006; F-014/F-012; all 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, release-artifact refresh, live E2E, production/shared-host action, merge, Ready, deployment or release was performed.
