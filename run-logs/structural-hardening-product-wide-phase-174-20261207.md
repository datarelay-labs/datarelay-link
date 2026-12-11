# Structural hardening product-wide — Phase 174

## SRE-1: concurrent Server/Agent installer serialization

- Worktree/branch: assigned product-wide worktree, `feat/structural-hardening-product-wide-20261204`.
- Added a concurrent disposable fixture to `tests/test-single-role-preflight.sh`. The Server passes its initial role check, owns the shared temporary lock, and pauses at the first post-lock preparation boundary. The real Agent installer attempts the same lock while the host root is still uninstalled. The final assertion snapshots every path (not only files) so an empty-directory mutation also fails the regression.
- GREEN: `bash tests/test-single-role-preflight.sh` PASS, including `CONCURRENT_SERVER_AGENT_INSTALL_NO_MUTATION=PASS` and `SINGLE_ROLE_PREFLIGHT=PASS`. Agent lock contention is explicit and the shared fixture root remains byte-for-byte unchanged.
- Registered the suite in `tests/run-all.sh`; it was previously registered only in Fast PR. `./tests/test-orphan-suite-coverage.sh` PASS (442 top-level + 68 Windows candidates). `bash -n tests/test-single-role-preflight.sh` and `git diff --check` PASS.
- Source/test commits: `01a7ec3c97dac5803fd608ed33c028596da62bd9` and assertion hardening `b544e2fdda5579248d0358ef24428e5280bf74e4`.
- All test state and lock paths are under a temporary directory. The Server's preparation function is replaced only in the fixture process to provide a bounded race barrier, then aborts before product installation effects.

## Exact residual IDs

SRE-1 remains open for native simultaneous install race evidence on supported platforms, Windows/macOS parity, interrupted-operation cases, and complete integrated acceptance. SRE-3 integration; P0 terminal candidate freeze/verification; ACR-1/2/3 and ACR/SRE-4; CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 and N-002/N-003/N-006; F-014/F-012; all 244 behavioral proof rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open or partial as recorded in the ledger. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

No full regression, exhaustive audit, artifact refresh, shared-host action, merge, Ready, release, or deployment was performed.
