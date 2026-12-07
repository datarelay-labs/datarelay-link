# Structural hardening product-wide — Phase 187

## Hold the Darwin Agent lock through interrupted installer child exit

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Base HEAD: `a69992a9bf55703bd103413a2996aa1ce216f9fb`
- Source/test commit: `9ab82e719f714e7a4af9fde7b67e1c045fc505d2`
- Scope: SRE-1 macOS Agent interruption cleanup.

### RED → root cause → GREEN

- **RED:** Process-level TERM control against the Phase 185 wrapper at base `a69992a9` returned `baseline_wrapper_alive=no baseline_child_alive=yes baseline_lock_exists=no`. The wrapper's exit trap released the portable lock while its installer child was still alive.
- **Root cause:** The portable wrapper had cleanup on exit but did not forward termination to the child and wait for it before releasing the owner lock.
- **GREEN:** Added `frp_run_with_host_role_directory_lock`, which acquires in the wrapper process, traps termination, terminates and reaps the child, then releases only the wrapper-owned lock. The actual Darwin Agent installer wrapper uses this helper.
- **Focused receipts:** `bash tests/test-single-role-preflight.sh` PASS, including Darwin install/upgrade, child termination before lock release, Server→Agent race, interrupted Server lock recovery, restore/update/uninstall lock parity, and `SINGLE_ROLE_PREFLIGHT=PASS`; `bash -n install-client.sh lib/frp-common.sh tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS.

### Residual IDs

- SRE-1 remains partial for native macOS/Windows acceptance, supported-platform races, remaining interruption windows, and integrated lifecycle qualification.
- SRE-3 ordinary single-role upgrade/backup/restore/reinstall preservation remains open.
- A1–A15 terminal disposition, N-002/N-003/N-006, 244 behavioral rows except S4 formal closure, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, ACR/SRE-4, CLI simplification, Remote Service UX, CLI-DISC-001..008, and final non-Docker candidate qualification remain open/partial.

No native host, shared service, deployment, live config, E2E, full CI wait, merge, Ready, release, or production action occurred.
