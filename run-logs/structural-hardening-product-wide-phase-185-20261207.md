# Structural hardening product-wide — Phase 185

## Add portable shared host-role locking to the macOS Agent lifecycle

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Base HEAD: `68307faaf8f639553dfadfafa4524843f8527247`
- Source/test commit: `0c254a760d5e93bc990c080ef5fe4f933174dd7e`
- Scope: SRE-1 macOS Agent install/upgrade serialization. No deployment or host service/config action.

### RED → root cause → GREEN

- **RED:** Ran the Darwin-mode disposable installer fixture against the unchanged `68307faa` source archive. It exited on the expected missing allocator URL, while the configured `role.lock.dir` was absent (`baseline_exit=1 baseline_lock_dir_exists=no`). The installer had excluded Darwin from the shared host-role lock branch.
- **Root cause:** `install-client.sh` used `flock` only on non-Darwin systems and skipped host-role serialization entirely for macOS. The default lock path also hard-coded `/run`, which is not the native macOS runtime path.
- **GREEN:** Added Darwin-specific `/var/run/drlink-host-role-install.lock` selection and an atomic mode-0700 directory lock with mode-0600 owner PID, fail-closed handling for existing/unsafe locks, and cleanup limited to the acquiring process. The Agent install wrapper holds the lock across its child installer process; the Agent upgrade path holds and releases the same portable lock around the apply operation. Linux retains the existing `flock` behavior.
- **Focused receipts:** `bash -n install-client.sh lib/frp-common.sh tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS; `bash tests/test-single-role-preflight.sh` PASS with `DARWIN_AGENT_PORTABLE_SHARED_ROLE_LOCK=PASS`, `SERVER_AGENT_ENTRY_SHARED_LOCK_NO_MUTATION=PASS`, `CONCURRENT_SERVER_AGENT_INSTALL_NO_MUTATION=PASS`, `INTERRUPTED_SERVER_LOCK_RECOVERY_NO_MUTATION=PASS`, `SERVER_AGENT_UNINSTALL_SHARED_LOCK_NO_MUTATION=PASS`, `SERVER_RESTORE_PORTABLE_LOCK=PASS`, and final `SINGLE_ROLE_PREFLIGHT=PASS`. The Darwin-mode installer fixture reached its expected missing-allocator precondition and released its lock. The upgrade fixture injected a controlled apply return code and verified lock release.

These are disposable Linux-hosted Darwin-mode fixtures. Native macOS lifecycle acceptance remains NOT_RUN; this batch does not claim native macOS or full SRE-1 closure.

### Residual IDs

- SRE-1 remains PARTIAL: native macOS and Windows lifecycle acceptance, real supported-platform install/update/restore races, additional interruption windows, and integrated acceptance remain open.
- SRE-3 ordinary single-role upgrade/backup/restore/reinstall preservation remains open.
- P0 implementation is complete; candidate freeze, artifact refresh, full tests, exhaustive audit, and final same-HEAD qualification remain deferred to the owner’s integrated method.
- ACR/SRE-4, ACR-1 external docs/image review, ACR-3 actual user evidence, CLI simplification, Remote Service UX, CLI-DISC-001..008, A1–A15, N-002/N-003/N-006, 244 behavioral proof rows, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and applicable real-user acceptance remain open or partial.

No full suite, full CI wait, artifact regeneration, E2E, shared host, merge, Ready, release, or production action was performed.
