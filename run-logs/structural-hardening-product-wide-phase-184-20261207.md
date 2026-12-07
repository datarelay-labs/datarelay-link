# Structural hardening product-wide — Phase 184

## Execute PowerShell Agent lifecycle lock regressions

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Source/test HEAD: `59170f48bf617ecf661be177e91c390ed46ced78`
- PR #339: https://github.com/datarelay-labs/datarelay-link/pull/339

### Focused test receipts

- Runtime: PowerShell 7.6.5 on Ubuntu 24.04.3 LTS.
- `pwsh -NoProfile -File tests/windows/test-client-lock.ps1`: PASS (`PASS test-client-lock`). Exercises separate-process lock acquisition, contention refusal, and recovery after killing the lock owner in disposable state.
- `pwsh -NoProfile -File tests/windows/test-zero-touch-lock.ps1`: PASS (`PASS test-zero-touch-lock`). Exercises concurrent Zero-Touch transactions against the same disposable root; exactly one transaction wins.
- Both emitted the expected `DPAPI unavailable` warning because the tests ran on Linux; keys and state remained in their disposable `/tmp` fixture roots.

### Exact residual IDs

- These PowerShell runtime receipts are supporting fixture evidence only. Native Windows PowerShell 5.1/7 and native OS Agent lifecycle acceptance remain NOT_RUN here.
- SRE-1 remains PARTIAL for native supported-platform concurrent lifecycle behavior, macOS lifecycle serialization, Windows install/uninstall/update/restore integration, interruption windows, and integrated acceptance.
- SRE-3 ordinary single-role upgrade/backup/restore/reinstall preservation and integrated lifecycle acceptance remain open.
- Continue P0/ACR-SRE roadmap work per `EXECUTION_METHOD_20261207`; A1–A15, N-002/N-003/N-006, 244 behavioral proof rows, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5 and applicable actual user acceptance remain open/partial in the ledger.
- No native Windows host, shared host, deployment, live config, credentials, merge, Ready, release, or production action was used.
