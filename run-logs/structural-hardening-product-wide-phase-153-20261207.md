# Structural hardening product-wide — Phase 153

## CLI-DISC inventory completion across access planes

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `298cda437b23525c1c287b18e13e035134577670` (`Cover access inventory completion across planes`), pushed to PR #339.
- The test uses an isolated dispatcher and fixture payload; no live Server/Agent state was read or changed.

### Added regression coverage

The PTY inventory fixture now exercises dynamic completion for `unset` selectors in Remote Access, Internet Access, and AI Access, and for configuration revision history. Each input starts from the public REPL, resolves from the current payload, and asserts the partial command is not dispatched. This extends coverage beyond the earlier AI Access-only rule mutation-refresh case.

### GREEN evidence

- `bash tests/test-frpctl-pty-completion.sh` — PASS (`READLINE_BACKEND=gnu`, `PTY_SERVER_INVENTORY_SELECTOR_COMPLETION=PASS`, full `FRPCTL_PTY_COMPLETION_TEST=PASS`).
- `bash -n tests/test-frpctl-pty-completion.sh` — PASS.
- Fast PR, full test runner, and orphan suite already invoke this test.
- `git diff --check` — PASS.
- Exact source SHA: `298cda437b23525c1c287b18e13e035134577670`.
- GitHub combined status: `statuses=[]`; pull_request and push workflow lookups returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed dynamic inventory and selector lifecycle, complete help/Tab/parser/menu/document parity, filesystem path behavior, real Server/Agent novice workflows, native macOS/libedit, complete user defect collection and final candidate acceptance. Remote Service CLI UX installed user acceptance remains open. CLI simplicity UX-02/03/06 is implemented; final-candidate Surface Reconciliation and Full User E2E acceptance remain open. P0 #302 terminal acceptance; ACR-1 external docs/image review; ACR-3 FCS/release verifier and actual applicable AI/MCP user lanes (NOT_RUN); ACR/SRE-4; SRE-1 native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity; SRE-3 integrated single-role qualification; A1–A15, N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral-closure rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; and final frozen-candidate full test/audit/batch-fix/reverification remain open. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
