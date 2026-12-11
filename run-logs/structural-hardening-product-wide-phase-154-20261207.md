# Structural hardening product-wide — Phase 154

## CLI-DISC Remote Service selector inventory

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `084f00931c598f65889d820903b6ea29e0ce4e03` (`Cover managed host remote service completion fields`), pushed to PR #339.
- The PTY run uses an isolated grammar payload and stub dispatcher; no installed Server/Agent or live inventory was accessed.

### Added coverage

Extended the existing Server-role PTY fixture with current Network Object and Service Object inventory. For Server-managed Remote Service `destination` and `service` selectors, the test presses Tab and verifies that nothing is dispatched. It then explicitly presses Enter and checks that the dispatcher receives the completed `network-ssh` and `https` selectors. This exercises the parser-backed tail-field completion path and verifies the selected operand reaches the command boundary intact.

### GREEN evidence

- `bash tests/test-frpctl-pty-completion.sh` — PASS (`READLINE_BACKEND=gnu`, `PTY_SERVER_INVENTORY_SELECTOR_COMPLETION=PASS`, full `FRPCTL_PTY_COMPLETION_TEST=PASS`).
- `bash -n tests/test-frpctl-pty-completion.sh` — PASS.
- The PTY test is already registered in Fast PR, full test runner, and orphan-suite coverage.
- `git diff --check` — PASS.
- Exact source SHA: `084f00931c598f65889d820903b6ea29e0ce4e03`.
- GitHub combined status: `statuses=[]`; pull_request and push workflow lookups returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed/live inventory and selector lifecycle, full help/Tab/parser/menu/document parity, other dynamic categories/failure recovery, filesystem path behavior, real Server/Agent novice journeys, macOS/libedit, complete defect collection and final candidate acceptance. Remote Service CLI UX live acceptance remains open for synchronized catalog, offline/timeout, custom TCP registration, runtime state and port reservation. CLI simplicity UX-02/03/06 is implemented; final-candidate user acceptance remains open. P0 #302 terminal acceptance; ACR-1 external docs/image review; ACR-3 final FCS/release and actual applicable AI/MCP user lanes (NOT_RUN); ACR/SRE-4; SRE-1 native lifecycle/service acceptance, interruption/recovery, platform qualification and Windows parity; SRE-3 integrated single-role qualification; A1–A15, N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral-closure rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; and final frozen-candidate full test/audit/batch-fix/reverification remain open. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
