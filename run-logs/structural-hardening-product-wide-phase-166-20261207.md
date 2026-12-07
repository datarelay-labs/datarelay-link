# Structural hardening product-wide — Phase 166

## Warn when a successful mutation cannot refresh completion inventory

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Finding: after a successful mutating command, the REPL silently kept using its old Tab inventory if the backend inventory reload failed. A stale selector list could then mislead the operator.
- RED: the new PTY scenario dispatched a successful Rule mutation while the subsequent `--print-grammar-payload` call returned exit 42; the old REPL emitted no warning.
- Fix: `_refresh_editor_inventory` returns whether it installed a valid payload. A failed refresh now prints that completion inventory may be stale and points to `system diagnostics`; the already-successful mutation remains successful and the prior snapshot is not replaced.
- GREEN: `bash tests/test-frpctl-pty-completion.sh` PASS, including `PTY_INVENTORY_REFRESH_FAILURE_WARNING=PASS` and `FRPCTL_PTY_COMPLETION_TEST=PASS`; `python3 tests/test-repl-live-inventory.py` PASS (15 tests); `git diff --check` PASS.
- Scope: isolated Linux GNU Readline PTY; no live host/backend was contacted.

## Exact residual IDs

- CLI-DISC-001..008 remain open for installed live Server/Agent inventory, native macOS/libedit, complete novice workflows, and frozen-candidate acceptance.
- Remote Service UX remains open for installed/live Server-Agent paths, negotiated capabilities, offline/timeout behavior, native platforms, and final candidate acceptance.
- ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 applicable real user lanes and mixed-scenario evidence; ACR/SRE-4; SRE-1 native/Windows/race acceptance; SRE-3 integration; P0 terminal artifact closure; A1–A15; N-002/N-003/N-006; F-014/F-012 exact-candidate review; 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded by current owner scope: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

No live host, full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, deployment, or production change was performed.
