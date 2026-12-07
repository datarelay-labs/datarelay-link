# Structural hardening product-wide — Phase 162

## CLI-DISC failed-mutation inventory stability

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Test commit: `65c6f258381000c3b443b3873cc16c8ca5b881bc`.
- Extended the existing isolated REPL PTY stub to return exit 23 for one valid AI Access mutation, while the next inventory payload contains a new Rule. After failure, Tab does not advertise that Rule; after a successful mutation, the same session refreshes and completes it. Product mutation behavior is stubbed; this is inventory/REPL evidence only.

### Evidence

- `bash tests/test-frpctl-pty-completion.sh` PASS on Linux GNU Readline, including `PTY_MUTATION_REFRESHES_COMPLETION_INVENTORY=PASS` and final `FRPCTL_PTY_COMPLETION_TEST=PASS`.
- `bash -n tests/test-frpctl-pty-completion.sh` PASS.
- `git diff --check` PASS.
- No product source or installed state changed.

## Exact residual IDs

- CLI-DISC-001..008 remain open for installed live Server/Agent inventory, native macOS/libedit, complete actual novice workflows, and frozen-candidate acceptance; this isolated test closes only the failed-mutation inventory-refresh subcase of CLI-DISC-003/006.
- Remote Service UX remains open for live Server/Agent LAN SSH, offline/timeout, native platform, and Full User E2E acceptance. UX-02/03/06 product implementation exists; the canonical user gates remain NOT_RUN for the future candidate.
- ACR/SRE-4, ACR-1/2/3 residual convergence, SRE-1 native/Windows/race acceptance, SRE-3 integration, P0 final artifact closure, A1–A15, N-002/N-003/N-006, F-014/F-012 exact-candidate review, all 244 behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and final candidate full-test/exhaustive-audit/batch-fix/reverification remain open as tracked in the ledger.
- Excluded: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, deployment, or production change was performed.
