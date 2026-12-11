# Structural hardening product-wide — Phase 98

Source implementation commit: pending
Evidence/report commit: pending

## SRE-3 `frpctl` single-role CLI surface

Removed public combined-role navigation and updater behavior. The CLI role catalog and grammar now recognize only the single Client/Server states (including their respective partial states). Unknown/combined role menus render no entries and unknown menus reject input. Public command dispatch and the no-argument REPL refuse Doctor `conflict` before command execution. Status and product update functions have only single-role branches; combined-role status, menu, runtime identity verifier, project update, and uninstall selector paths were removed. Existing internal role-aware shared-file cleanup is preserved.

RED on pre-change `tools/frpctl`: using the old file from HEAD with role detector set to `conflict`, `frpctl_dispatch system update product` called a stub canonical dispatcher (`MUTATION_REACHED`) and exited 0.

GREEN focused evidence:

- `python3 tests/test-release-recovery-dual-role-audit-docs-closure.py` — PASS 16/16, including runtime rejection before canonical dispatch.
- `bash tests/test-single-role-preflight.sh` — PASS.
- `bash tests/test-cli-information-architecture.sh` — PASS.
- `bash tests/test-cli-catalog-parity.sh` — PASS.
- `python3 tests/test-lifecycle-cli-ux.py` — PASS 18/18.
- Role/catalog grammar assertions, shell syntax, Python compilation, and `git diff --check` — PASS.
- `tests/test-cli-navigation-consistency.py` — 48 tests ran with one stale combined-root expectation. Updated test; a second 48-test run found that the implementation classified input on an empty invalid menu as Back. The classifier is fixed; direct focused assertions now PASS for invalid `both`, top-level Server and Client behavior. Full 48-test rerun after this last fix is NOT_RUN.

## Phase residuals

SRE-3 remains PARTIAL: older coexistence-specific restore readiness/rollback and shell uninstaller tests/paths remain to review and convert without changing supported single-role restore/uninstall semantics. SRE-1 native acceptance remains open. P0, ACR/SRE remainder, CLI simplification, Remote Service CLI UX, CLI-DISC, A1–A15, MHJ, HSI, PKG, and the 244 behavioral proof ledger remain open as recorded in the tracked ledger. No full candidate audit or full CI was run in DEV.
