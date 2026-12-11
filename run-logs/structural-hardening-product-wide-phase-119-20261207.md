# Structural hardening product-wide — Phase 119

## Remote Service create/edit contextual help

- **RED:** `python3 tests/test-v24-ux02-remote-service-wizard.py` failed the new contextual-help assertion. Its output showed that the command detail incorrectly said the name-only form opens an edit wizard, even though a new name creates a service.
- **Root cause:** the canonical `set remote-service` command detail did not distinguish new and existing names; the prior impact line had the accurate distinction, but a contradictory detail remained above it.
- **Fix:** canonical command help now states that a new name creates a service and an existing name opens the reviewed edit wizard. The regression checks both semantics and rejects the stale misleading phrase.
- **GREEN:** `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 13/13; JSON parser and `git diff --check` PASS. The related `bash tests/test-frpctl-pty-completion.sh` suite passed in the preceding batch, including unmatched new-name behavior and no dispatch.
- **Commits:** `5c20ee35` adds explicit contextual Impact semantics; `98a4f1d9` corrects the canonical command detail. Both pushed to PR #339.
- **Exact-head CI:** `gh pr checks 339 --repo datarelay-labs/datarelay-link` returned checks for HEAD `98a4f1d9`: Windows qualification, Linux pwsh, adoption compliance, lint, Linux native x86/aarch64, portable, enforcement reconcile, and macOS IDNA were pending. Governance floor, regenerate, retro-detection, Apple Silicon, distro, and complete non-Docker functionality were skipping. No CI PASS is claimed.
- **Boundary:** no live user journey, installation, deployment, release artifact refresh, or product host was touched. The attempted PTY `set remote-service ?` was invalid for the REPL; it dispatched literally and was removed from PTY coverage. Context help is exercised through the actual `context_help` API.

## Exact residual IDs

- **CLI-DISC:** CLI-DISC-001..008 remain open for complete inventory and role-specific help/Tab/menu/parser/document/state-safety reconciliation, actual Server/Agent journeys, final-candidate defect collection, and acceptance. The latest focused work closes only the stated create/edit help and Tab gaps; it does not close those IDs.
- **Structural baseline:** 244 behavioral rows remain without current exact-HEAD closure evidence; S4 alone is formally closed. A1–A15 and N-002/N-003/N-006 remain for exact-candidate re-audit.
- **Other roadmap residuals:** P0 #302 terminal integration; ACR/SRE work including ACR-1/2/3/4 and SRE-1/3/4; UX-02/03/06 live acceptance; MHJ-0..5, HSI-0..4, PKG-0..5 acceptance; P-1/P-4; H-1/H-2/H-5; F-014/F-012 final-candidate review; remaining applicable Direct and AI/MCP user lanes; full test, exhaustive audit, batch remediation, final re-verification, and terminal gate.
- **Excluded / NOT_RUN:** Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery remain excluded. Governance `pull_request_target` is `BLOCKED_PLATFORM_POLICY`; native Apple Silicon and external ChatGPT/Claude UI E2E remain NOT_RUN. No blocked or skipped result is represented as PASS.

**Next action:** continue CLI-DISC-001..008 implementation and reconciliation, then reselect any independent unfinished P0/structural work under the current owner method. Keep development focused; do not start the full candidate qualification before the integration freeze.
