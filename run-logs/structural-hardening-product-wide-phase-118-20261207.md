# Structural hardening product-wide — Phase 118

## Remote Service create/edit discovery in Tab

- **RED:** added an Agent-role PTY case to `tests/test-frpctl-pty-completion.sh`. Before the fix, `set remote-service <Tab>` displayed only `ssh` and `https` and failed because it did not explain new-name creation or existing-name editing.
- **Root cause:** the shared Tab formatter and REPL's no-candidate guidance covered access Rule selectors but not the Remote Service selector.
- **Fix:** the shared formatter labels the free-form `<NAME>` create path and each existing name's edit behavior; the REPL also prints creation guidance for an unmatched name prefix. The displayed Tab path preserves the typed input and does not dispatch a command.
- **GREEN:** `bash tests/test-frpctl-pty-completion.sh` PASS, including both `PTY_REMOTE_SERVICE_CREATE_EDIT_DISCOVERY` and `PTY_REMOTE_SERVICE_NEW_NAME_DISCOVERY` plus existing policy, revision, and no-dispatch cases; `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 12/12; py_compile and `git diff --check` PASS.
- **Implementation commit:** `ad9ebb99903fe8f552faded5c7e151ee5f908567` (`Explain Remote Service create and edit in Tab`), pushed to PR #339.
- **Exact-head CI:** PR-event workflow lookup for `ad9ebb99` returned `[]` at capture. No CI PASS is claimed.
- Later exact-head lookups for the preceding test-gate commits: `00d1e238` Engineering System SUCCESS, Windows SUCCESS, macOS SUCCESS, lint IN_PROGRESS, P0 derived synchronization SKIPPED by policy; `942445a1` Engineering System SUCCESS, macOS SUCCESS, Windows and lint IN_PROGRESS, P0 derived synchronization SKIPPED by policy. These are not statuses for `ad9ebb99`.
- Live installed Agent/Server journey, remote target acceptance, and complete Remote Service/CLI-DISC surface qualification remain open.

## Exact residual IDs

- **Structural baseline:** 244 behavioral-closure rows still require current exact-HEAD disposition and applicable proof; only S4 is formally closed. A1–A15 and N-002/N-003/N-006 remain open for current-candidate evidence/re-audit.
- **P0 / package / native acceptance:** P0 #302 terminal integration and acceptance; MHJ-0..5; HSI-0..4 acceptance; PKG-0..5 acceptance; HSI real nginx stream and Chromium acceptance where runnable; ACR/SRE-4 integration; P-1/P-4; H-1/H-2/H-5; F-014/F-012 final-candidate review; actual applicable Direct and AI/MCP user lanes.
- **Product roadmaps:** ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 FCS/release mixed-scenario convergence and user evidence; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI UX-02/03/06 final user acceptance; Remote Service CLI UX real-user acceptance; CLI-DISC-001..008 complete inventory, role-appropriate help/Tab/menu/parser/document and state-safety reconciliation, real journeys, defect collection, and same-candidate acceptance.
- **Terminal gates:** exact-candidate freeze, full test, exhaustive audit, batch defect remediation and full re-verification remain open. External ChatGPT/Claude UI E2E and native Apple Silicon status are NOT_RUN. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

**Next action:** continue owner-ordered CLI discoverability and ACR/SRE implementation; revisit independent unfinished P0 and structural proof work. This focused Remote Service regression is not live user acceptance or final-candidate closure.
