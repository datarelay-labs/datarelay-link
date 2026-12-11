# Structural hardening product-wide — Phase 117

## CLI simplicity regression registration

The owner-approved sequence includes the existing UX-02 Remote Service Wizard and UX-03 service diagnostics. The code and focused suites were already present, but the tests only ran in `tests/run-all.sh`, leaving their normal Fast PR path uncovered.

- **RED:** after adding explicit runner requirements, `bash tests/test-orphan-suite-coverage.sh` failed because `test-v24-ux02-remote-service-wizard.py` and both UX-03 tests were missing from `tests/run-fast-pr.sh`.
- **Fix:** registered the three focused suites in Fast PR and `DRLINK-PUBLIC-SURFACE-PARITY-001`; the orphan coverage regression now protects that registration.
- **GREEN:** `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 12/12; `python3 tests/test-v24-ux03-service-diagnosis.py` PASS 11/11; `python3 tests/test-v24-ux03-remote-service-show-diagnosis.py` PASS 9/9; `.engineering/tests.yaml` YAML parse PASS; `git diff --check` PASS.
- **Implementation commit:** `942445a1f183ac5fb76f94e3b832fd7f91037d34` (`Run CLI usability regressions in Fast PR`), pushed to PR #339.
- **Exact-head CI lookup:** pull_request workflow lookup returned `[]` at capture. No CI PASS is claimed.
- The change strengthens regression registration; it does not close UX-02/03 acceptance. Live user Surface Reconciliation and Full User E2E/native acceptance remain open.
- No artifact metadata was regenerated. The earlier phase-116 focused evidence-separation test passed its product-integrity negative case; full clean-tree release-chain convergence remains deferred until the integrated candidate freeze.

## Exact residual IDs

- **Structural baseline:** 244 behavioral-closure rows still require current exact-HEAD disposition and applicable proof; only S4 is formally closed. A1–A15 and N-002/N-003/N-006 remain open for current-candidate evidence/re-audit.
- **P0 / package / native acceptance:** P0 #302 terminal integration and acceptance; MHJ-0..5; HSI-0..4 acceptance; PKG-0..5 acceptance; HSI real nginx stream and Chromium acceptance where runnable; ACR/SRE-4 integration; P-1/P-4; H-1/H-2/H-5; F-014/F-012 final-candidate review; actual applicable Direct and AI/MCP user lanes.
- **Product roadmaps:** ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 FCS/release mixed-scenario convergence and user evidence; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI UX-02/03/06 final user acceptance; Remote Service CLI UX real-user acceptance; CLI-DISC-001..008 complete inventory, role-appropriate help/Tab/menu/parser/document and state-safety reconciliation, real journeys, defect collection, and same-candidate acceptance.
- **Terminal gates:** exact-candidate freeze, full test, exhaustive audit, batch defect remediation and full re-verification remain open. External ChatGPT/Claude UI E2E and native Apple Silicon status are NOT_RUN. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

**Next action:** continue the remaining owner-ordered Remote Service CLI UX implementation and any unfinished P0/ACR/SRE work; do not treat this phase record or focused regression evidence as candidate closure.
