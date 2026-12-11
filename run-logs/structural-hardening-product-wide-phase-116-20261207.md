# Structural hardening product-wide — Phase 116

## Public CLI discovery regression registration

Branch/worktree: `feat/structural-hardening-product-wide-20261204` / assigned product worktree. Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, PR #338/#331/#332, deployments, shared E2E hosts, and other worker worktrees were not touched.

- **Finding:** the CLI discoverability Grammar regression was in Fast PR, but the real PTY completion regression only ran in `tests/run-all.sh`. The public-surface affected scenario also omitted both direct discovery regressions.
- **RED:** `bash tests/test-orphan-suite-coverage.sh` initially passed because the PTY test was present in `run-all.sh`. A new specific PR-registration assertion then failed: `CLI discovery PTY regression is not registered in run-fast-pr.sh`.
- **Fix:** added `tests/test-frpctl-pty-completion.sh` to Fast PR, added the Grammar and PTY regressions to `DRLINK-PUBLIC-SURFACE-PARITY-001`, and made the orphan coverage meta-test require the PTY test in Fast PR.
- **GREEN:** `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates); `bash tests/test-frpctl-pty-completion.sh` PASS, including `PTY_AI_ACCESS_RULE_DISCOVERY`, `PTY_UNMATCHED_ACCESS_RULE_PREFIX`, `PTY_ACCESS_RULE_DELETE_SCOPE`, and `PTY_SYSTEM_REVISION_DIFF_DISCOVERY`; `.engineering/tests.yaml` YAML parse PASS; `git diff --check` PASS.
- **Artifact-boundary check:** `bash tests/test-release-artifact-ordering.sh` PASS for evidence exclusion, product-file negative integrity, SBOM exclusion/determinism, and candidate binding. Its terminal `RELEASE_CHAIN_CONVERGES` subcheck was explicitly SKIPPED because the development worktree was dirty. A direct `./scripts/verify-sha256sums.sh` returned 1 on tracked development-source/test changes (including the current public-surface edits); artifact refresh is deferred until integration/freeze by the owner execution method. This is not recorded as a checksum PASS, and no artifact metadata was regenerated.
- **Implementation commit:** `00d1e238` (`Gate public CLI discovery on real PTY regression`), pushed to the existing PR #339 branch.
- **Exact-head workflow lookup:** push-event workflows `[]`; pull_request-event workflows `[]`; combined commit statuses `[]` at lookup. No GitHub CI PASS is claimed.
- **Product artifact handling:** this phase report and ledger are evidence under `run-logs/`; no checksum, bundle, SBOM, manifest, CI candidate, frozen candidate, production system, permission, or live configuration was changed.

## Exact residual IDs

- **Structural baseline:** 244 behavioral-closure rows still require current exact-HEAD disposition and applicable proof; only S4 is formally closed. A1–A15 and N-002/N-003/N-006 remain open for current-candidate evidence/re-audit.
- **P0 / package / native acceptance:** P0 #302 terminal integration and acceptance; MHJ-0..5; HSI-0..4 acceptance; PKG-0..5 acceptance; HSI real nginx stream and Chromium acceptance where runnable; ACR/SRE-4 integration; P-1/P-4; H-1/H-2/H-5; F-014/F-012 final-candidate review; actual applicable Direct and AI/MCP user lanes.
- **Product roadmaps:** ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 FCS/release mixed-scenario convergence and user evidence; SRE-1 native/Windows/race acceptance; SRE-3 integrated qualification; CLI simplicity UX-02/03/06 final user acceptance; Remote Service CLI UX real-user acceptance; CLI-DISC-001..008 complete inventory, role-appropriate help/Tab/menu/parser/document and state-safety reconciliation, real journeys, defect collection, and same-candidate acceptance.
- **Terminal gates:** exact-candidate freeze, full test, exhaustive audit, batch defect remediation and full re-verification remain open. External ChatGPT/Claude UI E2E and native Apple Silicon status are NOT_RUN. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

**Next action:** continue the remaining owner-ordered implementation work on this branch, beginning with any unimplemented CLI simplicity/Remote Service UX requirements; do not treat this phase record or focused PTY evidence as candidate closure.
