# Structural hardening product-wide — Phase 179

## ACR-3: align the Engineering test profile

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Baseline source: `1f30289317e3538b101d079b790e2376e7c29567`
- Source/test commit: `e3aab9a34e9794792690b23dbcd61f43bdf98a67`
- Changed: `.engineering/tests.yaml`; `tests/test-e2e-owner-preflight-procedure.py`
- Ledger: `run-logs/structural-hardening-product-wide-ledger.md`

### RED → GREEN

- RED: a new contract regression failed because the Engineering Full User E2E invariant still required a “required AI-assisted mirror,” contradicting the owner-directed scenario-specific retained AI/MCP contract.
- GREEN: the invariant now requires all mandatory scenarios, public commands, and applicable retained AI/MCP evidence to be exercised. The two same-HEAD full passes remain required by `.engineering/release.yaml` and the canonical E2E contract.
- `python3 tests/test-e2e-owner-preflight-procedure.py RetainedAiMcpEvidenceContractTests`: PASS 3/3.
- `bash tests/test-release-gate-target.sh`: PASS.
- `git diff --check`: PASS.

At exact PR head `612577bfb717e4f7dffccc9e6087a5df7ef4c74e`, combined status and workflow-run queries for `pull_request` and `push` returned empty; CI is NOT_REPORTED, not PASS. PR comment `7478679335`. No E2E, full regression, audit, or artifact refresh was run.

## Exact residuals

- ACR-3: actual Direct and applicable AI/MCP user lanes, FCS/release exact-candidate integration, and full same-candidate acceptance remain open.
- ACR-1/2 remaining convergence, ACR/SRE-4, SRE-1 native/platform lifecycle acceptance, SRE-3 ordinary single-role lifecycle qualification, CLI simplification, Remote Service CLI UX, CLI-DISC-001..008, P0 #302 terminal acceptance, A1–A15, N-002/N-003/N-006, all 244 behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and the frozen-candidate full test/audit/repair loop remain open or partial in the tracked ledger.
- Excluded by owner scope: Docker, Web UI, UAG, SRE-2 / Dual-role Legacy Recovery.
