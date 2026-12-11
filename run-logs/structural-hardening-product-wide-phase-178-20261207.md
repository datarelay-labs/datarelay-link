# Structural hardening product-wide — Phase 178

## ACR-3: align the read-only readiness diagnostic

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Baseline source: `342f459c97122f8b66a4c4acd599f456ba06e380`
- Source/test commit: `58efcc11d64963694d0a5c89ea4df2391507ea15`
- Changed: `tools/e2e_lab_readiness.py`; `tests/test-e2e-lab-readiness.py`
- Ledger: `run-logs/structural-hardening-product-wide-ledger.md`

### RED → GREEN

- RED after updating the test to the current owner contract: the diagnostic still required `separate_ai_personas_ready`, reported `AI_PERSONA_ISOLATION`, and described an independent first-answer adviser. The new applicability assertion failed.
- GREEN: replaced that retired requirement with `RETAINED_AI_MCP_LANES` backed by `retained_ai_mcp_lanes_ready`. Its reason follows the canonical scenario contract and explicitly leaves ordinary CLI/Bundle work without an external adviser or mirror.
- `python3 tests/test-e2e-lab-readiness.py`: PASS 15/15.
- `python3 -m py_compile tools/e2e_lab_readiness.py tests/test-e2e-lab-readiness.py`: PASS.
- `git diff --check`: PASS.

This tool remains a read-only diagnostic, not an E2E launch gate or source of user evidence. At exact PR head `1b5c126cfd61190ab2865593f91d434e4b7dc2f7`, combined status and workflow-run queries for `pull_request` and `push` returned empty; CI is NOT_REPORTED, not PASS. PR comment `7478607810`. No host access, E2E, full regression, exhaustive audit, or artifact refresh was performed.

## Exact residuals

- ACR-3 actual Direct and applicable AI/MCP user lanes, FCS/release exact-candidate integration, and full same-candidate acceptance remain open.
- SRE-1 native lifecycle acceptance, macOS/Windows Agent parity, interruption boundaries, and integrated lifecycle acceptance remain open.
- SRE-3 ordinary single-role upgrade/backup/restore/reinstall preservation and integrated acceptance remain open.
- ACR-1/2 remaining convergence, ACR/SRE-4, CLI simplification, Remote Service CLI UX, CLI-DISC-001..008, P0 #302 terminal acceptance, A1–A15, N-002/N-003/N-006, all 244 behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and the frozen-candidate full test/audit/repair loop remain open or partial in the ledger.
- Excluded by owner scope: Docker, Web UI, UAG, SRE-2 / Dual-role Legacy Recovery.
