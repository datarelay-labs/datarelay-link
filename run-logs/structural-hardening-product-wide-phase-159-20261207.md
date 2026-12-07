# Structural hardening product-wide — Phase 159

## ACR-2 generic CLI authority terminology

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `438f68f6794dc7825987abfcb741541dff5ac86c`, pushed to the existing PR #339 branch.
- Baseline source HEAD: `1158e8bc0147265897b82191ed36d10e2a1b77ed`.
- The canonical Full User E2E contract contained eight active “CLI/AI Master” references, despite its generic CLI authority path and the retired AI-adviser workflow. The stale label affected both acting-user restrictions and auditor reconciliation instructions.

### RED / GREEN

- RED: after strengthening `E2EProcedureGuard.test_full_user_and_cli_only_contracts_use_generic_cli_authority`, its focused invocation failed because `docs/FULL_USER_E2E_SCENARIOS.md` still contained the retired label.
- GREEN: all eight references now say “CLI Reference”. No scenario ID, execution gate, or retained AI/MCP applicability rule changed.
- `python3 tests/test-e2e-owner-preflight-procedure.py E2EProcedureGuard.test_full_user_and_cli_only_contracts_use_generic_cli_authority` — PASS 1/1.
- `python3 tests/test-e2e-owner-preflight-procedure.py` — PASS 22/22.
- `python3 tests/test-v24-doc-consistency.py` — PASS 11/11.
- `git diff --check` — PASS.
- Focused scan confirms no “CLI/AI Master” remains in the canonical Full User E2E contract.
- Exact-SHA GitHub checks were queried after push: 15 check runs; 8 queued, 5 skipped (including governance-floor policy skip and platform/host skips), and 2 in progress (`macos-idna-repeat-sync`, `lint`). No aggregate exact-head CI PASS is claimed.
- Corrected the older execution-method checkpoint in the ledger: P0 implementation is complete as evidenced by its source and focused integrity regression; full candidate verification remains deferred to the final freeze stage.

## Exact residuals

- ACR-2: remaining active caller/document references outside the canonical Full User E2E contract; retained product suites and caller inventory still need integrated closure.
- ACR-1: external public-doc repository and image review remain open and require their separate owned surface.
- ACR-3: exact-candidate Surface Reconciliation, actual Full User E2E and applicable AI/MCP evidence remain NOT_RUN.
- ACR/SRE-4: integrated product/docs/artifact and applicable native lifecycle/user acceptance remain open.
- SRE-1: native host no-mutation, real competing installer race, interruption boundaries, and Windows parity remain open.
- SRE-3: complete single-role runtime/CLI orchestration and integrated lifecycle acceptance remain open.
- P0: evidence/product artifact separation implementation is recorded as complete in the execution-method section; final frozen-candidate verification remains open.
- Structural work: A1–A15, N-002/N-003/N-006, MHJ-0..5, HSI-0..4, PKG-0..5, and all 244 behavioral proof rows except S4 formal closure remain open or partial as individually tracked.
- Later ordered WBS: UX-02/03/06 final user acceptance, Remote Service UX acceptance, CLI-DISC-001..008 installed/native journeys, and final candidate full test/audit/batch-fix/reverification remain open.
- Excluded by owner scope: Docker, Web UI, UAG, SRE-2/Dual-role Legacy Recovery.

No full test, exhaustive audit, derived artifact refresh, E2E, host/service/configuration action, merge, Ready, or release was performed in this development phase.
