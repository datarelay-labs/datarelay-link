# Structural hardening product-wide — Phase 157

## ACR-2 generic CLI reference caller cleanup

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `003318007b0cd7ce6215aa36050a37acae95f23e`, pushed to the existing PR #339 branch.

### RED / GREEN evidence

- RED: `python3 tests/test-v24-doc-consistency.py DocConsistencyV24.test_runtime_and_test_callers_use_generic_cli_reference_name` failed on the legacy `CLI/AI Master` label in `lib/drlink_v24_wizard.py`.
- GREEN: updated the Wizard and AI Identity module descriptions plus the session-expiry product contract to name the generic CLI Reference; renamed the retained 34-case suite from `test-v24-cli-ai-master-closure.py` to `test-v24-cli-product-closure.py`, updated both existing runner entries, and added the regression guard. No behavior cases were deleted.
- `python3 tests/test-v24-doc-consistency.py DocConsistencyV24.test_runtime_and_test_callers_use_generic_cli_reference_name` PASS (1/1).
- `python3 tests/test-v24-cli-product-closure.py` PASS (34/34) via ordinary scoped loopback approval. The initial sandbox run errored in nine existing SSH fixture setups at socket creation (`PermissionError`); no test assertion was reached in those cases.
- `python3 tests/test-v24-doc-consistency.py` PASS (11/11); Python compilation PASS; focused scan confirms the retired filename/phrase is absent from these callers and both runners; `git diff --check` PASS.
- Exact source SHA: `003318007b0cd7ce6215aa36050a37acae95f23e`. GitHub combined status lookup returned `statuses=[]`; exact-SHA push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

ACR-1 external public-doc/image review; ACR-2 remaining product-surface caller convergence; ACR-3 exact-candidate FCS/release convergence and actual applicable Full User E2E/AI-MCP lanes; ACR/SRE-4; SRE-1 native/Windows lifecycle-race and no-partial-mutation acceptance; SRE-3 integrated ordinary single-role lifecycle qualification; CLI simplification/UX-02/03/06 final acceptance; Remote Service UX acceptance; CLI-DISC-001..008 live journeys/native macOS; P0 #302 terminal acceptance; A1–A15, N-002/N-003/N-006; all 244 behavioral rows (only S4 formally closed); MHJ-0..5, HSI-0..4, PKG-0..5 acceptance; and the final frozen-candidate full test/audit/batch-fix/reverification. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

No runtime behavior, frozen candidate, other worktree, shared host, deployment, production, permission, live configuration, merge, Ready, or release action occurred.
