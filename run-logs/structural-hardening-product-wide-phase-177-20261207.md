# Structural hardening product-wide — Phase 177

## SRE-3: reject unsupported combined-role catalog dispatch

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Baseline source: `d132c0bff7caf08bee5ce398a8ea39e14337036f`
- Source/test commit: `aa7be7a7`
- Changed: `lib/frp_cli_catalog.py`; `tests/test-release-recovery-dual-role-audit-docs-closure.py`
- Ledger: `run-logs/structural-hardening-product-wide-ledger.md`

### RED → GREEN

- RED probe showed `commands_for_role("both")` and `commands_for_role("dual")` each exposed 16 generic commands, including `system update product`; grammar returned `ok` for that path even though both tokens map to `(False, False)` role parts and have no guided menu.
- GREEN restricts catalog `roles="any"` to installed Server/Agent roles while preserving the `conflict` token used by the explicit diagnostics route. The regression requires no roots or commands and a role denial for the update path for both unsupported tokens.
- Focused regression: PASS (1 test).
- Existing combined-role navigation regression: PASS (1 test).
- `bash tests/test-cli-information-architecture.sh`: PASS.
- `git diff --check`: PASS.

No full regression, exhaustive audit, artifact refresh, E2E, live host, or deployment action was performed in DEV. At exact `e4e92f268c143db32d9d88dbba1be1db747c307f`, combined status and workflow-run queries for both `pull_request` and `push` returned empty; CI is NOT_REPORTED, not PASS. PR coordination comment `7478447547`.

## Exact residuals

- SRE-3: ordinary single-role upgrade/backup/restore/reinstall data preservation and integrated lifecycle acceptance.
- SRE-1: native acceptance, macOS Agent lifecycle serialization semantics, Windows Agent role-install acceptance, remaining interruption windows, and integrated acceptance. No production or shared installed host is in scope.
- A1–A15, N-002/N-003/N-006, all 244 behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, ACR-1/2/3, ACR/SRE-4, CLI simplification, Remote Service CLI UX, CLI-DISC-001..008, and the frozen-candidate full test/audit/repair loop remain open or partial in the tracked ledger.
- Excluded by owner scope: Docker, Web UI, UAG, SRE-2 / Dual-role Legacy Recovery.
