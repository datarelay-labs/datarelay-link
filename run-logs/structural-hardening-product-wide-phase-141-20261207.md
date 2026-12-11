# Structural hardening product-wide — Phase 141

## SRE-1 restore/install shared role lock

- Extended `tests/test-single-role-preflight.sh` with a cross-process assertion against the real Server installer lock helper and `tools/frp-restore` lock acquisition.
- The Server helper holds a disposable lock path; the restore process calls `acquire_host_role_lock` with that same path and must fail with the documented busy error. The test does not invoke restore mutation, systemd, or a host lock path.
- **Focused verification:** `bash tests/test-single-role-preflight.sh` PASS, including `SERVER_RESTORE_SHARED_ROLE_LOCK=PASS`, `SERVER_AGENT_SHARED_LOCK=PASS`, `SERVER_ROLE_RECHECK_AFTER_LOCK=PASS`, `OPPOSITE_ROLE_INSTALL_NO_MUTATION=PASS`, and final `SINGLE_ROLE_PREFLIGHT=PASS`; `git diff --check` PASS.
- No product implementation defect was found in this seam; restore already shares the configurable lock. This closes the previously untested cross-process restore/install exclusion slice only.
- **Source/test commit:** `5a871b77` (`Test restore shares installer role lock`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

SRE-1 remains PARTIAL for native dual-role/no-partial-mutation acceptance, Windows installer parity, activation/restore entry-point coverage beyond the shared lock, and complete lifecycle race acceptance. Remaining ACR/SRE integration and P0 #302 terminal evidence remain open. CLI-DISC-001..008 retain installed surface, user journey and final exact-candidate residuals. Structural baseline behavioral proof (244 rows; only S4 formally closed), A1–A15/N-002/N-003/N-006, MHJ-0..5, HSI-0..4, PKG-0..5 and the final frozen-candidate verification loop remain open as tracked. No merge/release/deployment/production action.

**Next action:** continue the owner-ordered ACR/SRE implementation slice and reselect independent P0/structural work; do not run full candidate qualification before freeze.
