# Structural hardening product-wide — Phase 47

**Scope:** N-002 exception-disposition sample review and fail-closed repair for process visibility in the read-only worktree inventory tool.

**Source baseline:** `28c511fae9f0153034a7a55e9ea82cff7f048b4d` (Phase 46 pushed candidate). The source/test batch is commit `dee542f90b80f6327771345151b2b4da120ba382`, pushed to PR #339.

## Finding and RED

`tools/drlink-worktree-audit.py::active_process_refs` promised that unknown process visibility would never be considered safe, but swallowed `PermissionError` with process-disappearance races and returned a per-worktree empty list. A caller could mistake incomplete `/proc` visibility for no active process reference.

`python3 tests/test-worktree-audit-process-visibility.py` initially failed 1/2: permission denial returned `{'/worktree': []}` instead of unknown. The sibling test establishes that a process disappearing during the scan is a benign race.

## Fix and GREEN

- Continue on `FileNotFoundError` and `ProcessLookupError` only.
- Return `None` for other `OSError`, causing inventory to retain `PROCESS_VISIBILITY_UNKNOWN` and manual-review disposition.
- Register the regression in both Fast PR and `tests/run-all.sh`.

Receipts on exact pushed source/test HEAD `dee542f` before the corrected checksum-closure follow-up:

- `python3 tests/test-worktree-audit-process-visibility.py` — PASS 2/2.
- `python3 tests/test-worktree-audit.py` — PASS 15/15.
- `./tests/test-orphan-suite-coverage.sh` — PASS, 438 top-level + 68 Windows candidates.
- `python3 tools/structure_lint.py --check` — PASS, S1–S7 zero.
- `./scripts/verify-sha256sums.sh` — FAIL, correctly identified that the new phase report and test were untracked during the initial artifact build. The tracked-file closure must be regenerated in the follow-up commit.

N-002 sample dispositions: `_mkdir_identity` ignores `FileExistsError` only before `lstat` verifies directory identity and rejects symlinks; `_write_json` ignores absent stale-temp cleanup only before exclusive temp-file creation. These are narrow evidence-backed dispositions, not a claim that N-002 is complete.

## Exact residual IDs

- Phase 46 A13 commit `28c511fae9f0153034a7a55e9ea82cff7f048b4d` is pushed; exact-source A13 listing and retention-policy tests pass. Its exact-head CI/R2 receipts are still in progress at this report's creation.
- Phase 47: rebuild/verify checksummed artifacts after tracked-file registration, commit/push, then collect exact-head CI and TEST R2 receipts for that closure candidate. The `dee542f` workflow receipts do not qualify the corrected checksum closure.
- A1–A15 independent full review/provenance; N-002 full candidate disposition; N-003; N-006; all 244 baseline behavioral proof rows remain OPEN/PARTIAL.
- MHJ-0..5 native/client/transport acceptance; HSI-0..4 product-origin/cookie/WebSocket acceptance; PKG-0..5 exhaustive install/update/rollback and migration acceptance; P-1/P-4; H-1/H-2/H-5; final full non-Docker suite, retro replay and final one-HEAD gate remain OPEN/PARTIAL.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

**Next action:** complete Phase 47 artifact closure and push, capture exact-head CI/R2, then continue independent unfinished audit work. No merge, release, stable publication, production action or permission change.
