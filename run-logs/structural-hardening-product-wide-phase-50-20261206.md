# Structural hardening product-wide — Phase 50

**Scope:** fail-closed verification of the runtime artifact directory itself.

**Base commit:** `c3dcae9b6591a2c8d0510fe9b45685b21c85afdb`. Phase 50 code/test changes are not yet committed.

## Finding and RED

`_runtime_activation_snapshot()` used `Path.exists()`, which can hide metadata errors and treat an inaccessible directory as absent, yielding a false empty snapshot. `_restore_runtime_activation_snapshot()` could accept a symlink-to-directory through `mkdir(exist_ok=True)` and then operate through that path.

RED tests for an inaccessible root, a symlink root during snapshot, and a symlink root during restore failed because the old code raised no error. The restore fixture used only a disposable temporary directory and confirmed the outside marker remained at risk.

## Fix and GREEN

- Snapshot distinguishes only `FileNotFoundError` as a valid absent runtime directory. Other metadata or listing errors fail before mutation. Symlink/non-directory roots are rejected.
- Restore validates the directory with `lstat()` after ensuring it exists and rejects unavailable, symlink or non-directory roots before enumerating entries.

Receipts on the current source:

- `python3 tests/test-runtime-generation-atomicity.py` — PASS 16/16.
- `python3 tests/test-v24-restore-client-inventory.py` — PASS 17/17.
- `git diff --check` — PASS.

## Phase 49 exact-head workflow state

Phase 49 commit `c3dcae9b6591a2c8d0510fe9b45685b21c85afdb` is pushed. Engineering System `47587093113` is SUCCESS; lint `47587092893`, Windows `47587092880`, macOS `47587092978`, and TEST R2 `47587085615` were IN_PROGRESS. These do not qualify Phase 50.

## Exact residual IDs

- Phase 50: track this report, regenerate/verify artifacts and checksums, commit/push, and collect exact-head lint, Windows, macOS, Engineering System and TEST-only R2 receipts.
- A1–A15 independent full review/provenance; N-002 full exception disposition; N-003; N-006; all 244 baseline behavioral proof rows remain OPEN/PARTIAL.
- MHJ-0..5 native/client/transport acceptance; HSI-0..4 product-origin/cookie/WebSocket acceptance; PKG-0..5 exhaustive install/update/rollback and migration acceptance; P-1/P-4; H-1/H-2/H-5; final full non-Docker suite, retro replay and single-HEAD final gate remain OPEN/PARTIAL.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

**Next action:** stage the report so artifact checksums include it, build and verify, then push Phase 50 and continue the independent audit. No merge, stable publication, release, production action or permission change.
