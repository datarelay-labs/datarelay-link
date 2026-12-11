# Structural hardening product-wide — Phase 49

**Scope:** continue N-002 review of runtime activation snapshot and rollback handling.

**Base commit:** `1155642b83b16077db300691145a7ef55f0f5afe`. Phase 49 source/test changes are not yet committed.

## Finding and RED

The Phase 48 fix still used `Path.is_file()`, which follows symlinks and can return false when metadata inspection fails. That could read an unexpected target or omit an artifact from the pre-mutation snapshot. Rollback also needed to reject symlink and non-regular entries.

RED tests for denied `lstat()` and a symlink artifact failed because the snapshot did not raise. Added rollback-side symlink coverage.

## Fix and GREEN

- Snapshot now uses `lstat()`, reads regular files only, skips directories, and rejects symlinks/special entries. Metadata/read failure fails before mutation.
- Runtime restoration now uses `lstat()`, rejects symlinks/special entries, and raises on inspection, removal, write or permission failures. Apply and restore share this checked helper.

Receipts on the current source before artifact closure:

- `python3 tests/test-runtime-generation-atomicity.py` — PASS 13/13.
- `python3 tests/test-v24-restore-client-inventory.py` — PASS 17/17 with the final product source; that run preceded one additional test-only symlink assertion.

## Exact residual IDs

- Phase 49: register this report before the artifact builder; regenerate and verify checksums/artifacts; commit/push; collect exact-head lint, Windows, macOS, Engineering System and TEST-only R2 receipts.
- Phase 48 commit `1155642b83b16077db300691145a7ef55f0f5afe` currently has Engineering System SUCCESS (`47586515128`); lint `47586514826`, Windows `47586514829`, macOS `47586514822` and TEST R2 `47586505537` were IN_PROGRESS. Those runs do not qualify Phase 49.
- A1–A15 independent full review/provenance; N-002 broad exception disposition; N-003; N-006; all 244 behavioral proof rows remain OPEN/PARTIAL.
- MHJ-0..5 native/client/transport acceptance; HSI-0..4 product-origin/cookie/WebSocket acceptance; PKG-0..5 exhaustive install/update/rollback and migration acceptance; P-1/P-4; H-1/H-2/H-5; final full non-Docker suite, retro replay and single-HEAD final gate remain OPEN/PARTIAL.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

**Next action:** artifact closure and push Phase 49, then continue current-head review. No merge, stable publication, release, production action or permission change.
