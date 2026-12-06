# Structural hardening product-wide — Phase 48

**Scope:** N-002 exception-disposition review and runtime activation snapshot/rollback integrity.

**Base commit:** `303f8086942572a8c930d8ca07a32ec943c54ed8`. Source/test changes in this phase are not yet committed.

## Finding and RED

In `lib/drlink_control_plane.py`, `_runtime_activation_snapshot` silently omitted a runtime artifact when `read_bytes()` raised. Runtime rollback also swallowed failures to remove unexpected files and restore restrictive file mode, and `_rollback_activation` duplicated the same unchecked cleanup. A caller could report “previous configuration restored” even when runtime restoration was incomplete.

RED tests in `tests/test-runtime-generation-atomicity.py` reproduced all three cases: unreadable artifact bytes, stale runtime artifact removal failure, and chmod failure did not raise a rollback error.

## Fix and GREEN

- Snapshot capture now fails before configuration mutation if it cannot capture every runtime artifact.
- Rollback raises on failed removal or permission restoration, causing the existing caller to mark the runtime generation mismatched and present operator-attention guidance.
- `_rollback_activation` now delegates runtime restoration to the same checked helper.

`python3 tests/test-runtime-generation-atomicity.py` — PASS 10/10, including the three RED regressions, mismatch marking, and prior generation rollback cases. The test is already registered in both Fast PR and `tests/run-all.sh`.

## Phase 47 closure status

- Source/test fix commit: `dee542f90b80f6327771345151b2b4da120ba382`.
- Corrected artifact closure commit: `303f8086942572a8c930d8ca07a32ec943c54ed8`.
- At `303f8086`, artifact/checksum/SBOM/provenance/release-governance checks pass. Engineering System run `47585871234` is SUCCESS; lint `47585871097`, Windows `47585870956`, macOS `47585870992`, and TEST R2 `47585860542` are IN_PROGRESS. These are not receipts for this new Phase 48 code.

## Exact residual IDs

- Phase 48: track new report before regenerating checksums; run artifact closure, commit/push, and collect exact-head lint, Windows, macOS, Engineering System, and TEST-only R2 receipts.
- A1–A15 independent full review/provenance; N-002 full exception disposition; N-003; N-006; all 244 baseline behavioral proof rows remain OPEN/PARTIAL.
- MHJ-0..5 native/client/transport acceptance; HSI-0..4 product-origin/cookie/WebSocket acceptance; PKG-0..5 exhaustive install/update/rollback and migration acceptance; P-1/P-4; H-1/H-2/H-5; final full non-Docker suite, retro replay and single-HEAD final gate remain OPEN/PARTIAL.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

**Next action:** stage the new tracked report, regenerate and verify artifacts/checksums, then commit/push this code batch and continue independent review. No merge, stable publication, release, production action or permission change.
