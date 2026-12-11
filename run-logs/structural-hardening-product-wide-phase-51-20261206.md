# Structural hardening product-wide — Phase 51

**Scope:** N-002 exception-disposition review of bootstrap ticket secret selection.

**Base commit:** `560e19ff168f240e68def620546f74d4a0941319`. Phase 51 changes are not yet committed.

## Finding and RED

`server/frp-port-allocator.py::_read_text_secret` converted every `OSError` to an empty string. When a configured token file was temporarily unreadable, `bootstrap_wrap_secret(..., create=True)` mistook that error for “no token” and silently selected/created separate wrap key material.

The new `tests/test-bootstrap-ticket.py::test_unreadable_configured_wrap_token_fails_closed` failed before the fix: the helper returned a fallback secret instead of propagating the fixture `PermissionError`, and created the fallback key.

## Fix and GREEN

- Treat only `FileNotFoundError` as an absent optional secret.
- Propagate other filesystem read errors to stop issuance/recovery before choosing different key material.
- Register the regression in the existing bootstrap-ticket suite.

Receipts on the current source:

- Focused `test_unreadable_configured_wrap_token_fails_closed` — PASS, including no fallback-key creation.
- `python3 tests/test-bootstrap-ticket.py` — PASS.
- `python3 -m py_compile server/frp-port-allocator.py` — PASS.

No secret values were emitted; the regression uses only a temporary fixture token.

## Phase 50 exact-head workflow state

Phase 50 commit `560e19ff168f240e68def620546f74d4a0941319` is pushed. Engineering System `47587538321` is SUCCESS; lint `47587537966`, Windows `47587537984`, macOS `47587538006` and TEST R2 `47587530532` were IN_PROGRESS. These do not qualify Phase 51.

## Exact residual IDs

- Phase 51: track this report, rebuild/verify artifact and checksum closure, commit/push, then collect exact-head lint, Windows, macOS, Engineering System and TEST-only R2 receipts.
- A1–A15 independent full review/provenance; N-002 full exception disposition; N-003; N-006; all 244 baseline behavioral proof rows remain OPEN/PARTIAL.
- MHJ-0..5 native/client/transport acceptance; HSI-0..4 product-origin/cookie/WebSocket acceptance; PKG-0..5 exhaustive install/update/rollback and migration acceptance; P-1/P-4; H-1/H-2/H-5; terminal full non-Docker suite, retro replay and single-HEAD final gate remain OPEN/PARTIAL.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

**Next action:** stage this report, regenerate and verify artifacts, push Phase 51, then continue the independent audit. No merge, stable publication, release, production action or permission change.
