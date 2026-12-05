# Structural hardening product-wide — phase 35 (2026-12-05)

## Finding and fix

During PKG-0/P-2 Zero-Touch download-path review, the generated Windows public-root-trust path used `Net.WebClient`, which followed redirects without an origin check. The entry/private-CA path used the common `EntryDownloadV1` helper, but its constructor set `pinnedOrigin` only when a custom CA was present. As a result, the helper also accepted cross-origin HTTPS redirect destinations when normal platform trust was used.

RED: `WindowsPinnedCaCommandTests.test_public_zero_touch_download_pins_https_redirect_origin` first failed because a public generated script emitted `Net.WebClient`. After routing public downloads through the common request-local helper, the behavioral probe still failed: constructing `EntryDownloadV1(null, initialOrigin)` left `pinnedOrigin` null and accepted `https://cdn.example.test/next` when the initial authority was `https://downloads.example.test`.

Fix in commit `77d9463b`: instantiate the bounded request-local downloader for public and private Zero-Touch paths, keep ordinary OS TLS validation when no private CA is configured, and bind redirect checks to the installer URL's HTTPS authority irrespective of certificate mode. Relative/same-origin redirects remain supported; cross-origin and non-HTTPS targets are rejected before the next request. Existing size/hash/provenance checks and no-execute-before-verification behavior remain.

## GREEN evidence

- Actual generated C# helper compiled and exercised from PowerShell: same-origin target accepted; cross-origin HTTPS target rejected (`CROSS_ORIGIN_REDIRECT_DENIED=PASS`).
- `python3 tests/test-zero-touch-windows-pin.py` — PASS 7/7, 41.373s, using ordinary scoped loopback HTTPS fixture approval. This included valid TLS, wrong CA, tampered package, and insecure HTTP redirect cases.
- `python3 -m py_compile lib/frp_zero_touch.py tests/test-zero-touch-windows-pin.py` — PASS.
- `git diff --check` — PASS.

## Exact residuals

- A1–A15 independent review/provenance, N-002/N-003/N-006 and 244 behavioral proof remain OPEN.
- HSI app-specific origin/redirect/cookie acceptance remains PARTIAL/OPEN; current nginx/Chromium fixture evidence is recorded in Phase 34.
- MHJ native/client/transport acceptance remains OPEN/PARTIAL.
- PKG-0..5 download inventory and install/upgrade/rollback acceptance remain PARTIAL/OPEN; this fix closes one Zero-Touch redirect defect only.
- P-1/P-4 cross-platform execution and P-5 final disposition remain OPEN.
- Commit `77d9463b` requires artifact refresh, exact-head closure, push, exact-head CI and TEST-only R2 verification.
- F-013 remains `BLOCKED_PLATFORM_POLICY`. No final gate, merge, deployment, stable publication or release is claimed.
