# Structural hardening — Phase 56

**Date:** 2026-12-06  
**Worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source/test commit:** `0d4f383fcf3f1ad188b7e5ea882296d875532579`

## N-002 sample: best-effort denial response to a disconnected client

Reviewed `server/frp-egress-gateway.py::_send_simple_sock`. Its `except OSError` handles a rejected/disconnected peer that can no longer receive the bounded error response. The gateway has already determined its denial/error outcome; inability to write the response does not authorize upstream traffic or alter policy state.

### RED → disposition → GREEN

- Added `EgressPolicyTests.test_simple_error_response_ignores_disconnected_client_socket`, whose deterministic socket fixture raises `BrokenPipeError` from `sendall`.
- RED: temporarily removed the handler and ran `python3 tests/test-egress-control.py EgressPolicyTests.test_simple_error_response_ignores_disconnected_client_socket`; the test errored with the injected `BrokenPipeError`.
- Restored the existing narrow OSError handler. No production behavior was changed. The sender remains best-effort; callers retain their existing cleanup paths.
- GREEN: focused regression PASS 1/1; `python3 tests/test-egress-control.py` PASS 112/112 in 95.391 seconds with isolated loopback fixtures. Fixture socket `ResourceWarning`s occurred, with zero test failures.
- `python3 -m py_compile server/frp-egress-gateway.py tests/test-egress-control.py` and `git diff --check`: PASS.
- `bash scripts/build-release-artifacts.sh`: PASS on `0d4f383fcf3f1ad188b7e5ea882296d875532579`; native runtime provenance, bundles, 1006-file SHA256SUMS, seven artifact hashes, SBOM/provenance, and release governance passed.

This is a narrow, tested N-002 disposition; the full exception-handler inventory remains open.

## Prior exact-head package/CI receipts (explicitly not transferable to source/test commit above)

At exact prior candidate `370f78b707056d40617e59e174bea0197d06f2f2`, live R2 workflow run `47592104937` succeeded. It wrote 23 objects only under `test/pr-339/370f78b707056d40617e59e174bea0197d06f2f2/47592104937/`; manifest SHA256 `6de1ab28ab87434be18a8d72001675aeda98a6e8cc43b256d516df1a66faf5ce` matched the downloaded manifest. Official HTTPS downloads passed size/SHA checks; Server online bootstrap ran `--help` only; stable channel sentinel returned 404 and no stable write occurred. Secret-hygiene scans reported PASS (1011 files before upload, 1010 for upload output, 1010 for retained receipt); an in-memory scan of the workflow log found zero signature-query, AKIA-key, private-key, AWS/Bearer authorization or unmasked-secret-assignment patterns. TEST receipt artifact `15963377099`, SHA256 `38fa495b76ab67454510d522c9792a5b76c3eb96ed48bc6f7f0734dbffa3980d`, expires 2026-12-13. The Windows and macOS TEST download-consumer jobs both succeeded. The 23 object keys were:

```text
dist/bootstrap-server-core.tar
dist/bootstrap-server.sh
dist/bootstrap-server-online.sh
dist/sbom.spdx.json
dist/bootstrap-client.sh
dist/bootstrap-client.ps1
install-server.sh
install-client.sh
SHA256SUMS
release-manifest.json
windows/install-client.ps1
uninstall-server.sh
uninstall-client.sh
third_party/frp/v0.71.0/QUALIFICATION.json
third_party/frp/v0.71.0/SHA256SUMS
third_party/frp/v0.71.0/LICENSE
third_party/frp/v0.71.0/binaries/frp_0.71.0_linux_amd64.tar.gz
third_party/frp/v0.71.0/binaries/frp_0.71.0_linux_arm64.tar.gz
third_party/frp/v0.71.0/binaries/frp_0.71.0_darwin_arm64.tar.gz
third_party/frp/v0.71.0/binaries/frp_0.71.0_windows_amd64.zip
third_party/frp/v0.71.0/source/frp-4a23aa181c1d7e28eecaa8216024ed753b9d27c8.tar.gz
r2-package-runtime/macos-python-runtime.tar.gz
manifest.json
```

At the same prior `370f78b7` HEAD, GitHub lint, Windows client, macOS client and Engineering System pull-request jobs passed; P0 derived synchronization was skipped by policy. The separate `pull_request_target` workflow remained `startup_failure` / `BLOCKED_PLATFORM_POLICY`, with no bypass. These receipts precede commit `0d4f383f`; exact-head qualification for the new test/artifact candidate is pending its push.

## Exact residual IDs after Phase 56

- `N-002` full exception-handler inventory/disposition remains OPEN; both Phase 55 chmod and this phase's disconnected-client handling are narrow samples only. `N-003` independent A1–A15/MHJ re-audit, `N-006` current-head review, and all 244 baseline behavioral proof rows/formal closure remain OPEN/PARTIAL.
- `F-014` remains PARTIAL for sweeper/consume crash-race coverage, removal-counter crash consistency, production-scale capacity characterization and final independent/exact-head qualification.
- `MHJ-0..5` remain OPEN/PARTIAL for native Windows/macOS/remote Agent, PTY/ConPTY, real transport disconnect/restart and four-client acceptance.
- `HSI-0..4` remain PARTIAL/OPEN for owner-authenticated app cookie/origin/redirect/WebSocket acceptance and final exact-head review.
- `PKG-0..5` remain PARTIAL/OPEN for exhaustive consumer/install/update/rollback acceptance and package-download dependency disposition. The prior exact-head R2 TEST receipt is not evidence for `0d4f383f`; stable/official publication remains NOT_RUN.
- `P-1/P-4`, `H-1/H-2/H-5`, final-head non-Docker suite, retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon native qualification and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.
- No production, shared installed host, live config, permission change, stable publication, merge/release, or frozen-candidate mutation occurred.
