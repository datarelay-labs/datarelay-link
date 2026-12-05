# Product-wide structural hardening — Phase 17

## Scope and starting state

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`.
- Starting HEAD: `198d3511b1aca7030ee21c43bd6f1fd26ea42b55`, clean and synced with origin.
- Owner priority: complete HSI acceptance first; then PKG-R2, remaining MHJ, A1–A15 re-audit and final gate. Frozen candidate `5e562292` / PR #338 and PRs #331/#332 were not touched.

## HSI database validation batch

- RED: added `HsiServiceHostnames.test_control_and_reserved_hostnames_are_rejected_before_database_write`; before the fix, four subcases accepted `CONTROL.EXAMPLE.COM.`, `localhost`, `api.localhost`, and `api.internal`. The first accepted value changed the service-row count from 0 to 1.
- Root cause: hostname normalization validated DNS syntax only, and `set_published_service` compared only other service rows. A hostname colliding with server control endpoints could persist and fail later when frontend config was rendered.
- GREEN: commit `67e34c1b` validates reserved/internal DNS suffixes in the common hostname normalizer and compares normalized submitted hostnames with server public/control, bootstrap and MCP TLS hostnames inside the authoritative setter before row writes. Existing service hostname uniqueness and DB unique index remain intact.
- `python3 tests/test-hsi-service-hostnames.py HsiServiceHostnames.test_control_and_reserved_hostnames_are_rejected_before_database_write` -> PASS 1/1 after fix.
- `python3 tests/test-hsi-service-hostnames.py` -> PASS 16/16.
- `python3 tools/structure_lint.py --check` -> PASS, S1–S7=0.
- `python3 -m py_compile lib/frp_hostname.py lib/drlink_control_plane.py tests/test-hsi-service-hostnames.py` -> PASS.
- `git diff --check` -> PASS before commit.
- `./scripts/build-release-artifacts.sh` -> PASS; bundles, release manifest, SHA256SUMS, SBOM, and release governance all verified with source stamp `67e34c1bb8308c4a92c68d9bd83bc25f8d2dd8cf`.
- `scripts/verify-sha256sums.sh` -> PASS (965 files).
- `bash tests/test-change-closure-artifacts.sh` was attempted and stopped at its detached-worktree setup: `fatal: could not create directory of '/home/aella/datarelay-link-dev/.git/worktrees/repo': Read-only file system`. No retry through another route; this closure test is NOT_RUN for this candidate.

## Proxy-protocol and IDNA review

- Proxy review: current nginx HTTP locations set `X-Forwarded-For` and `X-Real-IP` to `$remote_addr`; the MCP Bridge accepts forwarded addresses only from its loopback proxy peer (`lib/frp_client_registry.py`). Shared-443 service routing is opaque TLS passthrough, so HTTP headers cannot carry source address without TLS termination. No `proxy_protocol` directive or FRP receiver configuration exists in the generated paths. Enabling PROXY protocol would require compatible receiver support on every hop and explicit opt-in. Default compatibility is verified by `tests/test-hsi-service-hostnames.py` asserting no `proxy_protocol` directive in both port mode and shared-443 mode.
- `python3 tests/test-hsi-service-hostnames.py` -> PASS 16/16 after the default-off assertions.
- IDNA RED probe: `pwsh -NoProfile` loaded Windows V24 functions and reported `CURRENT_VS_SERVER_CANONICAL_EQUAL=False` for current `faß.de` against server canonical `fass.de`.
- Differential probe: Python's server IDNA2003 codec maps `faß.de` to `fass.de` and `ς.gr` to `xn--4xa.gr`; local PowerShell 7 `IdnMapping` maps them to `xn--fa-hia.de` and `xn--3xa.gr` respectively. The matching simple `bücher.example` vector does not cover the divergence. Do not ship client-local IdnMapping as the fix; server-canonical echo comparison remains OPEN.
- RED/GREEN Linux sync regression: `RemoteServiceUpsertNoChurn.test_idna_hostname_repeat_sync_uses_server_canonical_value_without_revision_churn` first hit sandbox loopback denial before assertions, then passed 1/1 through ordinary scoped loopback approval. Full `python3 tests/test-remote-service-upsert-no-churn.py` passed 10/10. The second `BÜCHER.Example.` / punycode sync created no revision, row-version change or snapshot.
- `pwsh -NoProfile -File tests/windows/test-v24-managed-remote-service-requests.ps1 -HostnameOnly` -> PASS (PowerShell 7 on Linux only; not native Windows PS 5.1/7 evidence).
- Related unaffected regression suites: `python3 tests/test-v24-restore-client-inventory.py` PASS 17/17; `python3 tests/test-v24-unified-disaster-recovery.py` PASS 11/11.

## Residual IDs

- HSI-0 remains PARTIAL: generic browser cookie collision is proven; actual Remote Service app-route session behavior is not.
- HSI-1 remains PARTIAL: opt-in exact-SNI passthrough exists and the default-off PROXY protocol/client-IP forwarding behavior is documented/tested; backend Host/SNI enforcement, comprehensive negative live nginx stream cases and product acceptance remain.
- HSI-2 remains PARTIAL: set-time normalized duplicate/reserved/control-host rejection now has RED/GREEN evidence. Restore/rollback value acceptance and cross-platform lifecycle evidence remain.
- HSI-3 remains OPEN: required same-Chromium-profile two-service application login/refresh/logout and independent cookie acceptance remain.
- HSI-4 remains OPEN: full exact-HEAD required CI and independent audit remain.
- F-012 server-canonical echo implementation and Linux/Windows/macOS repeated-sync evidence remains OPEN; the PowerShell 7 IDNA mismatch is now reproduced.
- PKG-0..5, MHJ-0..5 residuals, A1–A15 independent re-audit, N-002/N-003 and the 244 behavioral-closure contract remain open as recorded in the ledger.

## Next action

Continue HSI in owner order: F-012 canonical server-value comparison and repeat-sync tests, then PROXY protocol compatibility/default review, idle timeout review, isolated live nginx stream test, and Chromium application-session test. No final gate is claimed.
