# Product-wide structural hardening — Phase 16 continuation

## Scope and state

- Bound worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`; starting HEAD `36b79c4befe0edf627bbcb798e83825216eb66bf`.
- Implementation commit: `83d66b8270bd61df06e41219da1496487d74c518`, pushed to the existing PR #339 branch. Frozen candidate `5e562292` / PR #338, PRs #331/#332, other worktrees, installed nginx service/config, production and live hosts were not touched.
- Implemented single443 shared-443 Remote Service TLS passthrough routing behind `remote_service_sni_enabled: true`. Default remains off; DNS control hostname is required. Unknown/absent SNI has no upstream. Existing port-based routing remains unchanged. Committed service hostname/enable/port changes schedule a frontend refresh; batched changes refresh once after commit.
- nginx stream module installation is conditional on explicit opt-in, and only package-manager install paths are used by the installer. Backend TLS remains end-to-end; service applications must enforce HTTP Host/SNI binding when required by their own policy.

## Validation receipts

- `python3 tests/test-hsi-service-hostnames.py` -> PASS 15/15.
- `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py` -> PASS 37/37. Initial sandbox run denied three local socket fixtures; same suite was approved and rerun successfully. The public import/purge frontend SNI test ran with nginx discoverable at `/usr/sbin/nginx`; no host nginx service/config was touched.
- `bash tests/test-server-install-config.sh` -> `SERVER_INSTALL_CONFIG_TEST=PASS`.
- `python3 tests/test-frontend-proxy.py` -> PASS; it required normal approval for isolated ephemeral loopback fixtures.
- Python compile, `bash -n install-server.sh`, and `git diff --check` -> PASS.
- `python3 tools/structure_lint.py --check` -> PASS, S1–S7=0.
- `./scripts/build-release-artifacts.sh` -> PASS; manifest/SHA256SUMS/SBOM rebuilt from pre-batch source HEAD `36b79c4b`.
- `bash tests/test-change-closure-artifacts.sh` at source HEAD `36b79c4b` -> PASS: derived bundle parity, SHA256SUMS parity, release manifest provenance/order, and `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. Sandbox initially blocked temporary worktree metadata creation; same validation passed after ordinary Git metadata approval. At pushed implementation HEAD `83d66b82`, exact-HEAD workflows 47470625722 (Engineering System), 47470625411 (lint), 47470625380 (Windows), 47470625450 (macOS) were IN_PROGRESS at last fetch; 47470625417 (P0 derived synchronization) was SKIPPED by policy. Engineering System run 47470625722 later completed SUCCESS; lint/Windows/macOS were still running at last fetch. Exact-HEAD artifact closure found SHA256SUMS stale after the report/ledger update; refresh and rerun required. Run 47470624453 (pull_request_target Engineering System) had startup_failure and is not counted as a pass.
- Generic browser fixture receipt from the prior continuation: one Chromium profile, two loopback TLS backends; same-host cookie collision reproduced, distinct host-only cookies independent, parent-domain collision reproduced, WSS selected backend B, strict TLS rejected untrusted certificate, unknown SNI failed closed, port mode preserved. Fixture is synthetic and does not close product app acceptance.

## Exact residual IDs

- HSI-0 PARTIAL: generic cookie collision reproduced; actual Remote Service app-route behavior open.
- HSI-1 PARTIAL: opt-in exact-SNI passthrough and lifecycle refresh implemented; product deployment/DNS conflict validation and actual backend Host/SNI enforcement open.
- HSI-2 PARTIAL: restore/rollback value acceptance and broader native lifecycle evidence open.
- HSI-3 OPEN: same-profile browser acceptance through actual product route/app, negatives and real WebSocket acceptance open.
- HSI-4 OPEN: exact-HEAD CI and independent audit/final HSI acceptance open.
- A1–A15, N-002, N-003 and 244 behavioral closure remain subject to current exact-HEAD evidence; MHJ-0..5 retain the prior platform/transport/client gaps; PKG-0..5 remain sequenced after HSI. No full gate is claimed.

## Next action

Refresh SHA256SUMS, rerun exact-HEAD artifact closure, then poll remaining CI and resume independent A/MHJ/HSI residuals. Do not start PKG before HSI acceptance.
