# Structural hardening product-wide — Phase 77 (2026-12-06)

## Independent cross-review of Claude commits

Reviewed the requested four commits without changing the implementation:

- `7c4ca228fb4a383a94abf58e57f176b9c19141e`: `validate_test_namespace` restricts package manifests to `test/pr-339/<40 lowercase hex>/<positive run id>` and binds source SHA before network access. Both the manifest consumer and object downloader use a no-redirect opener; partial downloads are removed on redirect/failure. The local TLS regression verifies a redirect target receives no request, and consumer output is published by same-filesystem rename only after verification. No actionable design defect found.
- `35fce266`: generated SHA256SUMS refresh for the package change; no handwritten behavior.
- `1fc8c94cd2d4bfe329142c5096aac8a5dec3be91`: Bridge validates spool-retention configuration before worker/listener startup; ControlPlane skips startup recovery on the invalid setting to preserve prior result rows. Job admission denies malformed server/agent caps and forged direct `exec` internal arguments before reservation/queue writes, and combines Server/Agent/optional Rule limits using the minimum. The original synchronous path remains 30 seconds. Regressions cover startup refusal, state preservation, audit/no reservation and malformed inputs. No actionable design defect found.
- `fee075e3`: generated artifact refresh for the preceding code; no handwritten behavior.

Current exact-head evidence on `ac2fb276bc20b5a6701d353826713ebe0619594e`:

- Engineering System run `47605914541`: SUCCESS.
- Lint workflow `47605914353`: Fast deterministic PR gate SUCCESS. The full local non-Docker suite was SKIPPED by workflow policy, not counted as PASS.
- macOS client `47605914355`: SUCCESS; Windows client `47605914397`: SUCCESS including Windows PowerShell 5.1 and 7.
- TEST-only package distribution R2 workflow `47605909191`: SUCCESS. Linux package build/upload, official HTTPS download and size/SHA verification, online Server bootstrap, stable sentinel absence, hygiene and receipt retention all passed; Windows and macOS TEST consumers passed. Receipt artifact `15968729610`, digest `5bc19ca4001f3cc4e6419390d720d0f340c393edcafad80637dce17ba090813d`, namespace `test/pr-339/ac2fb276bc20b5a6701d353826713ebe0619594e/47605909191`.
- Exact-tree `bash tests/test-change-closure-artifacts.sh`: PASS at `ac2fb276`.
- P0 derived synchronization was SKIPPED by policy; Apple Silicon and Docker distro matrix remain NOT_RUN.

## Owner-directed Chromium acceptance attempt

Attempted `chromium --version`; exact error `/bin/bash: line 1: chromium: command not found`, exit 127. `whereis chromium chromium-browser google-chrome` returned no executable paths. The concurrent login/refresh browser test is NOT_RUN; no synthetic PASS is claimed. Continue independent work.

## Exact residual IDs after Phase 77

- HSI-0..4 remain PARTIAL/OPEN: the owner-directed Chromium concurrent-login/refresh test is NOT_RUN due the exact missing executable above; owner-authenticated application origin/redirect/cookie behavior, a 3600-second soak and independent review remain open.
- PKG-4 Server and Agent qualified updater route regressions are current and green; PKG-0..5 terminal acceptance remains PARTIAL/OPEN despite the successful TEST R2 receipt. Stable/official publication is NOT_RUN and remains unauthorized.
- MHJ-0..5 remain PARTIAL/OPEN for external MCP-client, real transport disconnect/restart, remote Agent and platform acceptance, plus PTY/ConPTY capability limits. No unsupported platform is counted as PASS.
- A1–A15 need current-head terminal re-audit; N-002/N-003/N-006, full retro replay and every one of the 244 behavioral proof rows/formal closures remain open/partial.
- P-1/P-4, H-1/H-2/H-5, F-012 final three-OS evidence reconciliation, final current-head non-Docker suite, retirement/restore/package hashes and final same-head gate remain open/partial.
- `pull_request_target` remains BLOCKED_PLATFORM_POLICY. No stable publication, merge/release, production/shared host, permission/auth or frozen-candidate change occurred.
