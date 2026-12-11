# Structural hardening product-wide — Phase 80 (2026-12-06)

## HSI and R2 TEST distribution exact-source acceptance refresh

- Exact source HEAD: `0854f50dadb417a27e7f737703e3e91946490070` (branch `feat/structural-hardening-product-wide-20261204`). No source files changed for this evidence run.
- Service hostname regression: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-hsi-service-hostnames.py` PASS 24/24.
- Public certificate lifecycle regression: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py McpTlsLifecycleTests.test_public_import_and_purge_converge_live_frontend_sni` PASS 1/1. An initial ordinary sandbox attempt failed before fixture setup at Python loopback socket creation (`PermissionError: [Errno 1] Operation not permitted`); the same test passed on its normal scoped loopback approval retry. The test used installed `/usr/sbin/nginx`; no host service or config was touched.
- Rendered the nginx stream fixture from the exact source checkout's `lib/frp_frontend.py`. It ran with the pre-existing nginx stream module loaded by absolute path and temporary prefix/backends under `/tmp/hsi-exact-0854f50d`. Chromium for Testing `156.0.8078.4` used a fresh test-only profile and browser host rules mapping `.test` names to loopback. The real nginx/Chromium/curl/OpenSSL fixture reported PASS 25/25:
  - Separate service TLS leaves selected by SNI and strict hostname checks; unknown, absent, and IP-literal SNI closed; Control SNI/Host mismatch returned 421; matching Control route returned its fixture 404.
  - Two TLS services routed independently, legacy port mode remained reachable, and opaque service Host did not change the selected SNI backend.
  - Chromium performed concurrent login in two tabs, refreshed both sessions, held separate host-only HttpOnly/Secure cookies, logged out service A while service B stayed authenticated, and completed a WebSocket echo through shared 443.
  - The same-host/different-port legacy fixture reproduced shared cookie scope, demonstrating the condition HSI addresses.
- Result JSON SHA-256: `09f20ba7222eae77feedbe895f23c9b9536adf0846ea89476b52cac7329e427e`. Cookie values are omitted from tracked evidence.
- Rebound the structural inventory at the same current source: original frozen baseline `5e5622925d0a77e88b4e404f345cd22b2cf4755c` has 244 IDs; ledger has 244 unique IDs, zero missing/extra. All 25 distinct implementation commit references resolve to commits ancestral to this HEAD, and each row's implementation commit touches its recorded source path (zero mismatches). `python3 tools/structure_lint.py --check` PASS, S1–S7=0.
- This is ledger/provenance and scanner evidence only; it does not establish the 244 behavioral proof rows or formal closure. Only S4 is formally closed under the existing proof contract.

## Exact-head F-012, R2 and Server consumer results

- GitHub exact-source checks for `0854f50dadb417a27e7f737703e3e91946490070`: Engineering System PR `47609316908` SUCCESS; lint `47609316625` SUCCESS (Fast deterministic PR SUCCESS; full local non-Docker suite SKIPPED); Windows `47609316585` SUCCESS; macOS `47609316591` SUCCESS. P0 synchronization `47609316588` SKIPPED. `pull_request_target` `47609315204` remains `BLOCKED_PLATFORM_POLICY` due `startup_failure`; no bypass was attempted.
- F-012: native Windows PowerShell logs report all 21 hostname vectors passed; the full PS 5.1 and PS 7 jobs and Linux pwsh cross-language job passed. Native macOS `python3 tests/test-remote-service-upsert-no-churn.py` completed 12/12, and the native macOS update rollback check passed.
- Live TEST R2 run `47609310675` SUCCESS, exact namespace `test/pr-339/0854f50dadb417a27e7f737703e3e91946490070/47609310675/`, manifest SHA-256 `a0afefa87c578c38413bb0faa6913d07e85483cb9662531c16c511aa0764e4cb`, 22 objects. Linux upload/read-back and official-domain download/size/SHA verification, Windows/macOS consumer downloads, online bootstrap help, receipt secret-hygiene scans and stable 404 sentinel all passed; stable publication was not attempted. Scanned run logs for R2 signature parameters, AKIA IDs, private-key headers, AWS Authorization and bearer Authorization: zero matches. Receipt artifacts are listed in the ledger.
- Actual read-only R2 Server installation used the same namespace in `/tmp/drlink-r2-install-0854f50d.0MknEA`, with `FRP_SERVER_TEST_ROOT` isolating system paths and systemd. The online bootstrap exit was 0; it verified downloaded package digests, reconstructed the installer, and installed current `SOURCE_HEAD=0854f50dadb417a27e7f737703e3e91946490070`. The current same-source `--upgrade` was idempotent (`Update: not needed`, `State mutation: NO`). A restart-failpoint probe likewise stayed a no-op and is NOT rollback evidence. The install log hash is `ac96e02a13bd611658925ffd6c0ddbae1837e60ed7029802d6904f7e54e9347b`; scans returned zero token-like assignments, private-key headers and signed URL markers.

## Limits and exact residuals

- HSI-0..3 remain PARTIAL: fixture authentication is synthetic and does not exercise owner applications, parent-domain cookies, fixed redirects/base URLs, or authenticated refresh/idle behavior. No actual browser user credentials or app were used.
- HSI-4 remains PARTIAL: the generated stream config uses 3600 seconds and the prior 60-second active/idle fixture is recorded in Phase 74; a real 3600-second soak was NOT_RUN.
- No PROXY protocol opt-in or backend client-IP forwarding mode was enabled. Opaque TLS passthrough continues to prevent HTTP header injection by nginx.
- At report time on `0854f50d`, Engineering System and macOS were SUCCESS; lint/Fast PR, Windows, and TEST R2 were IN_PROGRESS; P0 synchronization was SKIPPED by policy. These are not final exact-head conclusions until the runs finish.
- No DNS, installed/shared host, production, host nginx service/config, frozen candidate, stable R2 path, or other worktree was changed.

## Residual IDs after Phase 80

- HSI-0..4: app-specific origin/cookie/redirect/refresh acceptance and 3600-second soak remain open/partial.
- H-1/H-2/H-5: only the isolated browser fixture behavior listed above is covered; owner app acceptance remains open.
- P-1/P-4: cross-platform execution/rollback review remains open pending exact current workflow results and complete acceptance.
- A1–A15/N-002/N-003/N-006: focused current-source rechecks exist, but full independent review/provenance and 244-row behavioral/formal closure remain open.
- MHJ-0..5: remote Agent, native/external-client, transport disconnect/restart and final same-head acceptance remain partial.
- PKG-0..5: full install/update/rollback and exact final-head acceptance remain partial; official/stable publication remains NOT_RUN/unauthorized.
- P-1/P-4: exact-head Windows client suite passed 68 checks including update rollback; native macOS rollback passed. Actual R2 downloads on both OSes passed. R2 package install/update/rollback on native Windows and macOS remains open; the Linux same-SHA update was a no-op and no rollback claim is made.
- F-014 residual crash/recovery races and complete final exact-head qualification remain open as recorded in the ledger.
- Full non-Docker `run-all.sh` from scratch, complete retro replay, final retirement 12/12, restore 17/17, package hashes and final exact-head gate remain outstanding. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; no waiver is implied.
