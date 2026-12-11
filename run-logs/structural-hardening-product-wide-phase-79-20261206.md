# Structural hardening product-wide — Phase 79 (2026-12-06)

## Direct/TCP Agent updater and package/H-4 documentation

- Added `DIRECT_TCP_AGENT_UPDATE_RETAINS_ALLOCATOR_HTTPS_ORIGIN` to the updater regression suite. It creates enrolled Direct/TCP state and verifies that the paired Server origin remains on the configured allocator HTTPS port 6099; only WSS remaps to the enrolled public FRP port. The fixture verifies HTTPS-only curl arguments, CA path, exact SHA256SUMS/artifact URLs, checksum verification and successful FRPC install. Curl is a deterministic fixture; no live network/TLS acceptance is claimed.
- An initial negative assertion assumed Direct/TCP should fail closed, which did not match the existing helper contract. Corrected the test to require the configured allocator HTTPS origin.
- RED: temporarily modified `frp_client_server_local_update_origin` so TCP was incorrectly treated like WSS and rewritten to the public FRP port. `bash tests/test-frp-update.sh` failed exactly at `Direct/TCP update did not retain allocator HTTPS port`. Restored the implementation.
- GREEN: after restore, complete `bash tests/test-frp-update.sh` PASS, including Server-qualified and WSS Agent-qualified cases, Direct/TCP allocator route, and all rollback/token/registry cases. `bash tests/test-release-docs.sh` PASS; `bash -n tools/frp-update tests/test-frp-update.sh` PASS; `git diff --check` PASS.
- Documentation bundled with the test change: `docs/PACKAGE_DISTRIBUTION.md` now describes FRP updater origin selection/fail-closed fallback alongside existing R2-4 accumulation and no-cleanup policy. `docs/CONTROL_PLANE_ARCHITECTURE.md` explicitly says the frontend does not terminate or validate service certificates on shared-443 passthrough routes. Existing H-4 exact Control/MCP SAN/CN and wildcard restriction remains.
- Implementation code is from `222edb9428a8de54950b86d0c19eca916204c679`; this phase adds tests and documentation. The new test evidence was run against the current source tree before its report/artifact commits; exact evidence HEAD and CI/R2 will be recorded after push.

## Exact residual IDs after Phase 79

- PKG-4 focused Server, WSS Agent and Direct/TCP updater routing is covered. PKG-0..5 still require terminal producer/consumer, full install/upgrade/rollback and final same-head qualification. TEST R2 success at prior exact HEAD `ac2fb276` is not transferable to the forthcoming evidence HEAD; stable publication remains NOT_RUN/unauthorized.
- HSI-0..4 remain PARTIAL/OPEN: current-source hostname renderer PASS 24/24 and isolated nginx TLS import/purge SNI PASS 1/1; Chromium concurrent login/refresh NOT_RUN (`chromium` command not found, exit 127); owner-authenticated app origin/cookie behavior and 3600-second soak remain open.
- A1–A15 focused exact-source refresh passed at `ac2fb276`, but this evidence commit moves HEAD; N-003/N-006, final A4 behavioral proof, full retro replay and all 244 behavioral/formal closure rows remain open.
- MHJ-0..5 remote Agent, external-client, real disconnect/restart and platform acceptance remain partial/open; PTY/ConPTY support is not claimed.
- P-1/P-4, H-1/H-2/H-5, final current-head non-Docker `run-all.sh`, retirement/restore/package hashes and final same-head gate remain open. `pull_request_target` stays BLOCKED_PLATFORM_POLICY; full non-Docker suite remains NOT_RUN/SKIPPED until its required final run.
- No stable object, production/shared host, frozen candidate, permission/auth state, merge or release was changed.
