# Structural hardening product-wide — Phase 31 (2026-12-05)

## Scope

Recorded owner-directed HSI shared-443 timeout behavior, exact Control/MCP certificate hostname constraints, and PKG-R2 test namespace accumulation. This phase makes no production, shared-host, lifecycle-policy, workflow-trigger, permission or release change.

## Changes

- Added a regression assertion that the rendered shared-443 nginx stream has one configured idle timeout shared by Control and Remote Service SNI routes.
- Added regression coverage proving wildcard certificates are rejected for the configured Control/MCP hostname validation path.
- Documented exact Control/MCP certificate hostname matching and clarified that backend-owned Remote Service TLS certificates pass through unchanged.
- Documented that shared-443 idle timeout also applies to Control connections.
- Documented immutable per-push R2 TEST namespace accumulation and owner-controlled retention, without adding cleanup or changing workflow triggers.

## Evidence

- HSI hostname/renderer suite: PASS 24/24.
- MCP TLS hostname validation focused case: PASS 1/1.
- Corrected-PATH live frontend SNI lifecycle case: PASS 1/1 under the ordinary narrowly scoped loopback approval. The default sandbox attempt stopped at socket creation before assertions.
- A fresh long Control active-stream fixture could not be started because this runtime lacks `ngx_stream_module.so` at supported paths. No active-stream PASS is claimed. The earlier partial-request timeout probe was invalid as an active traffic test and is excluded from PASS/FAIL product evidence.
- Implementation commit: `796d3a8d`. Exact post-artifact HEAD and GitHub CI will be recorded after the evidence and derived-artifact commits are pushed.

## Residuals

A1–A15, all 244 behavioral rows, remaining MHJ and HSI acceptance, PKG-0..5 exhaustive audit, P-1/P-4, H-1/H-2/H-5, final Fast PR/non-Docker run-all/retirement/restore/artifact closure, and final exact-head CI remain open. Governance `pull_request_target` stays `BLOCKED_PLATFORM_POLICY`. See the Phase 31 section in `structural-hardening-product-wide-ledger.md` for exact evidence and limits.

No final gate, merge, deployment, stable publication or release is claimed.
