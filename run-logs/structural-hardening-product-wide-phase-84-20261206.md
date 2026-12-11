# Structural hardening product-wide — Phase 84 (2026-12-06)

## A3 structural analyzer: broad exception success reporting

| Requirement | Domain | Disposition | Invariant | RED → GREEN evidence | Source/evidence | Residual |
|---|---|---|---|---|---|---|
| A3 / S6 analyzer coverage | Structural ratchet and exception handling | FIXED (narrow rule extension; no product exception was removed) | A broad exception handler that logs a warning/error and then returns literal `True` is reported by S6; fail-closed predicates that return `True` without an affirmative failure warning are not treated as success reports | RED: `python3 -I tests/test-structure-lint.py StructureLintRules.test_s6_broad_handler_must_not_report_success_after_failure` failed because the old scanner returned no S6 finding. GREEN: the focused class passes 13 tests, including the warning-then-success negative and fail-closed-true clean cases. `python3 tools/structure_lint.py --check` PASS (S1–S7 zero); `python3 -I tests/test-structure-lint.py` PASS 15/15; `python3 -I tests/test-structure-lint-rules-v2.py` PASS 16/16. Existing rules-v2 cases verify non-first `status` assignment and SQL `COMMIT` detection. | Analyzer version 6; baseline adoption exposed four candidates, reviewed in `ControlPlane._legacy_unmigrated` (2), `legacy_restrictive_unmigrated`, and `frp_ctl_repl._looks_secret`. Each returns `True` to preserve a restrictive/fail-closed decision; none logs a warning/error that claims a failed operation succeeded. Narrow regression preserves these semantics. The four reviewed false-positive entries were pruned after the behavior-specific test; no product code, allowlist, waiver, or closure rule changed. | S6 remains open under the behavioral proof contract; no formal rule closure is claimed. A1–A15 terminal review, N-003/N-006, all 244 behavioral rows, MHJ/HSI/PKG acceptance and final exact-head gate remain open. |

## Current-source targeted re-audit

Tested source/artifact HEAD: `1703d5529adc0d2d862197cce05586692fc97ece` (fix commit `16389256dac526660dfdbdeb189589209dbccc2f`, artifact refresh `1703d552`).

| Area | Receipt on `1703d552` | Result |
|---|---|---|
| A1 | `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 -I tests/test-mcp-public-endpoint-e2e.py PublicMcpEndpointTests.test_malformed_basic_oauth_credentials_get_controlled_error` | PASS 1/1; installed `/usr/sbin/nginx`, loopback fixture only |
| A2/A6 | `python3 -I tests/test-batch-transaction-ownership.py` | PASS 11/11 |
| A5 | `python3 -I tests/test-retro-detect-report.py`; `python3 tools/retro_detect.py --verify-manifest` | PASS 7/7; manifest 35 entries |
| A7–A9 | `python3 -I tests/test-v24-ai-claim-revalidation.py`; `python3 -I tests/test-ai-access-eval-equivalence.py`; `python3 -I tests/test-v24-ai-job-safety.py` | PASS 28/28, 3/3, 41/41. Loopback suites required the normal scoped sandbox approval after the initial exact bind denial. |
| A10 | `python3 -I tests/test-server-epoch-protocol.py`; `python3 -I tests/test-v24-remote-service-distributed-atomicity.py` | PASS 3/3 and 48/48 |
| A11 | `python3 -I tests/test-v24-restore-client-inventory.py` | PASS 17/17 |
| A12/A14 | `python3 -I tests/test-v24-managed-host-retirement.py` | PASS 12/12 |
| A13 | `bash tests/test-show-enrollments.sh`; `python3 -I tests/test-enrollment-retention-policy.py`; `python3 -I tests/test-enrollment-retention-recovery-guidance.py` | PASS; all named public enrollment and F29 retention markers; recovery guidance 4/4 |
| A15 | `python3 -I tests/test-schema-migration-transaction-boundaries.py`; `python3 -I tests/test-ai-jobs-schema-once.py` | PASS 5/5 and 8/8 |
| A4 inventory/provenance | Compared frozen baseline IDs and row commit bindings to the tracked ledger at `1703d552` | 244/244 baseline IDs present; zero missing; all baseline rows have domain/disposition/invariant/test/commit/evidence fields; 20 additional audit/roadmap rows are separately tracked. All 25 distinct implementation commits resolved, are ancestors of this HEAD, and touch the source file named by their ledger row; zero mismatches. |
| HSI-0..4 code contract | corrected-PATH `python3 -I tests/test-hsi-service-hostnames.py`; read current renderer and Control Plane architecture | PASS 24/24. Shared stream defaults keep `proxy_protocol` off and tests assert that in both stream and port modes. HTTP reverse-proxy `X-Forwarded-For`/`X-Real-IP` use nginx `$remote_addr`; Bridge trusts these only from its loopback peer. Opaque TLS passthrough cannot add browser IP headers, and enabling PROXY protocol would require compatible receivers at each hop; docs state that limitation. This is a compatibility review, not app-level real-client-IP acceptance. |
| HSI-1/2/3, H-1/H-2/H-5 fixture | Isolated `/tmp/hsi-structural-1703d552` using current `lib/frp_frontend.py`, installed nginx stream module, generated certificates, loopback backends and cached Chromium 1248 | PASS 25/25. Strict per-host SNI certificates, unknown/absent/IP SNI closure, Control SNI/Host mismatch 421, matching Control route, two services and legacy port route; Chromium one-profile concurrent login, refresh, host-only/HttpOnly/Secure/expiring cookies, reload persistence, logout A while B remains authenticated, WebSocket and same-host/different-port cookie-collision reproduction. Value-free receipt SHA-256 `66cf5f45f925e858c99643368a9330d75e13c92756cb1e67f570999b61a5b5cd`. Browser profile, raw CDP output, and generated private keys were removed. Fixture apps are synthetic; authenticated partner-app origin/cookie/redirect behavior remains open. |

Exact-head GitHub workflow results for `1703d5529adc0d2d862197cce05586692fc97ece`:

- Engineering System PR run `47642065472` SUCCESS; lint/Fast PR run `47642065086` SUCCESS; Windows client run `47642065108` SUCCESS (PowerShell 5.1, PowerShell 7, Linux pwsh cross-language); macOS client run `47642065156` SUCCESS (macOS IDNA repeat-sync, Linux arm64/x86_64 native); TEST-only R2 run `47642055294` SUCCESS (Linux TEST namespace upload plus Windows/macOS downloads).
- P0 derived sync run `47642065079` SKIPPED by policy. Apple Silicon job was skipped by the runner guard. Distro, retro-detection, and v2.4 complete non-Docker jobs were skipped by workflow policy; none are PASS receipts.
- `pull_request_target` Engineering System run `47642061952` ended `startup_failure`, retained as `BLOCKED_PLATFORM_POLICY`; no workflow workaround or policy change.
- This exact candidate remains a Phase 84 checkpoint, not the final candidate: full `tests/run-all.sh`, full retro replay, final 3,600-second soak, owner-authenticated app acceptance, and the final same-HEAD gate are still required.

### Residual IDs after Phase 84

- A3/S6: targeted analyzer blind spot fixed and regression-tested; formal structural closure remains only S4.
- A1–A2, A4–A15: retain Phase 78 focused evidence but remain subject to final exact-head independent re-audit and N-003/N-006 disposition.
- All 244 baseline rows remain individually tracked and their prior row-level dispositions are unchanged; only the existing S4 formal rule closure stands. No row is closed by this analyzer change.
- MHJ-0..5, HSI-0..4, PKG-0..5, F-014/F-012, P-1/P-4, retro replay, retirement/restore/package checks and final exact-head qualification remain as recorded in Phase 83.
- No E2E, external UI, native Apple Silicon, Docker distro, production, shared host, merge, release, permission or stable-publication action was performed in this phase.
