# Structural hardening product-wide — Phase 78 (2026-12-06)

## A1–A15 focused exact-source re-audit

Source under test: exact current source HEAD `ac2fb276bc20b5a6701d353826713ebe0619594e`.

- A1: corrected sbin PATH; isolated malformed Basic OAuth regression PASS 1/1 in 2.257s using `/usr/sbin/nginx` and loopback only.
- A2/A6: batch transaction ownership PASS 11/11.
- A3: transition registry PASS 2/2; structural rules-v2 contract PASS 16/16; strict structure scan S1–S7=0.
- A4: exact comparison against the frozen original baseline found all 244 IDs exactly once, zero missing/extra. Every recorded implementation commit resolved, was an ancestor of this source HEAD, and touched the source file named in the ID: zero source/commit mismatches.
- A5: retro manifest verification PASS 35 entries; retro report tests PASS 7/7. Full candidate replay remains open.
- A7–A9: AI claim revalidation PASS 28/28; AI job safety PASS 41/41; authorization equivalence PASS 3/3.
- A10: Server epoch protocol PASS 11/11; Remote Service distributed atomicity PASS 48/48.
- A11: Restore Client inventory PASS 17/17.
- A12/A14: Managed Host retirement PASS 12/12.
- A13: public enrollment listing emitted all named lifecycle/retention markers; enrollment retention policy emitted all F29 PASS markers.
- A15: schema migration transaction boundaries PASS 5/5; AI schema-once PASS 8/8; JSON1 independence PASS 5/5.

Exact-head CI at the same source: Engineering System run `47605914541`, Fast deterministic PR gate `47605914353`, macOS `47605914355`, Windows PowerShell 5.1/7 `47605914397` and TEST-only R2 `47605909191` all SUCCESS. P0 derived synchronization was SKIPPED by policy; full local non-Docker suite was SKIPPED by workflow policy. Exact-tree artifact closure PASS. Neither skipped result is claimed as PASS.

HSI/H-4 current-source checks on the same source HEAD: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-hsi-service-hostnames.py` PASS 24/24; corrected-PATH isolated `McpTlsLifecycleTests.test_public_import_and_purge_converge_live_frontend_sni` PASS 1/1 with installed nginx and no host service/config changes. Existing docs already state exact Control/MCP certificate SAN/CN matching and wildcard rejection at `docs/CONTROL_PLANE_ARCHITECTURE.md:413`, shared Control/service stream timeout semantics/default/configuration at lines 416 and 436, and R2 per-push 120–200 MB TEST namespace accumulation and no cleanup at `docs/PACKAGE_DISTRIBUTION.md:15`. These are current documented constraints, not a browser or one-hour soak receipt.

## Exact residual IDs after Phase 78

- N-003/N-006 independent terminal review and every one of the 244 behavioral proof/formal closure rows remain OPEN/PARTIAL; formal structural rule closure remains only S4.
- A1–A15 focused current-source checks now refreshed. A5 full final-candidate retro replay and A4 behavioral evidence are still open; do not equate tests with final terminal closure.
- F-012 final three-OS receipt reconciliation, F-014/F-015 and N-002 full exception-handler inventory remain open/partial.
- HSI-0..4 remain PARTIAL/OPEN: app-specific origin/redirect/cookie/auth behavior, Chromium concurrent-login/refresh (NOT_RUN: `/bin/bash: line 1: chromium: command not found`, exit 127), 3600-second soak and independent review.
- MHJ-0..5 remaining platform/remote-Agent/real-disconnect/external-client evidence and PTY/ConPTY support boundary remain open/partial.
- PKG-0..5 terminal acceptance remains partial despite exact-head TEST R2 PASS; R2-4 and H-4 docs must accompany a future necessary code commit, as requested.
- H-1/H-2/H-5, P-1/P-4, final current-head non-Docker `run-all.sh`, retirement/restore/package hashes and final exact-head gate remain open.
- `pull_request_target` remains BLOCKED_PLATFORM_POLICY. Apple Silicon and Docker distro matrix remain NOT_RUN. No stable publication, merge/release, production, shared host, permission/auth or frozen-candidate effect occurred.
