# Structural hardening product-wide — Phase 71 (2026-12-06)

## A1 current-head refresh

- Re-ran the public malformed Basic OAuth regression against source HEAD `68ab394c5999f3f52fe9ebe7c6d0ed7a05842740` using the corrected PATH `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.
- RED history/root fix: ledger A1 records the malformed Basic OAuth HTTP-handler defect and its corrective implementation. This phase is a current-source revalidation only; it introduces no code change and does not claim full A1/N-003 closure.
- GREEN: `PublicMcpEndpointTests.test_malformed_basic_oauth_credentials_get_controlled_error` PASS 1/1 in 1.756s using its isolated loopback fixture and installed `/usr/sbin/nginx`; it asserted controlled 401 `invalid_client` and no warning log. The first invocation without ordinary loopback approval was denied at socket creation before setup; the approved retry completed normally. No host nginx service/config was touched.

## Exact residual IDs after Phase 71

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A2–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial. A1 has focused current-source evidence but remains within terminal review.
- F-014/F-015/F-012 final exact-HEAD reconciliation; MHJ-0..5 native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client and full-suite evidence gaps; HSI-0..4 authenticated product-app acceptance; PKG-0..5 terminal consumer/install/update/rollback acceptance; P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hashes and final exact-head gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
