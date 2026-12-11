# Structural hardening product-wide — Phase 173

## HSI-2: execute the live frontend SNI lifecycle test with the corrected PATH

- Candidate source SHA: `b8a4a489a5f86cd726cf5aaac5d7dda7041a30c8`.
- The prior “nginx missing” result was a PATH defect. nginx is installed at `/usr/sbin/nginx`.
- Exact command: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py McpTlsLifecycleTests.test_public_import_and_purge_converge_live_frontend_sni`.
- Result: PASS, one test in 2.706 seconds. The test started its isolated nginx process, imported and activated the test certificate, then purged the test TLS state. It used loopback fixtures only; no host nginx service or configuration was touched.
- A first test-selector invocation named the old class and failed at unittest selection before running any test. The current class is `McpTlsLifecycleTests`; the corrected invocation above is the actual test receipt.
- PATH review: identified relevant shell-out coverage for `nginx`, `ip`, and `ss`. The IP/SS matches in the inspected shell tests exercise fixture/parser behavior; nginx test helpers either use `/usr/sbin/nginx` directly or resolve via PATH. No other test was classified environment-blocked from this bounded scan.

## Exact residual IDs

- HSI-0..4 remain open as integrated acceptance. In particular: invalid SNI/Host denial, existing port-based service regression, configurable 3600-second idle timeout, and actual Chromium product-flow acceptance remain unproven.
- SRE-1 native concurrent lifecycle race, interrupted-operation boundaries, Windows/macOS parity and full acceptance; SRE-3 remaining role dispatch/lifecycle integration.
- ACR-1 external public-doc review; ACR-2 remaining runtime/caller convergence; ACR-3 real applicable user outcomes; ACR/SRE-4; CLI simplification; Remote Service UX; CLI-DISC-001..008; A1–A15 independent audit; N-002/N-003/N-006; F-014/F-012; all 244 behavioral rows (only S4 formally closed); MHJ-0..5; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded: Docker, Web UI, Universal AI Access Gateway, SRE-2 / Dual-role Legacy Recovery.

No full suite, exhaustive audit, artifact refresh, shared-host action, merge, Ready, deployment or release was performed.
