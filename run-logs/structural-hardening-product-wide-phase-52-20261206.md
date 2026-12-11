# Structural hardening — Phase 52

**Date:** 2026-12-06  
**Assigned worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`  
**Source HEAD tested:** `857f435b2c7c68c95ddf5aa131ac18e07e9ae520`

## F-001 corrected-PATH rerun

The Claude audit identified `test_public_import_and_purge_converge_live_frontend_sni` as falsely blocked because the runner PATH omitted `/usr/sbin`, where nginx is installed. I reviewed test references to nginx and sbin networking helpers, then ran:

```text
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py
```

The first attempt ran without escalation. Thirty-four tests completed; three isolated loopback fixtures raised `PermissionError: [Errno 1] Operation not permitted` at socket creation. This was a sandbox denial, not product evidence. Under the owner's ordinary scoped loopback-fixture approval, the identical command exited 0: **37 tests passed in 73.733 seconds**, including the live frontend SNI import/purge test using `/usr/sbin/nginx`.

The suite starts nginx only with a temporary prefix and test-owned files/ports. The host nginx service and configuration were not read or changed. A direct subprocess-reference review found that `test-mcp-public-tls-lifecycle.py` resolves nginx through PATH (hence the corrected environment), while `test-oauth-manual-consent-browser.py`, `test-mcp-public-endpoint-e2e.py`, and `test-frontend-proxy.py` try `/usr/sbin/nginx` before PATH lookup. No direct test shell-out to `ip`, `ss`, `iptables`, or `sysctl` was identified. No test skip, repository PATH change, or synthetic result was used.

## Phase outcome and residuals

F-001's corrected-PATH rerun is verified at exact source HEAD `857f435b`. The initial sandbox-denied attempt is kept distinct from the approved full PASS. This evidence does not close unrelated findings or convert other incomplete acceptance to PASS.

Exact residual IDs: independent A1–A15/N-002/N-003/N-006 review; all 244 baseline behavioral proof rows; MHJ-0..5 platform and transport evidence; HSI-0..4 product-app acceptance; PKG-0..5 terminal acceptance; P-1/P-4; H-1/H-2/H-5; full exact-head non-Docker run, retro replay, current-head F-012 cross-platform receipts, exact-head CI for the evidence commit, and final gate. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

No production or installed service, frozen E2E candidate, other worktree, stable package namespace, credential, permission, merge or release was touched.
