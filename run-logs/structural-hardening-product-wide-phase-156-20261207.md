# Structural hardening product-wide — Phase 156

## HSI-3 Chromium concurrent session-isolation regression

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `74ab1983` (`Add Chromium HSI session isolation regression`), pushed to PR #339.
- Scope: disposable loopback HTTPS apps on two hostnames, one Chromium profile, no DNS/hosts-file edits and no host nginx/service/config changes. Chromium's test-only certificate-error override means this proves browser cookie isolation, not product certificate validation or nginx SNI routing.

### RED / GREEN evidence

- RED negative control: deliberately set `Domain=hsi.test` on both fixture cookies. `python3 tests/test-hsi-browser-isolation.py` failed as intended: concurrent login succeeded but `refresh_stable=false`, so the expected isolation marker was absent. The test emitted no session values. The fixture change was reverted immediately.
- GREEN: with host-only `Secure; HttpOnly; SameSite=Lax` cookies, `python3 tests/test-hsi-browser-isolation.py` PASS (1/1): concurrent login, three concurrent refresh checks, logout isolation, and no cookie values logged.
- `python3 -m py_compile tests/test-hsi-browser-isolation.py` PASS; `git diff --check` PASS.
- Registered in `tests/run-fast-pr.sh` and `tests/run-all.sh`.
- Exact source SHA: `74ab1983a3d5ea683ba68cbd85f226d46d792c86`. GitHub combined status lookup returned `statuses=[]`; exact-SHA push workflow lookup returned `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

HSI-0, HSI-1, HSI-2, HSI-3, HSI-4 remain PARTIAL/OPEN. This fixture does not exercise authenticated product applications, nginx stream SNI/invalid Host routing, actual refresh/logout endpoints, app-specific redirects/origins, WebSocket behavior, forwarded client-IP compatibility, or the 3600-second idle behavior. P0 #302 terminal acceptance; A1–A15, N-002/N-003/N-006; all 244 behavioral-closure rows (only S4 formally closed); MHJ-0..5; PKG-0..5; ACR/SRE work and UX/CLI acceptance; frozen-candidate full non-Docker test/audit/batch-fix/reverification remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

No frozen candidate, other worktree, deployment, shared host, production, permission, live configuration, merge, Ready, or release action occurred.
