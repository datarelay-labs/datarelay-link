# Structural hardening product-wide — phase 34 (2026-12-05)

## Candidate and scope

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`.
- Source candidate at start: `8d7908fb5ca048e80da1ab7a45b46dd18d68010c`, clean and equal to origin.
- Frozen candidate `5e562292` / PR #338 and all other worker/lab state were not touched.
- No product source change was needed in this bounded phase. The phase produced fresh exact-candidate live HSI evidence and an independent bounded handback diff review. It does not close HSI acceptance or any final gate.

## HSI live evidence

- The nginx stream module package `libnginx-mod-stream 1.24.0-2ubuntu7.21` was downloaded and extracted only under `/tmp`; it was not installed. No host nginx service or host configuration was touched.
- `node /tmp/drlink-hsi-browser.js` — exit 0, structured `PASS`. It rendered nginx configuration by importing `lib/frp_frontend.py` from this current worktree, started nginx with loopback-only TLS fixture backends and used Chromium 1248 with one profile and two tabs. Checks covered same-host/different-port cookie collision, separate alpha/beta host-only sessions, refresh/logout isolation, parent-domain collision behavior, WebSocket route to beta, unknown-SNI failure, strict certificate rejection, and port-mode preservation. Cookie values were not printed.
- Scope limitation: backend applications and certificates were disposable fixtures; this does not prove owner-authenticated product-app origin, redirect, or application cookie behavior.
- `python3 tests/test-hsi-service-hostnames.py` — PASS 24/24.
- `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tests/test-mcp-public-tls-lifecycle.py McpTlsLifecycleTests.test_public_import_and_purge_converge_live_frontend_sni` — PASS 1/1 using isolated loopback fixtures.

## Claude handback review

Reviewed commits `7c4ca228`, `35fce266`, `1fc8c94c`, and `fee075e3` for namespace/source/run identity binding, redirect refusal and partial cleanup, retention-setting startup validation, managed-job cap DENY paths, external internal-argument spoof denial, and related tests. No actionable defect was found in this bounded review. The exact tests were previously recorded at `95cb0532`; they were not rerun here, so the review is not a new full-suite claim.

`AUDIT_FINDINGS.md` has no `F-NNN [OPEN]` items at this checkpoint. The independent N-002/N-003/N-006 reviews and H/P audit-plan items remain open.

## Exact-head GitHub state at capture

All listed runs target `8d7908fb5ca048e80da1ab7a45b46dd18d68010c`:

- Engineering System `47520162167`: SUCCESS.
- macOS client `47520161746`: SUCCESS.
- lint `47520161777`: IN_PROGRESS.
- Windows client `47520161786`: IN_PROGRESS.
- Package R2 TEST namespace `47520152559`: QUEUED.
- P0 derived bundle synchronization `47520161761`: SKIPPED by workflow policy.
- Engineering System `pull_request_target` `47520158256`: STARTUP_FAILURE, recorded `BLOCKED_PLATFORM_POLICY`; no workflow bypass attempted.

## Exact residuals

- A1–A15 independent review/provenance, N-002 full disposition, N-003/N-006, and full final-head retro replay.
- All 244 behavioral-closure rows; scanner-shape closure is insufficient.
- HSI-1/H-1/H-2/H-3/H-5 app-specific acceptance and exact final-head evidence.
- MHJ residual native/client/transport acceptance.
- PKG-0..5 exhaustive installer/upgrader/rollback acceptance; current R2 run pending at evidence capture.
- P-1/P-4 cross-platform execution and P-5 revalidation/disposition.
- F-016 exact-head lint/Fast PR gate, non-Docker `tests/run-all.sh`, terminal retirement/restore/package-hash receipts, artifact closure, exact-head CI, and final gate.
- F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file, merge, deployment, stable publication, or release is claimed.
