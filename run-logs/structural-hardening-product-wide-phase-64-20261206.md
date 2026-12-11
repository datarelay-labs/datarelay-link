# Structural hardening product-wide — Phase 64 (2026-12-06)

## MHJ malformed persisted rule timeout cap

- RED: `test_malformed_persisted_rule_timeout_cap_denies_without_queue_or_reservation` stored a non-integer timeout cap in a matching AI Access rule. Before the fix, `authorize_ai_capability_v24` raised `ValueError` while coercing the rule cap, and tools/call returned an internal-error response instead of a normal audited denial.
- Root fix: validate all matched persisted rule caps as exact integers in 1..86400 before computing the winner. Any invalid cap forces the authorization result to DENY with a reason identifying the affected rule; no cap is silently discarded or treated as inherited.
- GREEN at source HEAD `1fde03fd02eb2c01f68c9484b43831b49022ea61`: malformed-cap regression PASS (no queue row, no active reservation, audit result DENY); existing `test_job_timeout_cap_uses_min_server_agent_rule_and_audits_deny` PASS; `python3 tests/test-v24-ai-job-safety.py` PASS 41/41 in 42.609s with owner-authorized isolated loopback fixtures; structure lint PASS S1–S7=0; py_compile and `git diff --check` PASS.
- The full `python3 tests/test-mcp-managed-host-jobs.py` attempt was interrupted before completion because the suite includes independent 60-second and 300-second jobs. It is NOT_RUN as a complete suite; no PASS is claimed. The timeout-cap focused cases above are the relevant receipts.

## H-4 and R2-4 documentation check

- Existing `docs/CONTROL_PLANE_ARCHITECTURE.md` states that Control/MCP hostname certificates require exact SAN/CN matches, wildcard certificates are unsupported for that control hostname, and shared TCP/443 passes the service TLS stream through to the backend unchanged.
- Existing `docs/PACKAGE_DISTRIBUTION.md` states the exact `test/pr-339/<source-sha>/<run-id>/` namespace, approximately 120–200 MB accumulated per push, no workflow cleanup/lifecycle mutation, and owner-only bucket retention decisions. No doc-only push or bucket/lifecycle change was made.

## Phase 63 exact-head CI snapshot (not transferable)

- Source/evidence HEAD `52083351fd54deef4adbbd4e7e3aabc305c7c38d`: Engineering System run `47598149656` success; macOS run `47598149317` success, including `macos-idna-repeat-sync` and both Linux native target jobs; Windows run `47598149257` had Linux pwsh and PowerShell 7 success while Windows PowerShell 5.1 remained in progress at capture; lint `47598149252` in progress; R2 TEST run `47598140442` had Linux namespace job success and Windows/macOS cross-platform download jobs in progress. P0 run `47598149280` skipped by policy. These receipts belong only to HEAD `52083351` and are not qualification for this new source change.

## Exact residual IDs after Phase 64

- N-002 full exception-handler inventory; N-003 independent A1–A15/MHJ review; N-006 current-head review; A1–A15 terminal exact-head receipts; and all 244 behavioral proof rows/formal closures remain open or partial.
- F-014/F-015/F-012 must be reconciled to the final exact HEAD. MHJ-0..5 retain native Windows/macOS/remote Agent, PTY/ConPTY, transport disconnect/restart, four-client, and complete current-head suite evidence gaps. HSI-0..4 retain authenticated product-app acceptance gaps. PKG-0..5 retain terminal consumer/install/update/rollback acceptance gaps. P-1/P-4 and H-1/H-2/H-5 remain open.
- Final same-head non-Docker `run-all.sh`, full retro replay, retirement/restore/package hash receipts and final exact-head CI/gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY; stable/official publication remains NOT_RUN.
- No frozen candidate, other worker, installed/shared host, production, live configuration, permission, stable publication, merge or release was changed.
