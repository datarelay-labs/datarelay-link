# Structural hardening continuation — phase 21

## Candidate and scope

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source HEAD: `c6b348a620c3611648f63749e3c08430287b7ea4`.
- PR #339 is the only coordination target. Frozen candidate `5e562292` / PR #338, PRs #331/#332, other workers, lab hosts and installed services were not changed. No merge, release, production, permission, auth or live configuration action occurred.
- Commits in this phase: `c86d7b95` (F-015 hostname compatibility and read-only preflight) and `c6b348a6` (Server/Agent/Rule Async Job timeout caps and Control-stream idle-timeout documentation). Both are pushed to the assigned branch.

## Completed implementation and regression evidence

- F-015: split stored-name syntax normalization from new/changed-input policy; support `.internal`, retain rejection of `.local`, localhost and existing reserved suffixes for new values; preserve legacy values on no-change Server/Agent sync and bundle replay; provide read-only upgrade preflight that warns without modifying rows. RED: unchanged reapply of `legacy.local` incremented `row_version`. GREEN: `python3 tests/test-hsi-service-hostnames.py` PASS 21/21, including the Red/Green regression, reserved-input cases, Agent bundle no-change/new-input denial, and DB mtime unchanged across preflight.
- MHJ timeout policy: async default 3,600 seconds; absolute maximum 86,400; effective limit is the minimum configured Server cap, Agent-local cap, and matching AI Rule cap. Over-cap starts are denied without clamping and record requested value, effective cap and limiting source. Synchronous 30-second `exec_timeout` was left unchanged.
- Server cap: `managed_job_timeout_cap_seconds` in Server `config.json`, controlled by `frp-server-set managed-job-timeout-cap`. Agent cap: `DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS`, default 86,400, read when the local supervisor starts. Rule cap: optional `job_timeout_seconds`, configured by AI Access `job-timeout <seconds|inherit>`, wizard, `show ai-access`, and ConfigurationBundle; additive schema migration preserves old DBs.
- `DRLINK_FAST_PR=1 python3 tests/test-mcp-managed-host-jobs.py` PASS 33 tests, 2 long-duration tests skipped (NOT_RUN). Cap regressions prove Agent=12, Server=10 and Rule=8 each produce a specific DENY/audit record; an 8-second request completes under the Rule cap. A first fast suite run found two expectations that assumed no capability-negotiation request and generic "unsupported" text; those tests/messages were corrected. The focused regressions then passed 5/5 and the complete Fast-mode suite passed.
- `python3 tests/test-configuration-bundle.py` PASS 21/21 including cap round-trip and explicit inherit clearing; `python3 tests/test-v24-bundle-omitted-enabled-preservation.py` PASS 12/12; `python3 tests/test-v24-cli-workflow-semantic-parity.py` PASS 25/25 after the default sandbox denied a loopback port probe before assertions and the same command passed with the ordinary scoped approval; `python3 tests/test-hsi-service-hostnames.py` PASS 21/21; `bash tests/test-public-hostname.sh` PASS all public-hostname checks; `python3 tools/structure_lint.py --check` PASS S1–S7=0; `py_compile` and `git diff --check` PASS.
- Idle timeout docs now explicitly state that `remote_service_idle_timeout_seconds` applies to shared-443 Control streams as well as service passthrough. Prior isolated nginx measurement remains supporting evidence; no host nginx service/config was touched.

## Exact-head GitHub evidence

- F-015 source HEAD `c86d7b9518d6dad726cdf265ad9b9cebb773eaf0`: Windows run `47496787437` SUCCESS, macOS `47496787372` SUCCESS, Engineering System `47496787743` SUCCESS, P0 derived synchronization `47496787360` SKIPPED_BY_POLICY. Lint `47496787359` FAILED only at the final derived bundle closure with `DERIVED_BUNDLE_STALE`; all prior Fast deterministic test steps completed. This exact-head lint is not PASS.
- Source HEAD `c6b348a620c3611648f63749e3c08430287b7ea4` was pushed. Its exact-head workflows and artifact closure are pending the evidence/checksum refresh commit below; no PASS is claimed yet.

## Exact residual IDs and next action

- `F-012`: PARTIAL. Need exact-current-HEAD Linux/Windows PowerShell 5.1+7/macOS receipts for all configured IDNA vectors (ß, ZWJ, uppercase, fullwidth, trailing dots and ideographic dot) across repeat syncs, with zero new requests/revisions/audit churn. Native prior-head results remain non-transferable.
- `F-014`: PARTIAL. Remaining named handoff items include boot-time spool error isolation, job-scoped consume validation, concurrent recover/complete idempotence, output-lost cleanup/audit, retention/environment validation, and remaining crash/readonly/symlink/legacy-row matrix receipts. Re-run only affected cases after fixes.
- `HSI-0..4`: PARTIAL pending repo-native acceptance and independent exact-head audit. Claude's isolated real-nginx/Chromium 24/24 receipt and prior `tests/test-mcp-public-tls-lifecycle.py` 37/37 are retained; generic fixtures do not establish owner-authenticated application cookie, origin, parent-domain or WebSocket behavior.
- `PKG-0..5`: PARTIAL/OPEN. Continue TEST namespace workflow exact-SHA/run identity and consumer/installer/rollback coverage. Stable/official publication remains prohibited; workflow lifecycle changes remain unchanged absent owner authorization.
- `MHJ-0..5`: timeout policy implementation is present, but complete native Windows/macOS/remote Agent, PTY/ConPTY, actual transport/restart/disconnect, four MCP-client and long-duration acceptance remains PARTIAL/NOT_RUN as applicable.
- `A1–A15`: prior source fixes and focused receipts are recorded; repeat current exact-head affected regression set and finish independent N-003 audit before closure.
- `N-002`, `N-003`, retro replay exact-head review and the 244-behavioral-closure proof contract remain OPEN. Ledger inventory remains 244 IDs; strict ratchet is not a substitute for the named behavioral evidence.
- `F-013`: `BLOCKED_PLATFORM_POLICY` for GitHub `pull_request_target`; no bypass and no impact on independent work.
- **Next action:** refresh deterministic derived bundles, `SHA256SUMS`, release metadata and provenance after this tracked phase report; run exact artifact closure, commit/push the refresh, then collect all workflows for that exact HEAD. Continue F-012/F-014/HSI and PKG/MHJ/A audits in the current owner order. Do not write the final-gate file until every required gate has exact-HEAD evidence.
