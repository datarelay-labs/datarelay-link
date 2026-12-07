# Structural hardening product-wide — Phase 115

## Candidate qualification checkpoint

Candidate tested: `d2bf88f9fe6c238072f1fe87358fadb6baccce65` on `feat/structural-hardening-product-wide-20261204` (PR #339, draft). Worktree was clean at the start of this checkpoint.

- `bash tests/run-fast-pr.sh` — exit 0, `FAST_PR=PASS` on the exact candidate SHA. This executed the repository Fast PR contract once after the derived bundle refresh. No tests were rerun after this result.
- GitHub Actions workflows for the exact SHA: `Engineering System` run `47723487838` SUCCESS; `lint` run `47723487523` SUCCESS; `windows-client` run `47723487575` SUCCESS; `macos-client` run `47723487499` SUCCESS. `P0 derived bundle synchronization` run `47723487525` SKIPPED by policy. The skipped P0 workflow is not a PASS.
- Within Fast PR, actual ChatGPT and Claude external owner/UI E2E statuses were `NOT_RUN` with the suite's explicit external-UI authentication reason. Native Apple Silicon runtime qualification was skipped by the host guard (`NOT_RUN`). No shared host, deployment, production, live config, permission/auth, merge, Ready, or release action occurred.
- The exact-head local public command oracle `drlink help commands` was read-only and returned the installed Agent surface. Server live inventory, AI Access rule inventory and public `?` live-role behavior have not been exercised; no user acceptance is inferred from local grammar/PTY fixtures.
- Attempted the worktree CLI command `tools/frpctl help commands` as a read-only candidate-surface probe. It exited 0 and printed a command catalog, but first emitted repeated Python tracebacks ending in `PermissionError: [Errno 13] Permission denied: '/etc/drlink/config.json'` during role detection. Because the operation was denied by the sandbox, it was not retried with broader access. The resulting role-specific catalog is not accepted as CLI-DISC evidence; role-appropriate branch candidate surface remains NOT_RUN.
- The Fast PR output contained an internal test subprocess line `Command failed with exit code 1` while the enclosing script continued and finished with exit 0 / `FAST_PR=PASS`. Exact subsequent test blocks completed successfully; that line is not treated as an independent test PASS or failure disposition. It requires inspection if the runner later reports a named failed gate.

The artifact refresh at `d2bf88f9` restored derived-bundle parity, SHA256SUMS parity, manifest provenance, ordering and `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. Development provenance warns that bundle source was built at source `7ee234d7` before the artifact commit; this is the repository's expected development identity and no strict release provenance is claimed.

## Follow-up regression execution at `9c233d7c7db9235e360196407071fd29b1c61e2c`

The missing post-classifier CLI navigation regression was run at this exact HEAD; no product source changed since the `d2bf88f9` Fast PR candidate:

- `python3 tests/test-cli-navigation-consistency.py` — PASS 48/48 in 108.198s. This closes the previously unexecuted focused navigation suite for its exact tested HEAD; it does not close CLI-DISC user-surface acceptance.
- Exact-head GitHub Actions lookup at time of record: Engineering System `47727294172` SUCCESS; lint `47727293735`, Windows `47727293706`, and macOS `47727293752` IN_PROGRESS; P0 derived synchronization `47727293808` SKIPPED by policy. No status is inferred for in-progress workflows.

## CLI-DISC focused implementation reconciliation

The focused work from `a07c8382`, `d58f9177`, `08eb76f8`, `799af002`, `82a3a8f1`, `f6e098c5`, and `7ee234d7` is now cross-referenced in the tracked ledger. It covers access Rule creation/edit discovery alongside global enforcement, per-Rule deletion versus bulk reset, Server revision-pair diff discovery from read-only inventory, Agent ConfigurationBundle diff compatibility, and operator PTY/help scope.

No CLI-DISC ID is closed by this checkpoint. Exact installed Server and Agent live-user role discovery and full Surface Reconciliation remain required. The current installed Agent `help commands` output is recorded as a read-only observation only; it does not prove the branch candidate's full Server/Agent public surface or a new user journey.

## Exact residual IDs

- CLI-DISC-001..008: live role-appropriate Server/Agent command inventory; every Tab boundary; help, contextual `?`, nested help, menu, Wizard, parser and document semantics; read-only/security/state invariants; new Server/Agent user journey; defect collection and same-candidate reinspection.
- P0 #302 terminal integration/acceptance; ACR/SRE requirements including ACR/SRE-4; CLI simplification UX-02/03/06 and Remote Service UX real-user acceptance; A1–A15; N-002/N-003/N-006; F-014/F-012 final-candidate review; 244 behavioral closure entries (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; ACR-1/2/3; SRE-1/SRE-3; retirement/restore/package-hash closure; actual applicable Direct and AI/MCP user lanes; final non-Docker frozen-candidate full verification.
- External ChatGPT/Claude UI E2E and native Apple Silicon remain NOT_RUN. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery are excluded. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY` without workflow workaround.

Next owner-ordered action: complete CLI-DISC-001..008 with actual permitted role surfaces or record narrowly reason-coded unavailable effects, then freeze one candidate and run the required full test/audit cycle; collect defects, batch-fix, and rerun full verification until clean. Do not use this Fast PR checkpoint as the final gate.

## CLI role discovery hardening follow-up

After the `tools/frpctl help commands` attempt recorded above, the deterministic `DoctorPresentationTests.test_unreadable_role_marker_fails_closed_without_exception` RED test reproduced an uncaught `PermissionError` from `detect_role`. The common role-probe path now records unreadable role markers and returns `role=unknown` with FAIL status, preventing unsupported role-specific assumptions. Source commit `9d5be89335cb77ee630aa44850bb645f2ec549b4`; the test is in that commit.

The affected role suite initially exposed two stale assertions expecting the retired `dual` role. The repository's current single-role contract and `tests/test-single-role-preflight.sh` require `conflict` for simultaneous strong Server/Agent identity. Test-only alignment commit `1b241fc4e5864a7309b5d007994518893e52787c` updates those assertions without relaxing the single-role check.

GREEN receipts at `1b241fc4e5864a7309b5d007994518893e52787c`:

- `python3 tests/test-v24-manual-e2e-findings.py DoctorPresentationTests` — PASS 7/7.
- `bash tests/test-single-role-preflight.sh` — PASS.
- `python3 -m py_compile lib/frp_doctor.py tests/test-v24-manual-e2e-findings.py` — PASS.
- `git diff --check` — PASS.

The original sandbox-denied CLI read was not repeated with broader permissions. Exact-head GitHub CI for the new source and assertion commits is pending bounded lookup; these changes have focused regression evidence only, not Fast PR or final-candidate evidence.
