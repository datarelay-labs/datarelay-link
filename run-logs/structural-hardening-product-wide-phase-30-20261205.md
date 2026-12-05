# Structural hardening continuation — phase 30

## Scope and reviewed source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Reviewed source HEAD: `fee075e3bb3470063a6ed8fb718e04501d722d72`.
- Independent diff review: Claude-authored `7c4ca228`, `35fce266`, `1fc8c94c`, `fee075e3`.
- No product source change was required by this bounded review. No new actionable defect was found in those diffs. Review scope was the R2 test namespace/source identity and redirect behavior, consumer staging, AI spool retention startup behavior, MHJ timeout-cap rejection, and forged internal exec argument handling.

## Exact source-head regression receipts

| Suite | Result |
|---|---|
| `python3 tests/test-package-distribution.py` | PASS 14/14 |
| `python3 tests/test-v24-ai-job-safety.py` | PASS 41/41 |
| `python3 tests/test-batch-transaction-ownership.py` | PASS 11/11 |
| `python3 tests/test-schema-migration-transaction-boundaries.py` | PASS 5/5 |
| `python3 tests/test-v24-ai-claim-revalidation.py` | PASS 28/28 |
| `python3 tests/test-server-epoch-protocol.py` | PASS 11/11 |
| `python3 tests/test-v24-restore-client-inventory.py` | PASS 17/17 |
| `python3 tests/test-v24-managed-host-retirement.py` | PASS 12/12 |
| `python3 tests/test-enrollment-retention-recovery-guidance.py` | PASS 4/4 |
| `python3 tests/test-enrollment-retention-policy.py` | PASS all 8 policy markers |
| `python3 tests/test-structure-lint-rules-v2.py` | PASS 16/16 |
| `python3 tools/structure_lint.py --check` | PASS, S1–S7 all 0 |
| `python3 tests/test-retro-detect-report.py` | PASS 7/7 |
| `python3 tools/retro_detect.py --verify-manifest` | PASS, manifest OK (35 entries) |
| `python3 tests/test-transition-registry-contract.py` | PASS 2/2 |
| `python3 tests/test-mcp-public-endpoint-e2e.py -k malformed_basic` | PASS 1/1 |
| `python3 tests/test-hsi-service-hostnames.py` | PASS 23/23 |
| Corrected-PATH `McpTlsLifecycleTests.test_public_import_and_purge_converge_live_frontend_sni` | PASS 1/1 |
| Current checkout nginx stream + real Chromium 1248, one profile/two tabs | PASS 24/24 fixture assertions: per-FQDN cert/SNI routing, unknown/absent SNI close, Host mismatch 421, port-mode regression, host-only cookie separation through refresh/logout |

Tests using loopback initially hit the sandbox socket boundary before assertions. The same commands were then run through normal narrowly scoped loopback approvals and passed. The nginx test used an isolated fixture and did not touch the host nginx service or configuration.

For the browser test, the renderer was imported from the current worktree and emitted a temporary nginx configuration. Synthetic HTTPS backends and disposable test certificates were copied into `/tmp/drlink-hsi-current-ELT9eo`; no shared live service was used. An initial attempt omitted those cert files, nginx failed to start, and that attempt was discarded. The corrected run cleared stale result files and reported `HSI_BROWSER_SUMMARY pass=24 fail=0`. The fixture proves SNI routing and host-only cookie isolation behavior at the product-rendered frontend; its backends are not product applications and it does not cover app-specific origin/redirect behavior or WebSocket.

## CI and blocked local artifact closure

At source HEAD `fee075e3`, GitHub pull-request runs were successful: lint `47510632433`, Windows client `47510632458`, macOS client `47510632455`, Engineering System `47510632845`. Package R2 TEST namespace push run `47510625604` succeeded. P0 derived bundle synchronization `47510632451` was skipped by workflow policy. Engineering System `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; no workflow bypass was attempted.

`bash tests/test-change-closure-artifacts.sh` attempted exact-head detached worktree creation and failed with `fatal: could not create directory of '/home/aella/datarelay-link-dev/.git/worktrees/repo': Read-only file system`. This is the current scoped Git metadata boundary; no alternate metadata path was used. Artifact closure is NOT_RUN for the evidence-update candidate.

**Correction:** after obtaining the ordinary scoped Git metadata approval, the same verifier passed on source HEAD `fee075e3`: `DERIVED_BUNDLE_PARITY`, `SHA256SUMS_PARITY`, `RELEASE_MANIFEST_PROVENANCE`, `RELEASE_ARTIFACT_ORDERING`, and `DRLINK_DERIVED_ARTIFACT_INTEGRITY`. The provenance warning is expected: bundles are stamped at source `1fc8c94c` while docs/evidence commits advanced HEAD to `fee075e3`. This does not replace a new closure run after the phase-30 evidence commit and artifact refresh.

## Exact residuals

- A1–A15: focused regression suites above are green at source HEAD, but independent full inventory review, commit provenance reconciliation and newly exposed candidate dispositions remain open.
- `244-behavioral-closure`, N-002/N-003/N-006: OPEN; strict analyzer zero is not the behavioral proof contract.
- F-014: tests pass at source HEAD; final exact-head qualification remains open.
- F-012: final exact-head native Linux, Windows PowerShell 5.1/7, and macOS vector/idempotence receipts remain open.
- MHJ-0..5: timeout policy is implemented; applicable real transport, native platform, concurrency, client and remaining acceptance stays OPEN/PARTIAL as recorded in the ledger.
- HSI-0..4: hostname suite and one TLS lifecycle test pass; product-specific one-profile browser/app acceptance, WebSocket and final exact-head proof remain open.
- PKG-0..5: R2 TEST CI has a successful prior exact-source run; exhaustive callsite/install-upgrade-rollback audit and R2-4 documentation remain open.
- P-1/P-4 cross-platform execution, H-1/H-2/H-5, final fail-fast non-Docker `tests/run-all.sh`, artifact closure, and exact-head CI after this evidence commit remain open.
- F-013 is `BLOCKED_PLATFORM_POLICY`.

No final gate, merge, deployment, stable publication or release is claimed.
