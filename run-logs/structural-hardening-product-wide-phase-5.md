# Product-wide structural hardening — Phase 5 independent source audit

## Scope and bound candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Owner-frozen E2E candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c`, its draft PR #338, deployments, shared test hosts, and other worktrees were not changed.
- Existing product-wide draft coordination remains PR #339; no duplicate work packet or PR was created.

## Independent audit findings and work

- Recounted the original ledger: 244/244 IDs remain present with dispositions (S1=35, S2=91, S3=10, S4=0, S5=17, S6=91, S7=0); no baseline finding was removed, reclassified, or reopened. Formal rule closure remains only S4 with its existing F-17/18 evidence.
- Re-audited the live transition registry. It contains eight persisted state tables and 55 legal edges: managed Remote Service requests (4), Agent receipts (2), AI jobs (12), AI OAuth pending (3), runtime generations (12), Agent Remote Services (9), Remote Service metadata (9), and objects (4). Existing edge semantics and table allowlists are unchanged.
- Added `tests/test-transition-registry-contract.py`, wired into Fast PR. It exercises all 55 registered edges; verifies missing/stale rows raise `TransitionLost`; verifies caller-owned transaction, unknown table, and illegal edge refusal; and checks registry metadata is complete. The first fixture run exposed the `objects.orphan_reason IS ?` comparison contract; the fixture was corrected and the complete regression passes.
- Existing typed-reference design is adopted for AI Bridge delayed jobs, managed Remote Service snapshots, and deletion inventories spanning Network, Service, Permission, AI Identity, Managed Host, and Client Group dependencies. Existing tests cover current-policy revalidation, typed immutable IDs/positive row versions, malformed or stale references, and deletion/use races. Managed Host Groups continue to use signed-registry current-policy evaluation rather than an invented SQLite version.
- Server/Agent lifecycle source parity remains exercised by current status and enrollment parity regressions. Public behavior tests and native host lanes remain distinct from machine/harness evidence.

## Baseline and retro-detection status

- Strict ratchet: S1=0, S2=0, S3=0, S4=0, S5=0, S6=0, S7=0. This is scanner status, not formal closure or a claim of zero baseline inventory.
- Retro registry: 35 entries validated. The latest canonical replay recorded 33 DETECTED, 2 WAIVED, 0 UNUSABLE. Waivers remain exactly IA-24b (test-fixture portability, with the owning distributed atomicity suite retained) and F-06 (owner-only live Full User E2E, not run here).
- `IA-24b` and `F-06` are explicit, narrow exceptions, not deleted findings or blanket waivers. The UI-only F-06 and ChatGPT/Claude UI evidence remains external and unclaimed.

## Validation on the phase candidate

- Focused registry contract: 2/2 tests pass; all 55 edges traversed.
- Runtime-generation atomicity: 7/7; Agent status/policy generation: 6/6.
- Strict structural scan: all seven rules zero; retro manifest: 35 entries valid.
- Fast PR was first run at source commit `4ca2e988` and stopped at derived artifact closure after product tests because tracked SHA256SUMS was stale following addition of the regression test. Development bundles were rebuilt and SHA256SUMS refreshed. The exact candidate `46d34c6beccc8cd3e1155d0a5c9268ff1520592d` then passed `tests/test-change-closure-artifacts.sh`: derived bundle parity, SHA256SUMS parity, release-manifest provenance, and release artifact ordering. `verify-sha256sums.sh` passed over 946 tracked files. The closure test's temporary Git worktree requires shared Git metadata access and passed through the ordinary scoped approval path.
- Fast PR output explicitly reports ChatGPT and Claude real UI E2E as `NOT_RUN`; Apple Silicon native qualification is skipped on this non-Apple-Silicon host. Neither result is represented as PASS.

## Phase 5 exact-HEAD closeout

- Added a regression fixture transaction context to `tests/test-v24-e2e-readiness-targeted.py`; the targeted readiness test passes 4/4. The fake now exercises the production caller-owned `batch()` contract.
- Fixed `tests/test-macos-path-integration.sh` to set the marker file's intended `0644` mode explicitly, making its assertions independent of the invoking umask; the test passes on this Linux host. This is the Linux shell integration lane, not native macOS qualification.
- Fast PR evidence on final source candidate `fff58b7effc5538e4e461b41b40f5da302d82a95` was completed in bounded sections because the full foreground invocation ended during the long CLI role-parser regression. The preceding checks ran; that long test was rerun separately and passed 12/12; the adjacent permission/doctor/status tests passed 3/9/6/2/6 as applicable; and the remainder from `tests/run-fast-pr.sh` lines 115–227 exited 0 and printed `FAST_PR=PASS`. This records command-level evidence by section and does not claim one uninterrupted invocation. The final section included derived artifact closure, secret scan, and public metadata scan.
- Full non-Docker `tests/run-all.sh` was attempted. It stopped in `test-mcp-public-tls-lifecycle.py` at 34/35 because this runner has no `nginx` executable; the failed real frontend activation case is `test_public_import_and_purge_converge_live_frontend_sni` (`nginx is required for real frontend activation evidence`). No fake frontend or skip was introduced.
- After that block, all independent remaining non-Docker commands through `tests/run-all.sh` line 500 were executed in order and passed, including the proxy and log causality, PKI HTTPS, frontend proxy, 11 readiness tests, distro matrix self-test, update regressions, and final allocator, secret scan, public metadata scan, and whitespace checks. Final checks reported zero temporary test allocators, `SECRET_SCAN=PASS`, and `PUBLIC_METADATA_SCAN=PASS`. This continuation is not reported as a full `run-all.sh` PASS.
- On source candidate `fff58b7effc5538e4e461b41b40f5da302d82a95`, exact-HEAD GitHub Actions completed successfully: lint, macos-client, windows-client, and Engineering System; P0 derived bundle synchronization was skipped. The commit status endpoint still showed `pending` with no legacy status contexts.
- Development bundles were regenerated normally and their manifest/checksums verified. Artifact closure passed on the exact candidate with bundle parity, checksum parity, provenance, and ordering; the source stamp points to its development build source commit as expected.

## Exact residuals and next action

- Original baseline IDs: **none open or reopened; all 244 retained**.
- Retro waivers: **IA-24b and F-06 remain** with the rationale above.
- External qualifications not run: ChatGPT/Claude user UI E2E and Apple Silicon native runtime. Owner's frozen-candidate E2E remains on the separate frozen candidate.
- Phase 5 next action is complete on the branch. A later owner direction now adds Phase 6 work (A1–A15, MHJ-0–5, HSI-0–4) to the existing PR; those additions are not represented as completed by this Phase 5 report. Continue them as the next authorized work in this same worktree/branch and ledger. External residuals remain the nginx-dependent frontend activation test, ChatGPT/Claude UI E2E, and Apple Silicon native qualification. No merge, release, or production action is authorized.
