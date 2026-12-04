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

## Exact residuals and next action

- Original baseline IDs: **none open or reopened; all 244 retained**.
- Retro waivers: **IA-24b and F-06 remain** with the rationale above.
- External qualifications not run: ChatGPT/Claude user UI E2E and Apple Silicon native runtime. Owner's frozen-candidate E2E remains on the separate frozen candidate.
- Next action: run Fast PR and the applicable non-Docker integration suite on the final documentation/artifact HEAD, then push the feature branch and verify PR #339 and exact-HEAD GitHub CI. No merge, release, or production action is authorized.
