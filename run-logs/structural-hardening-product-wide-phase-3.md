# Product-wide structural hardening — Phase 3

- Repository/worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Phase: General reference and policy safety; all work confined to the selected feature branch.
- Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c` and draft PR #338 were not modified.
- Design boundary: immutable typed IDs, positive row versions, fail-closed use-time checks under the same SQLite write transaction as the claim/effect, current-policy authorization, and shared dependency inventory at deletion boundaries. Existing user-facing reference lists remain intact.
- Compatibility: pre-snapshot MCP Bridge jobs with the old `{operand}` authorization context continue to be checked against current policy at claim, without an invented historical version comparison. Low-level direct queue callers that omit authorization context retain their existing internal queue contract; the MCP Bridge does not use that path. New Bridge jobs always carry a reference snapshot. Policy edits do not cancel operations already in `running`, preserving the current execution contract.
- Baseline ledger: the original 244 entries remain present in `run-logs/structural-hardening-product-wide-ledger.md`; no baseline row was deleted or reclassified to reduce the count. Prior Phase 2 reported no open baseline IDs. Phase 3 explicitly revisits S1/S2/S3/S5: **no baseline IDs reopened**.

## Implementation

- Added `lib/drlink_references.py`: explicit typed row-version capture, incoming-dependency inventory, transaction-bound revalidation, and deletion assertions. Unknown kinds, malformed IDs, absent rows, and stale versions fail closed.
- AI Bridge dispatch captures AI Identity, endpoint Object, matched AI Rule, and referenced Object/Group/Permission versions. AI queue claim checks current authorization and expiry, then validates the captured snapshot before `queued -> running`.
- Managed Remote Service reference snapshots use the same capture utility while preserving the persisted legacy `{id, version}` document shape. The Server publication boundary validates that snapshot under its existing write transaction. Existing name-bound static Remote Service references and pre-snapshot queued requests remain compatible through their current name/dependency re-resolution paths; they are not silently treated as typed snapshots.
- Network Object/Group, Service Object/Group, Permission Object/Group, AI Identity, Managed Host, and legacy Client Group deletion paths now consult the shared incoming-reference inventory at their write boundary. Existing resource-specific error listings remain first for compatibility. Managed Host Groups use the signed client registry, so AI queue claim re-evaluates their current membership through current policy rather than inventing a SQLite row version.
- Added the helper to installer, upgrade, Egress preloader, Agent payload, and derived bundle closure lists. Updated the internal architecture contract and the full 244-row ledger with these phase requirements.

## Validation

Observed on final source commit `482d6a6d0eb92197d887951df930896dbc8a2770`; the writer follow-up `04d0b564` advances initial policy mode and Managed Host endpoint rename versions:

- `tests/test-v24-ai-claim-revalidation.py`: 24/24; includes row-version races, AI Rule reference-field edits, initial policy mode and Managed Host endpoint rename writers, malformed references, deadline/expiry behavior, and legacy internal queue compatibility.
- `tests/test-ai-access-eval-equivalence.py`: 3/3; the public evaluator keeps its existing result shape.
- AI reference integrity: 11/11, including nested Network Group ownership; Service Policy: 8/8; network/remote references: 5/5; delete serialization: 1/1; central queue: 29/29.
- Structure lint: 13/13 plus 10/10; strict structure scan S1–S7 all zero; retro-detection manifest 34/34 valid.
- `bash tests/run-fast-pr.sh` completed with `FAST_PR=PASS` on source HEAD `482d6a6d0eb92197d887951df930896dbc8a2770`. This run included the final writer follow-up, complete deterministic product regression matrix, derived artifact closure, secret scan, and public metadata scan. Artifact closure reported bundle parity, SHA256SUMS parity, release manifest provenance, and release artifact ordering as PASS. The build-stamped bundle source commit is `c0fd04d3`, earlier than the docs-only commits at HEAD; artifact provenance accepted the stamped source lineage.
- `python3 scripts/build-bundles.py`, `scripts/update-sha256sums.sh`, `scripts/verify-sha256sums.sh`, Python compile, shell syntax, and `git diff --check` passed.
- Platform-specific Apple Silicon runtime qualification was skipped by the host guard. Native Claude/ChatGPT UI E2E reports `NOT_RUN`; the frozen candidate's owner E2E remains separate and untouched. No PASS is claimed for those runs. The run included explicitly skipped guarded tests; their skips are not counted as passes.

## Exact residual IDs

- Original baseline IDs: none reopened (244/244 remain in the ledger; counts S1=35, S2=91, S3=10, S4=0, S5=17, S6=91, S7=0).
- Phase 3 IDs: none residual; `REF-TYPED-SNAPSHOT`, `REF-DELETION-INVENTORY`, and `AI-QUEUE-USE-REVALIDATION` have focused behavioral regressions and current source evidence.
- Native ChatGPT/Claude UI E2E, Apple Silicon runtime qualification, and owner's frozen-candidate E2E are residual external qualifications and are not claimed as PASS. The final Fast PR deterministic gate is PASS on `482d6a6d`.

## Next action

Verify the exact remote PR #339 SHA and current CI state after recording final gate evidence. No merge or release is authorized.
