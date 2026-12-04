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

Validation results are recorded here only after they are observed on the final committed source candidate. None of the prior-candidate phase evidence is promoted to this head.

## Exact residual IDs

- Original baseline IDs: pending final exact-head ledger audit.
- Phase 3 IDs: pending final deterministic validation.
- Native ChatGPT/Claude UI E2E, macOS runtime qualification, and owner's frozen-candidate E2E are outside this Phase 3 execution and are not claimed as PASS.

## Next action

Finish affected deterministic validation, verify all 244 ledger rows and derived artifact closure, commit and push the feature branch through the existing draft PR #339 coordination path, then verify the exact remote SHA and CI state. No merge or release is authorized.
