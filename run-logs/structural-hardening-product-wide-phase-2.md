# Product-wide structural hardening — Phase 2 exit

- Repository branch: `feat/structural-hardening-product-wide-20261204`
- Exact candidate: `054895b00dc16b6388dc4c5818ae9a2b2f5d292e`
- Scope revisited: all remaining baseline findings after Phase 1, including S2, S5, and S6; previous S1/S3 work was revalidated on the candidate.
- Original inventory: all 244 IDs remain in `run-logs/structural-hardening-product-wide-ledger.md`; every row has domain, disposition, invariant, tests, commit, and evidence. Audit: 244 rows, 0 open/unresolved evidence rows, 0 generic domain placeholders.
- Exact residual IDs: **none**. Strict-pruned structural scan: S1=0, S2=0, S3=0, S4=0, S5=0, S6=0, S7=0. Formal `closed_rules` remains only `S4`; no other rule is claimed formally closed.

## Candidate validation

- Fast PR: `FAST_PR=PASS` at the exact candidate.
- Structural ratchet: all seven rule counts zero; retro-detection manifest verified with 34 entries.
- Derived artifact closure: bundle parity, SHA256SUMS parity, release-manifest provenance, and release-artifact ordering all PASS.
- Targeted structural regression tests for the final ledger fix: runtime generation 7/7; structural lint 13/13; rules v2 10/10.
- The Fast PR logs explicitly report ChatGPT and Claude real UI E2E as `NOT_RUN` because external owner/UI authentication was not exercised. Native Apple Silicon runtime qualification was skipped on this non-Apple-Silicon runner. These are not PASS claims.
- No production, shared E2E host, frozen branch, merge, or release action was performed.

## Coordination

The selected branch was pushed through the existing draft PR #339 path. Frozen candidate `5e5622925d0a77e88b4e404f345cd22b2cf4755c` and draft PR #338 remain untouched.

## Owner-selected Phase 2 transaction-ownership continuation

- Source follow-up commit: `eaf6e97b` on `feat/structural-hardening-product-wide-20261204`.
- Found and fixed nested transaction gaps: joined `batch()` and `operate()` now use uniquely named SQLite savepoints when an outer transaction owns commit/rollback. A caught nested failure removes its partial writes, while preserving the outer transaction and successful outer work. Operation write and audit remain atomic and operational audit uses `revision=NULL`; configuration mutation still records exactly one Configuration Revision per successful batch.
- Bundle applyability continues to own its enclosing preview savepoint and declares batch mode as a non-transactional deferral scope.
- Exact follow-up IDs: `TXN-NESTED-BATCH-ROLLBACK` CLOSED; `TXN-OPERATION-AUDIT-ATOMICITY` CLOSED. Exact residual baseline IDs for S2/S5: **none**. S4/S7 remain zero. Prior unresolved S1/S3 residual IDs revisited: **none**.
- Exact focused evidence: transaction ownership 9/9; ConfigurationBundle 20/20; revision rollback 5/5; structural lint rules 13/13; strict scan S1=0 S2=0 S3=0 S4=0 S5=0 S6=0 S7=0; `git diff --check` PASS.
- No platform E2E, production, shared host, merge, or release operation was performed.
