# Product-wide structural hardening — Phase 1 exit

- Repository branch: `feat/structural-hardening-product-wide-20261204`
- Candidate source commit: `d9fdf884` (Server/Remote Service/object transition batch)
- Phase scope: all starting S1 and S3 findings (35 + 10)
- Phase exit: **S1=0, S3=0** on the current source scan; no structural rule was formally closed.
- Baseline after prune: S1=0, S2=75, S3=0, S4=0, S5=15, S6=91, S7=0 (181 remaining findings).
- Exact remaining finding IDs for all rules are retained in `run-logs/structural-hardening-product-wide-ledger.md`; phase 1 residual S1/S3 IDs: **none**.

## Transition contracts added

- `ai_jobs`: explicit queue state graph, client ownership, claim-token ownership, whitelisted result/claim metadata, checked row counts, and transactional claim/expiry/completion/recovery writes.
- `ai_oauth_pending`: legal pending/approved/denied transitions, bound client and whitelisted decision/code updates, inside an atomic approval batch.
- `runtime_generations`: legal state graph keyed by plane, expected-state compare-and-swap, and registered generation metadata.
- `agent_remote_services`: legal HEALTHY/DEGRADED/DISABLED graph keyed by service name, expected status/reason, and guarded runtime/lifecycle updates.
- `remote_service_meta`: legal HEALTHY/DEGRADED/DISABLED graph keyed by service id, expected status/reason, and checked lifecycle/restore writes.
- `objects`: active/orphaned graph keyed by object id, including nullable orphan-reason compare-and-swap.
- Existing managed request and Agent receipt contracts remain intact. `tools/frp-restore` now uses the same transition registry for restored Remote Service status.

## Focused evidence on this branch

- AI job safety: 13/13; queued job expiry: 7/7; expiry audit: 9/9.
- Central queue operation state: 29/29; central queue lifecycle: 12/12.
- OAuth pending boundaries: 8/8; OAuth principal lifecycle: 9/9.
- Runtime generation atomicity: 6/6; Agent status/generation: 6/6; Agent projection diagnostics: 11/11.
- Distributed Remote Service atomicity: 47/47; upgrade reconciliation: 24/24.
- Managed Host retirement: 12/12; liveness: 10/10; reference safety: 14/14.
- Restore atomic cutover: 10/10; restore readiness and preflight contracts passed.
- Structural lint: PASS at the current scan with S1=0 and S3=0; `git diff --check` and Python compile passed.

These are focused deterministic results. Full Fast PR, native platform qualification, public user E2E, and release qualification are not claimed by this phase.

## Next action

Continue the broader design with the remaining strict-ratchet findings, starting at S2 writer-scope violations (75 exact IDs in the ledger). Keep the already closed S1/S3 IDs in the ledger and revalidate them on each subsequent candidate; do not formally close a rule without its existing behavioral proof contract.
