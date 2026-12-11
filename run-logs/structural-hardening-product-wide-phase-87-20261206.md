# Phase 87 — current-head audit and independent checkpoint verification

Exact branch/source HEAD under review: `178d26952a618f16369464938a3b7d86359a9b1f`.
Branch: `feat/structural-hardening-product-wide-20261204`; worktree was clean and matched
`origin/feat/structural-hardening-product-wide-20261204` before this report.

## Independent review of prior checkpoint commits

- `7c4ca228` / `35fce266`: reviewed the namespace binding (`test/pr-339/<40 lowercase hex>/<positive run ID>`), manifest `source_sha` equality, redirect refusal before following, removal of partial downloads, atomic profile publication and temporary-directory privacy. Current `python3 -I tests/test-package-distribution.py` PASS 15/15. The initial default-sandbox attempt failed all 15 fixtures before assertions because loopback bind was denied; approved isolated-loopback rerun passed.
- `1fc8c94c` / `fee075e3`: reviewed startup validation and DENY behavior for managed-job timeout caps and untrusted internal arguments. Current AI job-safety tests PASS 28/28; full `python3 tests/test-mcp-managed-host-jobs.py` PASS 39/39 in 514.630 seconds with isolated loopback approval, including the 60- and 300-second cases.
- Related structural fixes were independently re-exercised: restore inventory 17/17; Managed Host retirement 12/12; batch transaction ownership 11/11; schema transaction boundaries 5/5; AI access reference integrity 11/11; AI claim revalidation 28/28; AI authorization equivalence 3/3; server epoch protocol 11/11; AI schema-once 8/8; JSON1 independence 5/5.

## Current-source regression receipts

- A1 malformed Basic OAuth: corrected-PATH focused HTTP test PASS 1/1; malformed credentials returned controlled 401 and did not emit a warning. Corrected-PATH public TLS lifecycle suite PASS 37/37, including isolated nginx import/purge SNI. No host nginx service/config was changed.
- A3 strict analyzer: structure-lint unit suite PASS 15/15; rules-v2 suite PASS 16/16; strict scan S1–S7 all zero.
- A5 verifier registry: retro report suite PASS 7/7; `tools/retro_detect.py --verify-manifest` PASS, 35 entries. The full current-HEAD retro replay is not claimed here.
- A4 ledger binding: parsed all 244 original S1–S7 rows; all 25 distinct implementation commits are ancestors of this HEAD, resolve in Git, and touch the source path named by their row. Missing commits, non-ancestor commits, duplicate/missing rows, and source-path mismatches: zero.
- A10: distributed Remote Service atomicity PASS 48/48 after approved loopback rerun. Its default-sandbox attempt was denied at loopback socket setup and is not counted as test evidence.
- A11–A14: restore inventory 17/17, retirement 12/12, enrollment listing markers PASS and retention policy PASS (8 markers).
- HSI hostname contract PASS 24/24. F-012 repeat-sync suite PASS 12/12 after approved loopback rerun. The first default-sandbox attempt was denied during ephemeral-port probing before assertions.
- Phase 86 package-document correction: `bash tests/test-release-docs.sh` PASS; `git diff --check` and Python compilation for the reviewed modules PASS.

## Exact-head GitHub evidence for `178d2695`

- lint/Fast PR `47665964972`: SUCCESS.
- Windows `47665965071`: SUCCESS; Linux pwsh, Windows PowerShell 5.1 and PowerShell 7 jobs all SUCCESS.
- macOS `47665964980`: SUCCESS; native macOS `macos-idna-repeat-sync` SUCCESS; Apple Silicon SKIPPED by host guard.
- Engineering System `47665965275`: SUCCESS.
- TEST-only R2 `47665953957`: SUCCESS.
- P0 derived synchronization `47665965048`: SKIPPED by policy.
- Engineering System `pull_request_target` `47665960705`: startup failure, retained as `BLOCKED_PLATFORM_POLICY`; no workflow bypass or policy change.
- Cross-platform update/rollback regression evidence (P-1/P-4): Windows 5.1 and 7 jobs both ran the checked-in Windows suite, which includes `tests/windows/test-update-rollback.ps1`, and succeeded. Native macOS job `146133870640` succeeded at both `macos-idna-repeat-sync` steps, including `tests/test-macos-update-rollback.sh`. These are isolated regression fixtures, not full package installation receipts; that wider install/update/rollback scope remains in PKG-0..5.

## MHJ full acceptance run

`python3 tests/test-mcp-managed-host-jobs.py` PASS 39/39, exit 0, 514.630 seconds, on exact source `178d2695`. The run included the isolated Agent/Bridge loopback fixtures and 10/29/31/60/300-second cases. It does not prove native/remote Agent, external MCP-client, or PTY/ConPTY acceptance.

## Exact residual IDs

- A1–A15 have current focused regression receipts; independent terminal disposition/provenance and N-003/N-006 remain OPEN.
- All 244 structural-baseline behavioral rows remain tracked and OPEN/PARTIAL; only S4 is formally closed under the existing proof contract. N-002 full candidate disposition and N-003/N-006 remain OPEN.
- MHJ-0..5 deterministic current-source suite is PASS 39/39; native/remote Agent, external MCP-client, disconnect/restart and PTY/ConPTY acceptance remains PARTIAL.
- HSI-0..4 remain PARTIAL for owner-authenticated app origin/cookie/redirect/refresh and forwarded-client-IP acceptance. Synthetic app fixtures do not close those owner-app criteria.
- PKG-0..5 remain PARTIAL for full Windows/macOS Agent install/update/rollback and exhaustive package-path closure. Stable/official publication is NOT_RUN and unauthorized.
- F-014/F-012 terminal exact-candidate review, H-1/H-2/H-5 owner-app acceptance, final full non-Docker `tests/run-all.sh`, full retro replay, retirement/restore/package hash closure on the terminal candidate, and final same-HEAD gate remain outstanding. P-1/P-4's cross-platform rollback regression fixtures passed; actual full package installation/update/rollback remains under PKG-0..5.
- External Full User E2E and Apple Silicon runtime remain NOT_RUN; Docker distro matrix remains NOT_RUN; P0 is policy-skipped; `pull_request_target` is BLOCKED_PLATFORM_POLICY.

No frozen candidate, other worktree, shared host, production, credential, permission, live configuration, stable R2 namespace, merge or release action occurred.
