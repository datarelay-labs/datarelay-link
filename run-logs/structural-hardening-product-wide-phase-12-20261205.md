# Product-wide structural hardening — Phase 12 HSI foundation

## Candidate and scope

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Work began from clean pushed HEAD `a170f01f99886c7b571ad263abc00b5f68e432bd`.
- Frozen E2E candidate/PR #338, PR #331/#332, other worktrees, installed services and lab hosts were not touched.
- Tested implementation commit: `9243d854` (`feat: add per-service hostname metadata`).

## HSI-1/2 implementation progress

Added an optional per-service `published_services.public_hostname` as the first port-compatible FQDN publication slice. The additive v2 schema migration uses the existing transaction owner; normalized IDNA DNS names are globally unique among active services; wildcard, IP, URL/port, malformed labels and non-FQDN names are rejected. Existing service update/clear uses the normal configuration mutation transaction, row-version and audit path, retains the allocated public port, and includes the hostname in service detail output. TLS remains end-to-end to the existing service backend. The control-plane architecture document records DNS/certificate ownership and parent-domain/fixed-origin limits.

RED→GREEN evidence:

- RED: new `tests/test-hsi-service-hostnames.py` initially errored because `set_published_service` did not accept a hostname.
- GREEN: `python3 tests/test-hsi-service-hostnames.py` PASS 4/4 (IDNA normalization, invalid inputs, global collision atomicity, update/clear with port retention and detail display).
- `python3 tests/test-schema-migration-transaction-boundaries.py` PASS 5/5, including a legacy-column migration and rollback proof.
- `python3 tests/test-remote-service-upsert-no-churn.py` PASS 7/7 after the default sandbox denied loopback port availability checks; the same command was retried through ordinary scoped approval for local fixtures. No shared service was contacted.
- `python3 tools/structure_lint.py --check` PASS S1–S7=0.
- Added the focused hostname regression to both `tests/run-fast-pr.sh` and `tests/run-all.sh`.

## Exact residual IDs

- `HSI-0`: generic cookie collision is reproduced; real Remote Service app/cookie behavior remains unproven.
- `HSI-1`: PARTIAL. Port-compatible FQDN storage/validation is implemented. Public unique-host routing UX, optional shared-443 TLS SNI passthrough, DNS conflict lifecycle and fail-closed routing remain open.
- `HSI-2`: PARTIAL. Database mutation, global uniqueness, CAS row-version, audit and additive restore-safe schema are covered. Agent enrollment/reconciliation propagation, restore/rollback hostname value semantics, canonical public CLI/API/help and reference lifecycle remain open.
- `HSI-3`: browser acceptance on the actual Remote Service routing and app behavior remains open; previous generic collision reproduction is not this acceptance.
- `HSI-4`: docs and focused tests are added, but exact final HEAD CI and independent audit remain open.
- Previous residuals remain open: `A1–A15` final exact-HEAD review plus N-003 and complete 244-row behavioral proof; `N-002`; `MHJ-0–5` listed in the ledger. `PKG-0–5` remains sequenced after HSI.

## Next action

Continue HSI end-to-end before claiming closure: bind the hostname through the canonical Remote Service operator workflow and public display, then implement/test the optional shared-443 SNI path with unknown-name fail-closed behavior and loopback-only browser acceptance. Revisit outstanding MHJ/A/N work independently. No final-gate claim is made.
