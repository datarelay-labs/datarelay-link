# Product-wide structural hardening — Phase 14 canonical HSI service workflow

## Candidate and implementation

- Starting pushed HEAD: `13bd2388`.
- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Implementation commit: `4e843e2f` (`feat: wire remote service hostnames end to end`).
- Frozen candidate/PR #338, other workers, deployments and lab/installed hosts were not touched.

## HSI-1/2 implementation

Completed the canonical Agent workflow for the port-compatible hostname slice. Agent `set remote-service` supports `hostname <FQDN|none>`; the reviewed wizard, ConfigurationBundle (`publicHostname`), output views and package payload carry it. The Agent persists intended state, sends add/change/clear on its authenticated Server upsert, and stores the authoritative Server reply. The Server validates/canonicalizes the FQDN, enforces active global uniqueness in the same transaction, returns the assigned hostname and keeps the existing allocated port. The shared hostname validator is packaged for Server and Agent. Existing direct hostname metadata from `9243d854` remains the common persisted identity.

Regression/validation receipts:

- RED→GREEN: `HsiServiceHostnames.test_bundle_diff_does_not_ignore_hostname_change` failed on the pre-fix comparison with `NO_CHANGE` where `SET` was required; after comparing explicitly supplied `publicHostname`, the same test passes 1/1 and proves omitted hostname remains `NO_CHANGE`.
- `python3 tests/test-hsi-service-hostnames.py` PASS 8/8, including FQDN validation, uniqueness/atomicity, migration, bundle diff, CLI one-shot forwarding, `hostname none`, and list/detail display.
- `python3 tests/test-v24-runtime-allocator.py RuntimeApplyRemoveTests.test_hsi_agent_cli_hostname_is_sent_and_persisted` PASS 1/1.
- `python3 tests/test-remote-service-upsert-no-churn.py` PASS 9/9; loopback allocator checks ran through the ordinary scoped local-fixture approval.
- `python3 tests/test-v24-bundle-omitted-enabled-preservation.py` PASS 12/12.
- `python3 tests/test-schema-migration-transaction-boundaries.py` PASS 5/5.
- `bash tests/test-cli-catalog-parity.sh`, `bash tests/test-agent-candidate-payload.sh`, and `bash tests/test-project-file-manifest.sh` PASS.
- `python3 tools/structure_lint.py --check` PASS S1–S7=0; Python compile and `git diff --check` PASS.

## Exact residual IDs

- `HSI-0`: generic cookie collision is reproduced; real Remote Service app cookie behavior remains unproven.
- `HSI-1`: PARTIAL. Unique port-compatible FQDN assignment and Server/Agent propagation are implemented. Optional shared-443 SNI passthrough, unknown-SNI denial, DNS conflict resolution and app origin/parent-domain behavior remain open.
- `HSI-2`: PARTIAL. Agent CLI/wizard, bundles, migration, uniqueness, CAS/audit, Agent sync and display are covered. Typed Server-managed Remote Service request hostname fields/receipts, reference audit, explicit restore/rollback acceptance and full cross-platform acceptance remain open.
- `HSI-3`: product browser acceptance through the service-specific route, including real host-cookie behavior, parent-domain negatives and WebSocket, remains open.
- `HSI-4`: exact-head GitHub CI for this source commit, independent audit and final HSI proof remain open.
- Prior independent residuals remain: `A1–A15` final exact-HEAD review plus N-003 and the full 244-row behavioral contract; `N-002`; `MHJ-0–MHJ-5` residuals recorded in the ledger. `PKG-0–PKG-5` remains after HSI.

## Next action

Update checksummed evidence and push this implementation; verify exact-head CI. Continue the HSI residual with managed-host request compatibility and a fail-closed shared-443 SNI design/test on isolated loopback only; then run the actual browser acceptance through that route. Continue revisiting independent previous residuals. No final-gate or overall PASS claim is made.
