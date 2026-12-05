# Product-wide structural hardening — Phase 15 continuation

## Bound worktree and implementation batch

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`.
- Starting HEAD: `6889def41626f3493a51433258b74c487b9ad284`, clean and upstream-synced.
- Implementation commit: `db184bcdda0ed85719a7c286dc8fc816144325f0` (`feat: carry hostnames through managed service requests`).
- Generated development artifact commits: `9632503c` (`build: synchronize managed hostname artifacts`) and `c5cd6f52` (`build: refresh phase 15 artifacts`).
- No frozen candidate, PR #338, #331/#332, other worktree, installed frontend, live config, DNS, certificate, or service was changed.

## HSI-2 implementation

Per-service FQDN intent now travels through Server-managed typed Remote Service requests. The Server canonicalizes the optional value at queue time, binds it into the request digest, requires the Agent to advertise `hostname_v1`, and checks that the authenticated publication contains the reviewed hostname before accepting its receipt. An explicit empty/null field clears the hostname. Requests without the new field preserve the legacy shape and remain compatible with Agents that do not advertise the capability.

The Linux/macOS Agent applies, persists, recovers and acknowledges the optional field through the existing setter. The native Windows Agent accepts the backward-compatible typed shape, passes the optional hostname into its normal setter, stores/recovery-compares the resulting state, and advertises `hostname_v1`. Server-side managed-host inventory displays the assigned hostname. Existing allocated endpoint ports remain unchanged.

## Regression and deterministic evidence

- `python3 tests/test-hsi-service-hostnames.py` -> PASS 10/10, including managed-host command parsing and Server inventory display.
- `python3 tests/test-v24-managed-remote-service-wizard.py` -> PASS 8/8. The initial run used pre-extension scripted prompt answers and failed four cases; fixtures were updated for the reviewed hostname prompt and the rerun passed.
- `python3 tests/test-v24-remote-service-distributed-atomicity.py` -> PASS 48/48 before capability gating. On the final capability-gated source, focused `RemoteServiceDistributedAtomicity.test_managed_request_applies_and_receipts_public_hostname` -> PASS 1/1 through an authenticated loopback HTTP fixture; it covers unadvertised rejection, capability negotiation, canonical set, endpoint-port retention, APPLIED receipt, and explicit clear.
- `pwsh -NoProfile -NonInteractive -File tests/windows/test-v24-managed-remote-service-requests.ps1 -HostnameOnly` -> PASS `v24-managed-remote-service-hostname`.
- `pwsh -NoProfile -NonInteractive -File tests/windows/test-v24-managed-lifecycle-wire.ps1` -> PASS `v24-managed-lifecycle-wire`.
- PowerShell parser on the changed Windows implementation/tests -> `POWERSHELL_PARSE=PASS`.
- `bash tests/test-cli-catalog-parity.sh`, `bash tests/test-project-file-manifest.sh`, `bash tests/test-agent-candidate-payload.sh`, and `bash tests/test-orphan-suite-coverage.sh` -> PASS. Orphan scan found 436 top-level + 68 Windows candidates, all registered.
- `python3 tools/structure_lint.py --check` -> PASS, S1–S7=0. Python compile and `git diff --check` -> PASS.
- F-011 RED: `bash tests/test-egress-port-architecture.sh` on `6889def4` failed because the ledger's prose was mistaken for an active product default. GREEN after removing the stale literal from the prose: the same test passed with `EGRESS_DEFAULT_PORT_CONSISTENCY=PASS` and `CORE_001_EGRESS_PORT_ARCHITECTURE=PASS`. No scanner rule or product allowlist was changed.
- `./scripts/build-release-artifacts.sh` -> PASS at source HEADs `db184bcdda0ed85719a7c286dc8fc816144325f0` and `2942562e2994d86442cee9608aa74e31b874ddd9`; regenerated client/server development bundles, release manifest and checksums. Exact-HEAD `bash tests/test-change-closure-artifacts.sh` -> PASS at `c5cd6f526dc2952cab5a41c2834b9edf1a6597b9`: `DERIVED_BUNDLE_PARITY`, `SHA256SUMS_PARITY`, `RELEASE_MANIFEST_PROVENANCE`, `RELEASE_ARTIFACT_ORDERING`, `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. The manifest/source stamp is the immediately preceding docs/evidence commit, as expected for generated artifacts.
- Exact-head GitHub pull-request workflows at `c5cd6f526dc2952cab5a41c2834b9edf1a6597b9`: Engineering System run `47464685082` SUCCESS; lint `47464684823`, Windows `47464684768`, and macOS `47464684827` IN_PROGRESS at the time of this report; P0 derived synchronization `47464684833` SKIPPED by workflow policy. PR #339 progress comment `7429825892` records this state. No final-gate or CI-wide PASS is claimed.

## Exact residual IDs and next work

- `HSI-0`: generic host-scoped cookie collision reproduced; behavior through actual Remote Service routing/app remains unproven.
- `HSI-1`: PARTIAL. Port-compatible unique FQDN propagation is implemented. Optional shared-443 SNI passthrough, unknown-SNI denial, DNS conflict handling, strict SNI/Host binding and app-origin/parent-domain behavior remain open.
- `HSI-2`: PARTIAL. Managed typed request and receipt path is implemented; restore/rollback value acceptance and broader native platform lifecycle remain open.
- `HSI-3`: OPEN. Product-route one-profile browser acceptance, parent-domain negatives, WebSocket and applicable cross-platform browser evidence remain open.
- `HSI-4`: OPEN. Exact-head CI, independent review and final HSI acceptance remain open.
- `A1–A15`, `N-002`, `N-003`, `244-behavioral-closure`: OPEN for final exact-HEAD audit/proof contract; the current strict structural scan does not close them.
- `MHJ-0–MHJ-5`: OPEN/PARTIAL for rule-level cap decision, PTY/ConPTY, native Windows/macOS/remote Agent, real transport disconnect/restart, and four real MCP clients, as detailed in the ledger.
- `PKG-0–PKG-5`: OPEN and sequenced after HSI. R2 TEST namespace infra is owner-authorized; stable/official publish is not.
- Final same-HEAD qualification remains open: push and exact-head GitHub CI; committed-ledger artifact closure; required full non-Docker suite; independent audit dispositions; remaining roadmap acceptance. No PASS is inferred from skipped platform/client evidence.

## Next action

Commit this exact-HEAD CI/closure evidence, refresh checksums, rerun artifact closure and verify new exact-head workflows. Continue HSI shared-443 routing on isolated fixtures; revisit open A/MHJ rows while that work advances. No final-gate claim, merge, deployment, production change, or release.

## Resume continuation — exact-head Fast PR and CI (2026-12-05)

- Exact source/test HEAD: `206c55592ff3e24a4d74a24cab5f36cef7729d8f`.
- `bash tests/run-fast-pr.sh` -> exit 0, `FAST_PR=PASS`. The invocation ran to completion; the native Apple Silicon runtime case was explicitly skipped by its host guard. Its end-of-run artifact closure passed `DERIVED_BUNDLE_PARITY`, `SHA256SUMS_PARITY`, `RELEASE_MANIFEST_PROVENANCE`, `RELEASE_ARTIFACT_ORDERING`, and `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`. Secret scan and public metadata scan also passed. The manifest warning that generated bundles name source/evidence HEAD `02e74d27` while documentation/checksum-only commits advance HEAD to `206c5559` is expected provenance behavior; no runtime bundle source changed after that source stamp.
- Exact-head GitHub pull-request workflows: lint `47465201572` SUCCESS; Windows client `47465201838` SUCCESS; macos-client `47465201611` SUCCESS; Engineering System `47465202332` SUCCESS; P0 derived synchronization `47465201568` SKIPPED by policy. The skipped job is not counted as a pass.
- Isolated SNI feasibility check: fetched the exact Ubuntu 24.04 `libnginx-mod-stream` package into `/tmp`, extracted it under `/tmp` without installing it, and ran `/usr/sbin/nginx -t` against a temporary loopback-only config containing an exact hostname map for two upstream TLS ports and a closed default route. Syntax check passed. No service/config on the host was touched. This confirms the available distro module can parse the proposed routing shape, but it is not product integration, SNI traffic evidence, or HSI-1/HSI-3 acceptance.
- Exact residual IDs remain: HSI-0 (real Remote Service app-route cookie evidence); HSI-1 (shared-443 passthrough, unknown-SNI denial and strict routing/Host behavior); HSI-2 (restore/rollback acceptance and broader lifecycle); HSI-3 (same-profile product-route browser acceptance, negatives, WebSocket); HSI-4 (documentation/audit/final exact-head acceptance); MHJ-0..5 partial platform/transport/client/cap policy work; PKG-0..5 not started pending HSI order; A1..A15 current independent re-audit and 244-behavioral-closure; N-002 and N-003; and the fail-fast full `tests/run-all.sh` final candidate run.
- Next: implement/test shared-443 SNI routing only after wiring its module capability, lifecycle refresh and fail-closed behavior into the project-owned frontend; keep passthrough semantics and existing port routes. Then exercise the loopback product route in a real browser. Do not describe the isolated config parse as completion.
