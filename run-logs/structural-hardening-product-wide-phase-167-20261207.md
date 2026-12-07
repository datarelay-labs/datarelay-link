# Structural hardening product-wide — Phase 167

## Single-role test cleanup and safe diagnostics on conflicting state

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- SRE-3 audit found stale active expectations for a merged Server/Agent CLI surface and uninstall-preserves-other-role behavior. The same audit run found that the ordinary Doctor integration test could not inspect a conflicting host because `frpctl` rejected even read-only diagnostics.
- RED evidence: the completion regression failed with `dual missing set`; navigation parity failed on the already-removed `both.system`; the core lifecycle regression failed when the old Agent uninstall preservation fixture was rejected as a conflict; and the Doctor integration returned no JSON for the conflicting-role scenario.
- Fixes:
  - Remove positive combined-role Tab/navigation fixtures and test that conflict state exposes no Server/Agent-specific completion roots. Remove the dead `both.system` parity assumptions and restrict CLI example matrices to Server and Agent roles.
  - Convert dual-role uninstall preservation tests to conflict refusal with byte-for-byte file snapshots, preserving the normal single-role Server purge test and role-specific transaction-marker isolation test. Convert install “rollback preservation” coverage to assert preflight conflict refusal and no mutation.
  - Mark role-neutral ConfigurationBundle workflow scope as `any`; reject workflow-help requests for invalid roles.
  - Keep the conflict boundary fail-closed while allowing direct read-only `system diagnostics`; mutating requests still fail before the canonical handler is called. The CLI Reference now states this narrow diagnostic recovery path.
- GREEN receipts: `bash tests/test-frpctl-completion.sh` PASS; `python3 tests/test-navigation-target-parity.py` PASS 3/3; `python3 tests/test-v24-final-closure.py HelpTerminologyClosure` PASS; the two focused CLI Feature remediation help/recovery tests PASS 2/2; `python3 tests/test-operational-ux-cli-recovery-closure.py` PASS 18/18; `python3 tests/test-public-cli-grammar-parity.py` PASS; `bash tests/test-core-correctness-lifecycle.sh` PASS; `bash tests/test-fresh-install-sandbox-rollback.sh` PASS; `bash tests/test-frpctl.sh` PASS; `bash tests/test-support-bundle.sh` PASS; `bash tests/test-frpctl-doctor.sh` PASS (`DOCTOR_TESTS=PASS`); conflict dispatch regression PASS 1/1; `bash tests/test-cli-information-architecture.sh` PASS; Python compilation and `git diff --check` PASS.
- Tests used disposable fixtures only. No installed/shared host was touched.

## Exact residual IDs

- SRE-1 remains open for native Windows/macOS/Server lifecycle and real race acceptance. SRE-3 remains open for integrated single-role lifecycle, final-candidate qualification, and independent audit. ACR/SRE-4 reconciliation remains open.
- CLI-DISC-001..008 remain open for installed live Server/Agent inventory, native macOS/libedit, full novice journeys, and frozen-candidate acceptance.
- Remote Service UX remains open for installed/live Server-Agent paths, negotiated capabilities, offline/timeout behavior, native platforms, and final-candidate acceptance.
- ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 applicable real user lanes and mixed-scenario evidence; P0 terminal artifact closure; A1–A15; N-002/N-003/N-006; F-014/F-012 exact-candidate review; 244 behavioral rows (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; and final same-candidate qualification remain open.
- Excluded by current owner scope: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

Pushed code commit `7cd359d61ad17761792e856513d2ff1e1c17c4ac` to PR #339 and verified exact PR head. GitHub combined statuses `[]`; push workflow runs `[]`; no CI PASS is claimed.

No full suite, exhaustive audit, artifact refresh, live E2E, merge, Ready, release, deployment, production, or shared-host action was performed.
