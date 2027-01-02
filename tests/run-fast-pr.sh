#!/usr/bin/env bash
# Fast deterministic PR gate. Full run-all.sh remains stable-candidate/release qualification.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

echo "=== shell syntax ==="
git ls-files -z '*.sh' | xargs -0 -r -n 1 bash -n --
./tests/test-shell-syntax-enumeration.sh

echo "=== Python compile ==="
git ls-files '*.py' -z | xargs -0 -r python3 -m py_compile
python3 tests/test-umcp-python-baseline.py
python3 tests/test-umcp-python-server-retired.py
python3 tests/test-mcp-startup-config.py
python3 tests/test-e2e-isolated-env.py
python3 tests/test-umcp-oauth-adapter.py
python3 tests/test-umcp-agent-completion.py
# Rust endpoint tests replace the retired Python public HTTP/OAuth suite.

echo "=== structural ratchet and retro-detection manifest ==="
# New structural violations, unremoved fixed entries, an uncovered closure and a manifest entry
# without a runnable verifier all fail the PR. The slow behavioural proof (verifiers fail on the
# defective commit) runs in lint.yml `retro-detection` on main/tags and on demand.
python3 tools/structure_lint.py --check
python3 tests/test-structure-lint.py
python3 tests/test-shell-negation-guard.py
python3 tests/test-structure-lint-rules-v2.py
python3 tests/test-worktree-audit-process-visibility.py
python3 tests/test-agent-residue-safety.py
python3 tests/test-control-db-pragmas.py
python3 tests/test-retro-detect-report.py
python3 tools/retro_detect.py --verify-manifest
if git rev-parse --verify -q origin/main >/dev/null 2>&1; then
  python3 tools/structure_lint.py --check --against "$(git merge-base HEAD origin/main)"
fi

echo "=== pinned Rust runtime regression ==="
cargo +1.75.0 test --locked --manifest-path native/drlink-egress/Cargo.toml
cargo +1.75.0 build --release --locked --manifest-path native/drlink-egress/Cargo.toml
cargo +1.75.0 test --locked --manifest-path native/drlink-mcp-runtime/Cargo.toml
cargo +1.75.0 build --release --locked --manifest-path native/drlink-mcp-runtime/Cargo.toml
python3 scripts/verify-native-runtime-assets.py
python3 scripts/verify-native-mcp-server-assets.py
python3 scripts/check-native-linux-abi.py
cargo +1.75.0 test --locked --manifest-path native/drlink-mcp-server/Cargo.toml
cargo +1.75.0 build --release --locked --manifest-path native/drlink-mcp-server/Cargo.toml
python3 tests/test-umcp-rust-server.py
python3 tests/test-mcp-owner-watchdog.py
python3 tests/test-agent-native-launch.py
python3 tests/test-native-runtime-package-selection.py
python3 tests/test-nra-allocator-tls-fixture.py
python3 tests/test-native-linux-abi.py
DRLINK_EGRESS_RUNTIME=rust \
DRLINK_EGRESS_NATIVE_LIBRARY="$ROOT/native/drlink-egress/target/release/libdrlink_egress.so" \
python3 tests/test-egress-rust-relay.py
DRLINK_MCP_RUNTIME=rust \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so" \
python3 tests/test-mcp-rust-runtime.py
DRLINK_MCP_RUNTIME=rust \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so" \
python3 tests/test-mcp-bridge-workers.py
DRLINK_MCP_RUNTIME=rust \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so" \
python3 tests/test-mcp-bridge-call-budget.py
DRLINK_MCP_RUNTIME=rust \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so" \
python3 tests/test-mcp-server-full-control.py
python3 tests/test-approval-account-drift.py
DRLINK_MCP_RUNTIME=rust \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so" \
python3 tests/test-mcp-server-local-executor.py
echo "=== human E2E finding → fast regression links (supporting only) ==="
python3 tests/test_persona_findings.py
python3 tools/persona_findings.py

echo "=== version and release governance ==="
./scripts/check-version-consistency.sh
./tests/test-version-governance.sh

echo "=== public CLI / contract regressions ==="
# Catch orphaned full-suite tests and installer config drift before main merge.
bash tests/test-orphan-suite-coverage.sh
bash tests/test-single-role-preflight.sh
python3 tests/test-restore-preflight.py
python3 tests/test-v24-restore-client-inventory.py
python3 tests/test-v24-managed-host-retirement.py
bash tests/test-frp-update.sh
bash tests/test-cli-information-architecture.sh
python3 tests/test-worktree-audit.py
bash tests/test-server-install-config.sh
bash tests/test-installer-failure-reporting.sh
bash tests/test-agent-maintenance-failures.sh
bash tests/test-http-readiness.sh
./tests/test-cli-catalog-parity.sh
python3 tests/test-public-cli-grammar-parity.py
python3 tests/test-ai-access-rule-discovery.py
bash tests/test-frpctl-pty-completion.sh
python3 tests/test-hsi-browser-isolation.py
# The complete menu copy/route contract is cheap in focused mode; the full
# 56-case navigation and Wizard suite remains in run-all.sh.
python3 tests/test-cli-navigation-consistency.py \
  FrpctlMenuBehaviour.test_every_navigation_action_has_a_purpose_description \
  FrpctlMenuBehaviour.test_navigation_commands_and_workflows_resolve_to_implementations \
  PublicCommandInventory.test_help_commands_matches_role_and_hidden_catalog_inventory \
  PublicCommandInventory.test_every_public_command_path_token_is_reachable_by_tab_for_its_role \
  PublicCommandInventory.test_question_help_exposes_every_public_path_and_role_argument_choice \
  PublicCommandInventory.test_question_help_exposes_every_tail_field_and_enum_for_role \
  PublicCommandInventory.test_question_help_exposes_every_positional_argument_stage \
  PublicCommandInventory.test_public_positional_selector_candidates_match_role_and_acceptance \
  PublicCommandInventory.test_tail_fields_and_enumerated_values_are_reachable_by_tab \
  PublicCommandInventory.test_quoted_paths_with_spaces_remain_one_argument_and_bad_quotes_fail_closed
# User-visible list -> immutable selector -> detail, plus Zero-Touch LAN authority.
# These were previously absent from the PR gate despite being release-blocking.
python3 tests/test-v24-ux02-remote-service-wizard.py
python3 tests/test-v24-managed-remote-service-wizard.py
python3 tests/test-v24-ux03-service-diagnosis.py
python3 tests/test-v24-ux03-remote-service-show-diagnosis.py
python3 tests/test-v24-managed-host-liveness.py
python3 tests/test-cli-inventory-selection-journey.py
python3 tests/test-enrolled-routed-target-parity.py
python3 tests/test-mcp-owner-default-access.py
python3 tests/test-server-online-bootstrap.py
python3 tests/test-package-distribution.py
python3 tests/test-install-txn-state-query.py
python3 tests/test-rollback-stale-control-socket.py
python3 tests/test-port-reservation-identity.py
python3 tests/test-zero-touch-entry-fields.py
python3 tests/test-zero-touch-locator-index.py
# The real Stage-1 root check and Server-local approval must also be
# exercised on unprivileged CI runners, without mocking product privilege.
if [[ "$(id -u)" == 0 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test-zero-touch-entry-approval.py
else
  sudo -n env PYTHONDONTWRITEBYTECODE=1 "$(command -v python3)" -B tests/test-zero-touch-entry-approval.py
fi
# Needs real root as well: every parent directory of its fixtures must belong to root.
if [[ "$(id -u)" == 0 ]]; then
  PYTHONDONTWRITEBYTECODE=1 ./tests/test-frpctl-doctor.sh
else
  sudo -n env PYTHONDONTWRITEBYTECODE=1 ./tests/test-frpctl-doctor.sh
fi
python3 tests/test-zero-touch-operator-command-bound.py
python3 tests/test-zero-touch-public-fqdn-trust.py
python3 tests/test-zero-touch-private-ca-fqdn-ip-fallback.py
bash tests/test-zero-touch-installer-readiness.sh
python3 tests/test-zero-touch-guided-preflight.py
python3 tests/test-operator-input-validation.py
python3 tests/test-remote-service-activation-exit.py
python3 tests/test-hsi-service-hostnames.py
python3 tests/test-hsi-application-intent.py
python3 tests/test-hsi-publication-domain.py
python3 tests/test-hsi-certificate-scope.py
python3 tests/test-web-authority.py
python3 tests/test-web-source-compilation.py
python3 tests/test-web-manager.py
python3 tests/test-web-move.py
python3 tests/test-web-names.py
python3 tests/test-selinux-policy.py
python3 tests/test-guided-server-setup.py
python3 tests/test-operator-guidance-uat13.py
python3 tests/test-guided-ai-access.py
python3 tests/test-wildcard-certificate.py
python3 tests/test-v24-remote-service-distributed-atomicity.py RemoteServiceDistributedAtomicity.test_managed_request_applies_and_receipts_public_hostname
python3 tests/test-remote-service-upsert-no-churn.py RemoteServiceUpsertNoChurn.test_agent_hostname_value_is_validated_stored_and_returned
python3 tests/test-remote-service-upsert-no-churn.py RemoteServiceUpsertNoChurn.test_idna_hostnames_repeat_sync_use_server_canonical_value_without_churn
python3 tests/test-remote-service-upsert-no-churn.py RemoteServiceUpsertNoChurn.test_legacy_noncanonical_hostname_is_canonicalized_once_then_stable
python3 tests/test-v24-runtime-allocator.py RuntimeApplyRemoveTests.test_hsi_agent_cli_hostname_is_sent_and_persisted
python3 tests/test-zero-touch-doc-contract.py
bash tests/test-zero-touch-short-url.sh
python3 tests/test-cli-feature-scenario-remediation.py
python3 tests/test-cli-only-e2e-delta-triage.py
# Immutable candidate=provenance commit; installed CLI Source HEAD=content parent.
python3 tests/test-e2e-candidate-identity.py
python3 tests/test-cli-only-e2e-contract.py
python3 tests/test-e2e-lab-readiness.py
python3 tests/test-e2e-host-inventory.py
python3 tests/test-e2e-scenario-lifecycle.py
python3 tests/test-guided-configuration-input.py
python3 tests/test-human-ux-cli-session-timeout.py
python3 tests/test-access-plugin-newuserconn-burst.py
python3 tests/test-access-plugin-fairness.py
python3 tests/test-repl-live-inventory.py
python3 tests/test-client-python-runtime.py
python3 tests/test-agent-setup-through-server.py
python3 tests/test-cli-reconciliation-role-parser-regression.py
python3 tests/test-permission-dependency-recovery.py
python3 tests/test-internet-access-recovery-guidance.py
python3 tests/test-doctor-egress-sqlite-authority.py
python3 tests/test-doctor-permission-guidance.py
python3 tests/test-agent-status-policy-generation.py
python3 tests/test-enrollment-retention-recovery-guidance.py
python3 tests/test-public-help-required-operands.py
python3 tests/test-cli-name-spelling-and-examples.py
python3 tests/test-ai-path-scope-patterns.py
python3 tests/test-execution-exceptions.py
python3 tests/test-central-execution-accounts.py
python3 tests/test-restored-ai-identity-return.py
python3 tests/test-request-batch-isolation.py
python3 tests/test-mcp-overload-answer.py
python3 tests/test-file-size-limit-transport.py
python3 tests/test-remote-access-identity.py
python3 tests/test-internet-access-shared-address.py
python3 tests/test-ai-permission-names.py
python3 tests/test-slow-connections.py
python3 tests/test-allocator-memory-retention.py
python3 tests/test-recovery-details.py
python3 tests/test-agent-service-state.py
python3 tests/test-agent-lifecycle-worker.py
python3 tests/test-diagnosis-sources.py
python3 tests/test-policy-edit-review.py
python3 tests/test-repository-scans.py
python3 tests/test-install-precautions.py
python3 tests/test-install-deployment-mode.py
python3 tests/test-product-terms.py
python3 tests/test-agent-install-approval.py
python3 tests/test-allocator-ca-single-certificate.py
python3 tests/test-mcp-certificate-age.py
python3 tests/test-agent-attempts.py
python3 tests/test-managed-host-selection.py
python3 tests/test-callback-server-overload.py
python3 tests/test-service-log-links.py
python3 tests/test-mcp-acceptance-contract.py
python3 tests/test-oauth-registration-and-token-lifecycle.py
bash tests/test-release-signature.sh
python3 tests/test-backup-encryption.py
python3 tests/test-cli-automation.py
python3 tests/test-native-restore-confirmation.py
python3 tests/test-execution-approval-record.py
python3 tests/test-uei-account-roles.py
python3 tests/test-mcp-tls-renewal-schedule.py
python3 tests/test-software-rollback.py
python3 tests/test-retired-program-files.py
python3 tests/test-operator-tool-safety.py
python3 tests/test-software-rollback-cli.py
./tests/test-software-rollback-wrapper.sh
python3 tests/test-audit-tail-validation.py
python3 tests/test-public-audit-control-history.py
python3 tests/test-full-e2e-public-recovery-regressions.py
python3 tests/test-cli-rule-selector-and-runtime-recovery.py
python3 tests/test-native-public-consent.py
python3 tests/test-client-uninstall-arguments.py
python3 tests/test-v24-agent-bundle-synchronization-lock.py
python3 tests/test-frpc-proxy-isolation.py
python3 tests/test-agent-proxy.py
python3 tests/test-agent-proxy-transport.py
python3 tests/test-agent-proxy-mgmt.py
./tests/test-agent-proxy-frpc.sh
python3 tests/test-agent-proxy-cli.py
python3 tests/test-agent-proxy-grammar.py
./tests/test-agent-proxy-cli.sh
./tests/test-agent-proxy-signals.sh
python3 tests/test-root-entrypoints-disable-bytecode.py
python3 tests/test-install-grant.py
./tests/test-uninstall-install-grant-temps.sh
python3 tests/test-install-grant-api.py
python3 tests/test-install-grant-client.py
./tests/test-install-grant-shell.sh
python3 tests/test-zero-touch-customer-proxy.py
bash tests/test-agent-candidate-payload.sh
bash tests/test-status-surface-parity.sh
bash tests/test-cli-protected-backend-guidance.sh
bash tests/test-guided-ux.sh
bash tests/test-proxy-readiness-session-causality.sh
bash tests/test-client-proxy-health-wait.sh
bash tests/test-macos-proxy-wait-cursor.sh
bash tests/test-wait-for-proxies-portable-awk.sh
bash tests/test-uninstall-darwin-partial-install.sh
bash tests/test-apply-pending-legacy-recovery.sh
bash tests/test-macos-bash32-client.sh
bash tests/test-macos-bash32-host-role-lock.sh
python3 tests/test-enrollment-public-guidance.py
python3 tests/test-no-legacy-current-surface.py
python3 tests/test-canonical-runtime-policy.py
python3 tests/test-runtime-generation-atomicity.py
python3 tests/test-transition-registry-contract.py
python3 tests/test-schema-migration-transaction-boundaries.py
python3 tests/test-batch-transaction-ownership.py
python3 tests/test-legacy-restrictive-fail-closed.py
python3 tests/test-v24-managed-host-long-jobs.py
python3 tests/test-server-fixed-pool-migration.py
python3 tests/test-v24-agent-bundle-absent-idempotency.py
python3 tests/test-v24-server-bundle-absent-idempotency.py
python3 tests/test-v24-remote-binding-uniqueness.py
python3 tests/test-v24-sqlite-row-dependencies.py
python3 tests/test-v24-upgrade-policy-preservation.py
python3 tests/test-v24-bundle-preview-writer-isolation.py
python3 tests/test-v24-bootstrap-catalog-convergence.py
python3 tests/test-v24-bundle-stale-plan-safety.py
python3 tests/test-zero-touch-command-exit.py
bash tests/test-client-rollback-absent-unit.sh
bash tests/test-client-upgrade-enrolled-state.sh
bash tests/test-client-upgrade-new-payload-file.sh
bash tests/test-client-upgrade-err-trap-subshell.sh
bash tests/test-client-upgrade-legacy-supervisor.sh
python3 tests/test-agent-bundle-fresh-catalog.py
python3 tests/test-short-url-qualified-provenance.py
python3 tests/test-short-url-cleanup.py
python3 tests/test-short-url-derived-installer.py
python3 tests/test-legacy-backup-migration.py
python3 tests/test-egress-runtime-no-list-permission.py
python3 tests/test-egress-control.py EgressHardeningFeatureTests.test_large_request_body_spool_is_private_and_unlinked_while_open
python3 tests/test-v24-ux06-expiry-relay.py
python3 tests/test-rule-expiry-latch.py
python3 tests/test-access-stop-and-bypass.py
python3 tests/test-remote-services-independent.py
python3 tests/test-v24-upgrade-reconcile.py
python3 tests/test-doctor-proxy-identity.py
python3 tests/test-doctor-agent-runtime-projection.py
python3 tests/test-agent-idle-runtime-health.py
python3 tests/test-agent-catalog-progress.py
bash tests/test-fresh-client-source-provenance.sh
bash tests/test-archive-source-stamp.sh
python3 tests/test-fresh-client-trust-bootstrap.py
python3 tests/test-zero-touch-windows-pin.py
python3 tests/test-v24-final-closure.py
python3 tests/test-v24-bundle-duplicate-mapping-keys.py
python3 tests/test-v24-doc-consistency.py
python3 tests/test-e2e-owner-preflight-procedure.py
python3 tests/test-release-recovery-dual-role-audit-docs-closure.py
python3 tests/test-v24-cli-product-closure.py
python3 tests/test-v24-user-lifecycle-ux.py
python3 tests/test-v24-cli-workflow-semantic-parity.py
python3 tests/test-v24-rule-activation-ack.py
python3 tests/test-v24-readonly-selector-operands.py
python3 tests/test-v24-admin-concurrency-ux.py
python3 tests/test-v24-reference-delete-serialization.py
python3 tests/test-v24-reference-delete-upsert-race.py
python3 tests/test-v24-network-object-remote-reference.py
python3 tests/test-p013-policy-hotpath.py
python3 tests/test-access-plugin-integrity-hotpath.py
python3 tests/test-access-decision-verification.py
python3 tests/test-access-plugin-hotpath-efficiency.py
python3 tests/test-access-plugin-connection-reuse.py
python3 tests/test-access-plugin-db-reader-bound.py
python3 tests/test-revision-snapshot-retention.py
python3 tests/test-v24-offline-tombstone-duplicate.py

echo "=== Native MCP full-control regressions ==="
python3 tests/test-mcp-server-full-control.py
python3 tests/test-mcp-full-control-rollout.py
python3 tests/test-execution-approval-migration.py
python3 tests/test-mcp-server-self.py
python3 tests/test-mcp-bridge-internal-error-logging.py
python3 tests/test-mcp-bridge-intent-audit.py
DRLINK_FAST_PR=1 python3 tests/test-mcp-managed-host-jobs.py
python3 tests/test-mcp-bridge-job-metrics.py
python3 tests/test-mcp-bridge-call-budget.py
python3 tests/test-mcp-bridge-db-ownership.py
python3 tests/test-db-change-watcher.py
python3 tests/test-db-topic-wake.py
python3 tests/test-held-claim-wake.py
python3 tests/test-agent-held-claim.py
python3 tests/test-cli-examples-and-names.py
python3 tests/test-update-keeps-service-access.py
python3 tests/test-mcp-bridge-held-claim.py
python3 tests/test-mcp-bridge-workers.py
python3 tests/test-lperf-egress-benchmark.py
python3 tests/test-ai-access-eval-equivalence.py
python3 tests/test-ai-jobs-schema-once.py
python3 tests/test-ai-job-history-cost.py
python3 tests/test-mcp-public-tls-lifecycle.py \
  McpTlsLifecycleTests.test_stopped_frontend_does_not_block_private_ca_or_import_recovery \
  McpTlsLifecycleTests.test_http01_publication_still_denies_unavailable_frontend_worker
bash tests/test-project-file-manifest.sh

echo "=== derived artifact closure ==="
bash tests/test-change-closure-artifacts.sh

echo "=== repository safety ==="
./scripts/secret-scan.sh
./scripts/check-public-metadata.sh
git diff --check HEAD -- . ':!third_party/frp/v0.72.1/LICENSE'

echo "FAST_PR=PASS"
