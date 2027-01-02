#!/usr/bin/env bash
# Full local regression suite (CI lint job equivalent, minus bundle rebuild).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1
export FRP_TEST_RUN="run-all-$$"
# Leaked interactive/debug roots divert role-specific txn markers via frp_txn_marker_path
# precedence and produce false rollback-marker failures across the suite.
unset FRP_UPDATE_ROOT FRP_DEPLOY_TEST_ROOT FRP_SERVER_TEST_ROOT \
  FRP_CLIENT_TEST_ROOT FRP_UNINSTALL_TEST_ROOT FRP_ROLE_TEST_ROOT \
  FRP_EXPECTED_SOURCE_REF FRP_TXN_SOURCE_REF FRP_EXPECTED_SOURCE_HEAD \
  FRP_RELEASE_CHANNEL FRP_EXPECTED_RELEASE_CHANNEL \
  FRP_BOOTSTRAP_URL FRP_CLIENT_INSTALLER_URL FRP_WINDOWS_CLIENT_INSTALLER_URL \
  FRP_CTL_TEST_INPUT FRP_CTL_TEST_ROOT FRP_CTL_DRY_RUN FRP_CTL_ROLE \
  FRP_CTL_BIN_DIR FRP_CTL_FORCE_DRLINK || true

echo "=== MCP SDK prerequisite ==="
# Official MCP SDK is a release-blocking interop dependency (VERSION_POLICY).
# Provision a pinned, repo-local venv instead of relying on /tmp/mcp-sdk-venv.
export DRLINK_MCP_SDK_PYTHON
DRLINK_MCP_SDK_PYTHON="$(./tests/ensure-mcp-sdk-venv.sh | tail -n 1)"
echo "DRLINK_MCP_SDK_PYTHON=$DRLINK_MCP_SDK_PYTHON"

echo "=== shell syntax ==="
git ls-files -z '*.sh' | xargs -0 -r -n 1 bash -n --
git ls-files -z -o --exclude-standard '*.sh' | xargs -0 -r -n 1 bash -n --
# Extensionless entrypoints need the same one-script-per-parser guarantee.
for script in tools/frp-project-update tools/frp-update \
  tools/frp-upstream tools/frp-client tools/frpctl; do
  bash -n -- "$script"
done
./tests/test-shell-syntax-enumeration.sh

echo "=== Python compile ==="
python3 -m py_compile server/frp-port-allocator.py server/frp-access-plugin.py server/frp-egress-gateway.py server/drlink-tcp-egress.py server/migrate_token.py scripts/build-bundles.py scripts/generate-sbom.py scripts/check-chatgpt-owner-acceptance.py lib/frp_mgmt_auth.py lib/frp_pki.py lib/frp_frontend.py lib/frp_doctor.py lib/frp_install_txn.py lib/frp_client_registry.py lib/frp_audit.py lib/frp_project_files.py lib/frp_control_locks.py lib/frp_server_config.py lib/frp_zero_touch.py lib/drlink_qualified_artifacts.py lib/frp_ctl_grammar.py lib/frp_cli_catalog.py lib/frp_version_identity.py lib/frp_ctl_repl.py lib/drlink_cli.py lib/drlink_cli_json.py lib/frp_enrollment_lifecycle.py lib/frp_access_control.py lib/frp_egress_control.py lib/frp_egress_runtime.py lib/frp_infrastructure_ports.py lib/frp_health_check.py lib/frp_service_profiles.py lib/frp_machine_id.py lib/frp_bounded_server.py lib/frp_public_suffix.py lib/frp_policy_fingerprint.py lib/frp_state_paths.py lib/drlink_control_db.py lib/drlink_control_plane.py lib/drlink_control_cli.py lib/drlink_ai_agent.py lib/drlink_mcp_bridge.py lib/drlink_agent_payload.py
python3 -m py_compile tools/frp-create-client tools/frp-enrollments tools/frp-enrollment-revoke tools/frp-enrollment-purge tools/frp-enroll-bulk tools/frp-server-set tools/frp-backup tools/frp-restore
python3 -m py_compile tests/test-allocator.py tests/test-chatgpt-owner-acceptance.py tests/test-enrollment-security.py tests/test-mgmt-identity.py tests/test-pki-https.py tests/test-bootstrap-ticket.py tests/test-frontend-proxy.py tests/test-allocator-rejected-body-drain.py tests/test-single443-mgmt-origin.py tests/test-client-registry.py tests/test-access-control.py tests/test-egress-control.py tests/test-service-profiles.py tests/test-egress-create-safe-default.py tests/test-policy-fingerprint.py tests/test-strict-cli-parsing.py tests/test-cli-backend-reverse-parity.py tests/test-enabled-egress-mutation-confirm.py tests/test-allocator-tls-slow-handshake.py tests/test-http-relay-half-close-idle.py tests/test-http-connection-critical-headers.py tests/test-nonce-capacity-replay.py tests/test-restore-corrupt-current.py tests/test-egress-confirm-toctou.py tests/test-state-paths-backup-restore.py tests/test-enrollment-ttl-help.py tests/test-enrollment-pair-atomicity.py tests/test-enrollment-retention-policy.py tests/test-frpctl-completion-inventory.py tests/test-cli-flag-metadata.py tests/test-operator-workflow-regressions.py tests/test-mcp-public-tls-lifecycle.py tests/test-oauth-cimd-ssrf.py tests/test-bounded-zero-touch.py tests/test-configuration-bundle.py tests/test-read-only-db-contention.py tests/mcp_sdk_interop_client.py tests/mcp_sdk_env.py tests/test-qualified-artifacts.py tests/test-v24-ai-policy-cli-parity.py tests/test-egress-concurrency-isolation.py tests/test-egress-parent-traverse.py tests/test-egress-runtime-no-list-permission.py

# Check complete test registration before the expensive full functional suite.
# Previously this ran last and wasted an entire CI run when new tests were
# forgotten; preserve fail-closed orphan detection while failing fast.
echo "=== test registration completeness ==="
./tests/test-orphan-suite-coverage.sh
python3 tests/test-shell-negation-guard.py
python3 tests/test-worktree-audit.py
python3 tests/test-worktree-audit-process-visibility.py
python3 tests/test-schema-migration-transaction-boundaries.py
python3 tests/test-sqlite-partial-index-fallback.py
python3 tests/test-python-syntax-floor.py
python3 tests/test-ci-timing-bounds.py
python3 tests/test-legacy-restrictive-fail-closed.py
python3 tests/test-remote-access-open-connections.py
python3 tests/test-ai-access-records.py
python3 tests/test-v24-managed-host-long-jobs.py

echo "=== tests ==="
bash tests/test-frp-vendor-checksums.sh
# Fast PR regressions are also part of the complete push/tag/release suite.
python3 tests/test-agent-native-launch.py
python3 tests/test-agent-residue-safety.py
python3 tests/test-control-db-pragmas.py
python3 tests/test-e2e-isolated-env.py
python3 tests/test-mcp-owner-watchdog.py
python3 tests/test-mcp-rust-runtime.py
python3 tests/test-egress-rust-relay.py
python3 tests/test-transition-registry-contract.py
python3 tests/test-v24-ux06-expiry-relay.py
python3 tests/test-rule-expiry-latch.py
python3 tests/test-access-stop-and-bypass.py
python3 tests/test-remote-services-independent.py
python3 tests/test-native-runtime-package-selection.py
python3 tests/test-r1-evidence-source-commit.py
python3 tests/test-retro-detect-report.py
python3 tests/test_cli_only_e2e_generated_contract.py
python3 tests/test-navigation-target-parity.py
python3 tests/test-workflow-cli-ux-closure.py
# Development finding-to-regression feedback is supplementary only; it never grants user E2E PASS.
python3 tests/test_persona_findings.py
python3 tools/persona_findings.py
# Unified CLI100/owner fixes must execute in the full suite, not only Fast PR.
python3 tests/test-agent-bundle-fresh-catalog.py
python3 tests/test-cli-inventory-selection-journey.py
bash tests/test-cli-protected-backend-guidance.sh
bash tests/test-client-rollback-absent-unit.sh
bash tests/test-client-upgrade-enrolled-state.sh
bash tests/test-client-upgrade-new-payload-file.sh
bash tests/test-client-upgrade-err-trap-subshell.sh
bash tests/test-client-upgrade-legacy-supervisor.sh
python3 tests/test-enrolled-routed-target-parity.py
python3 tests/test-legacy-backup-migration.py
python3 tests/test-mcp-owner-default-access.py
python3 tests/test-runtime-generation-atomicity.py
python3 tests/test-server-fixed-pool-migration.py
python3 tests/test-short-url-qualified-provenance.py
python3 tests/test-short-url-cleanup.py
python3 tests/test-short-url-derived-installer.py
python3 tests/test-v24-agent-bundle-absent-idempotency.py
python3 tests/test-v24-bundle-preview-writer-isolation.py
python3 tests/test-v24-remote-binding-uniqueness.py
python3 tests/test-v24-server-bundle-absent-idempotency.py
python3 tests/test-v24-sqlite-row-dependencies.py
python3 tests/test-zero-touch-command-exit.py
python3 tests/test-agent-lifecycle-reconnect-sync.py
python3 tests/test-agent-online-catalog-edit-sync.py
python3 tests/test-agent-orphan-restore-no-churn.py
python3 tests/test-remote-service-upsert-no-churn.py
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
python3 tests/test-web-relay-dataplane.py
python3 tests/test-zero-touch-doc-contract.py
python3 tests/test-zero-touch-guided-preflight.py
python3 tests/test-operator-input-validation.py
python3 tests/test-server-online-bootstrap.py
python3 tests/test-package-distribution.py
python3 tests/test-zero-touch-entry-fields.py
python3 tests/test-zero-touch-locator-index.py
# The real Stage-1 root check and Server-local approval must also be
# exercised on unprivileged CI runners, without mocking product privilege.
if [[ "$(id -u)" == 0 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test-zero-touch-entry-approval.py
else
  sudo -n env PYTHONDONTWRITEBYTECODE=1 "$(command -v python3)" -B tests/test-zero-touch-entry-approval.py
fi
python3 tests/test-zero-touch-operator-command-bound.py
python3 tests/test-zero-touch-public-fqdn-trust.py
python3 tests/test-zero-touch-private-ca-fqdn-ip-fallback.py
bash tests/test-zero-touch-installer-readiness.sh
python3 tests/test-real-e2e-windows-command-parse.py
python3 tests/test-real-e2e-windows-preinstall-probe.py
# E2E defect regressions must run in the full suite as well as focused PR checks.
bash tests/test-agent-candidate-payload.sh
python3 tests/test-cli-only-e2e-delta-triage.py
python3 tests/test-cli-only-e2e-document-parity.py
python3 tests/test-client-uninstall-arguments.py
python3 tests/test-doctor-permission-guidance.py
python3 tests/test-frpc-proxy-isolation.py
python3 tests/test-frpctl-clear-nontty.py
python3 tests/test-frpctl-guided-test-explain.py
python3 tests/test-native-egress-library-and-enrollment-help.py
python3 tests/test-v24-agent-bundle-synchronization-lock.py
python3 tests/test-v24-agent-management-status-proof.py
python3 tests/test-v24-e2e-readiness-targeted.py
python3 tests/test-v24-network-object-remote-reference.py
python3 tests/test-v24-reference-delete-serialization.py
python3 tests/test-v24-selector-membership-impact.py
./tests/test-server-migration.sh
./tests/test-registry-init.sh
python3 tests/test-allocator.py
python3 tests/test-bootstrap-ticket.py
python3 tests/test-enrollment-security.py
python3 tests/test-enrollment-atomicity.py
python3 tests/test-enrollment-pair-atomicity.py
python3 tests/test-enrollment-retention-policy.py
python3 tests/test-mgmt-identity.py
python3 tests/test-mgmt-identity-first-gen-atomicity.py
./tests/test-client-config.sh
python3 tests/test-agent-proxy.py
python3 tests/test-agent-proxy-transport.py
python3 tests/test-agent-proxy-mgmt.py
./tests/test-agent-proxy-frpc.sh
python3 tests/test-agent-runtime-proxy-render.py
./tests/test-client-upgrade-customer-proxy.sh
./tests/test-client-upgrade-customer-proxy-e2e.sh
python3 tests/test-agent-proxy-cli.py
python3 tests/test-agent-proxy-grammar.py
./tests/test-agent-proxy-cli.sh
./tests/test-agent-proxy-signals.sh
python3 tests/test-root-entrypoints-disable-bytecode.py
./tests/test-agent-proxy-dispatch.sh
python3 tests/test-install-grant.py
./tests/test-uninstall-install-grant-temps.sh
python3 tests/test-server-policy-restart.py
python3 tests/test-install-grant-api.py
python3 tests/test-install-grant-client.py
python3 tests/test-install-grant-relay-socket.py
python3 tests/test-install-transport.py
python3 tests/test-agent-payload-helper-closure.py
python3 tests/test-ieap-host-harness.py
./tests/test-install-grant-shell.sh
python3 tests/test-zero-touch-customer-proxy.py
./tests/test-client-allocator-url.sh
./tests/test-client-platform.sh
./tests/test-install-enrolled-proxy-verification.sh
for macos_test in ./tests/test-macos-*.sh; do
  bash "$macos_test"
done
./tests/test-portability.sh
./tests/test-systemd-runtime-prep.sh
./tests/test-server-install-config.sh
./tests/test-http-readiness.sh
./tests/test-qualified-artifacts.sh
bash tests/test-fresh-client-source-provenance.sh
bash tests/test-archive-source-stamp.sh
python3 tests/test-qualified-artifacts.py
./tests/test-install-config-hardening.sh
./tests/test-install-server-help.sh
./tests/test-qual-gate-truthfulness.sh
./tests/test-public-hostname.sh
./tests/test-allocator-ready.sh
./tests/test-create-client.sh
./tests/test-zero-touch-bootstrap.sh
./tests/test-pending-enroll-recovery.sh
./tests/test-ssh-explicit-user.sh
./tests/test-io-hardening.sh
./tests/test-pending-enrollments.sh
./tests/test-show-enrollments.sh
./tests/test-enrollment-retention.sh
python3 tests/test-core-correctness-p1.py
./tests/test-core-correctness-lifecycle.sh
./tests/test-cli-hardening.sh
./tests/test-cli-catalog-parity.sh
python3 tests/test-no-legacy-current-surface.py
python3 tests/test-canonical-runtime-policy.py
./tests/test-enroll-bulk.sh
./tests/test-zero-service-client.sh
./tests/test-client-groups.sh
python3 tests/test-client-registry.py
python3 tests/test-control-state-global-lock.py
python3 tests/test-restore-preflight.py
python3 tests/test-restore-readiness.py
./tests/test-frp-client.sh
./tests/test-client-lock-ownership.sh
./tests/test-source-arg.sh
./tests/test-lifecycle.sh
./tests/test-guided-ux.sh
./tests/test-verb-first-cli-ux.sh
./tests/test-cli-information-architecture.sh
python3 tests/test-chatgpt-owner-acceptance.py
python3 tests/test-mcp-server-self.py
python3 tests/test-mcp-bridge-internal-error-logging.py
python3 tests/test-mcp-bridge-intent-audit.py
python3 tests/test-ai-activity-empty-revisions.py
python3 tests/test-oauth-approval-failure-guidance.py
python3 tests/test-readonly-query-no-mutation.py
python3 tests/test-policy-enforcement-wording.py
python3 tests/test-mcp-verification-layers.py
python3 tests/test-config-bundle-review-flow.py
python3 tests/test-help-structure.py
python3 tests/test-synchronize-preview.py
python3 tests/test-help-roles-and-terms.py
python3 tests/test-permission-and-executor-guidance.py
python3 tests/test-mcp-server-wizard-steps.py
python3 tests/test-mcp-managed-host-jobs.py
python3 tests/test-mcp-bridge-job-metrics.py
python3 tests/test-mcp-bridge-call-budget.py
python3 tests/test-mcp-bridge-db-ownership.py
python3 tests/test-db-change-watcher.py
python3 tests/test-db-topic-wake.py
python3 tests/test-held-claim-wake.py
python3 tests/test-agent-held-claim.py
python3 tests/test-claim-path-cost.py
python3 tests/test-cli-examples-and-names.py
python3 tests/test-update-keeps-service-access.py
python3 tests/test-mcp-bridge-held-claim.py
python3 tests/test-mcp-bridge-workers.py
python3 tests/test-lperf-egress-benchmark.py
python3 tests/test-ai-access-eval-equivalence.py
python3 tests/test-ai-jobs-schema-once.py
python3 tests/test-ai-job-history-cost.py
python3 tests/test-mcp-server-local-executor.py
python3 tests/test-umcp-python-baseline.py
python3 tests/test-umcp-python-server-retired.py
python3 tests/test-umcp-oauth-adapter.py
python3 tests/test-umcp-agent-completion.py
# Exercise the packaged Rust executable, not an unbuilt Cargo target.
mcp_target="$(rustc +1.75.0 -vV | sed -n 's/^host: //p')"
case "$mcp_target" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
  *) echo "ERROR: unsupported native Server qualification target: $mcp_target" >&2; exit 1 ;;
esac
python3 scripts/verify-native-mcp-server-assets.py --target "$mcp_target"
python3 scripts/verify-native-runtime-assets.py --target "$mcp_target"
python3 scripts/check-native-linux-abi.py --target "$mcp_target"
DRLINK_MCP_SERVER_BINARY="$ROOT/lib/native/$mcp_target/drlink-mcp-server" \
DRLINK_MCP_NATIVE_LIBRARY="$ROOT/lib/native/$mcp_target/libdrlink_mcp_runtime.so" \
python3 tests/test-umcp-rust-server.py
python3 tests/test-native-linux-abi.py
python3 tests/test-mcp-server-full-control.py
python3 tests/test-approval-account-drift.py
python3 tests/test-mcp-full-control-rollout.py
python3 tests/test-execution-approval-migration.py
python3 tests/test-mcp-public-tls-lifecycle.py
python3 tests/test-oauth-cimd-ssrf.py
python3 tests/test-public-cli-grammar-parity.py
python3 tests/test-public-cli-runtime-matrix.py
python3 tests/test-lifecycle-cli-ux.py
python3 tests/test-cli-navigation-consistency.py
./tests/test-legacy-menu-navigation.sh
python3 tests/test-operational-ux-cli-recovery-closure.py
python3 tests/test-release-recovery-dual-role-audit-docs-closure.py
python3 tests/test-repl-live-inventory.py
./tests/test-real-e2e-canonical-cli.sh
./tests/test-client-upgrade.sh
python3 tests/test-agent-upgrade-runtime-preservation.py
python3 tests/test-client-python-runtime.py
python3 tests/test-agent-setup-through-server.py
./tests/test-client-upgrade-provenance.sh
./tests/test-ai-agent-unit-lifecycle.sh
./tests/test-safe-repo-copy.sh
bash ./tests/test-installed-client-update.sh
./tests/test-legacy-client-secure-bridge.sh
./tests/test-server-tempdir-isolation.sh
./tests/test-install-lifecycle.sh
./tests/test-partial-client-install-recovery.sh
./tests/test-uninstall-owned-frpc.sh
./tests/test-uninstall-stdin-execution.sh
./tests/test-uninstall-darwin-partial-install.sh
./tests/test-apply-pending-legacy-recovery.sh
./tests/test-uninstall-zero-residue.sh
./tests/test-frpctl.sh
./tests/test-status-surface-parity.sh
./tests/test-frpctl-suggest-portable.sh
./tests/test-frpctl-completion.sh
./tests/test-frpctl-pty-completion.sh
python3 tests/test-hsi-browser-isolation.py
python3 tests/test-ai-access-rule-discovery.py
./tests/test-frpctl-pty-prompt-backspace.sh
./tests/test-frpctl-pty-create-confirm.sh
./tests/test-installer-dns-prompt-pty.sh
./tests/test-installer-failure-reporting.sh
./tests/test-agent-maintenance-failures.sh
./tests/test-frp-compat-gate.sh
./tests/test-create-zero-touch.sh
python3 tests/test-bounded-zero-touch.py
python3 tests/test-configuration-bundle.py
python3 tests/test-read-only-db-contention.py
python3 tests/test-v24-cli-slice-a.py
./tests/test-zero-touch-short-command.sh
./tests/test-zero-touch-short-url.sh
python3 tests/test-zero-touch-windows-pin.py
python3 tests/test-fresh-client-trust-bootstrap.py
./tests/test-product-upgrade-policy.sh
# The doctor fixtures exercise the real root-owned Server execution
# configuration authority (every parent directory must be uid 0), so this test
# needs real root, like the entry approval test above. Product privilege checks
# are not mocked for unprivileged runners.
if [[ "$(id -u)" == 0 ]]; then
  PYTHONDONTWRITEBYTECODE=1 ./tests/test-frpctl-doctor.sh
else
  sudo -n env PYTHONDONTWRITEBYTECODE=1 ./tests/test-frpctl-doctor.sh
fi
./tests/test-port-architecture.sh
python3 tests/test-port-web-owner-writes.py
./tests/test-egress-port-architecture.sh
./tests/test-perf-baseline-evidence-contract.sh
python3 tests/test-perf-baseline-resource-measurement.py
./tests/test-harness-gate-truthfulness.sh
python3 tests/test-access-control-e2e-gate.py
python3 tests/test-egress-benchmark-churn-gate.py
python3 tests/test-hux-behavioral-finding-regressions.py
python3 tests/test-ieap-generated-guest-behavior.py
./tests/test-live-distro-smoke-behavior.sh
python3 tests/test-prod-qual-extended-snippets.py
./tests/test-prod-qual-finding-gates.sh
./tests/test-real-e2e-restore-verification.sh
./tests/test-short-url-safety-gates.sh
./tests/test-support-bundle-e2e-gate.sh
python3 tests/test-access-control.py
python3 tests/test-egress-control.py
python3 tests/test-fixed-tcp-egress.py
python3 tests/test-tcp-egress-admission-ordering.py
python3 tests/test-bounded-server-slot-release.py
# E2E-run 20261112 findings F-004..F-012 (root-cause regressions)
python3 tests/test-access-plugin-burst-capacity.py
python3 tests/test-access-plugin-db-reader-bound.py
python3 tests/test-bootstrap-ca-pin-mismatch-message.py
./tests/test-frpctl-manual-enrollment-lifetime.sh
python3 tests/test-v24-access-rule-lost-update.py
python3 tests/test-v24-ai-identity-unset-credential-cleanup.py
python3 tests/test-restored-ai-identity-return.py
python3 tests/test-v24-stale-apply-no-confirmation-prompt.py
python3 tests/test-v24-usage-error-newline.py
python3 tests/test-access-plugin-newuserconn-burst.py
python3 tests/test-access-plugin-fairness.py
python3 tests/test-egress-conn-log-traverse-only.py
python3 tests/test-egress-conn-log-rotation.py
python3 tests/test-egress-conn-log-rotation-concurrency.py
python3 tests/test-egress-shared-parent-permissions.py
python3 tests/test-egress-concurrency-isolation.py
python3 tests/test-p013-policy-hotpath.py
python3 tests/test-access-plugin-integrity-hotpath.py
python3 tests/test-access-decision-verification.py
python3 tests/test-access-plugin-hotpath-efficiency.py
python3 tests/test-access-plugin-connection-reuse.py
python3 tests/test-revision-snapshot-retention.py
python3 tests/test-egress-parent-traverse.py
python3 tests/test-egress-runtime-no-list-permission.py
python3 tests/test-egress-create-safe-default.py
python3 tests/test-enabled-egress-mutation-confirm.py
python3 tests/test-operator-workflow-regressions.py
python3 tests/test-egress-confirm-toctou.py
python3 tests/test-http-relay-half-close-idle.py
python3 tests/test-http-connection-critical-headers.py
python3 tests/test-nonce-capacity-replay.py
python3 tests/test-management-nonce-journal.py
python3 tests/test-restore-corrupt-current.py
python3 tests/test-state-paths-backup-restore.py
python3 tests/test-enrollment-ttl-help.py
python3 tests/test-frpctl-completion-inventory.py
python3 tests/test-cli-flag-metadata.py
python3 tests/test-allocator-tls-slow-handshake.py
python3 tests/test-policy-fingerprint.py
python3 tests/test-strict-cli-parsing.py
python3 tests/test-cli-backend-reverse-parity.py
python3 tests/test-egress-runtime-permissions.py
./tests/test-client-stop-fail-closed.sh
python3 tests/test-machine-id-validation.py
./tests/test-authoritative-state-missing.sh
./tests/test-target-health.sh
./tests/test-support-bundle.sh
python3 tests/test-support-bundle-log-sanitation.py
python3 tests/test-support-canonical-policy.py
python3 tests/test-service-profiles.py
./tests/test-user-facing-branding.sh
./tests/test-legacy-identity-migration.sh
./tests/test-legacy-frpc-unit-migration.sh
./tests/test-client-proxy-health-wait.sh
bash tests/test-proxy-readiness-session-causality.sh
bash tests/test-macos-proxy-wait-cursor.sh
bash tests/test-wait-for-proxies-portable-awk.sh
./tests/test-ca-bootstrap.sh
./tests/test-allocator-process-cleanup.sh
./tests/test-pki-https.py
python3 tests/test-frontend-proxy.py
python3 tests/test-allocator-rejected-body-drain.py
python3 tests/test-single443-mgmt-origin.py
./tests/test-frp-update.sh
bash tests/test-single-role-preflight.sh
./tests/test-server-project-update.sh
./tests/test-project-file-manifest.sh
python3 tests/test-server-manifest-import-closure.py
./tests/test-real-e2e-harness-static.sh
./tests/test-real-bundle-project-update.sh
./tests/test-release-docs.sh
./tests/test-release-artifact-ordering.sh
./tests/test-change-closure-artifacts.sh
./tests/test-probe-tcp-injection.sh
./tests/test-immutable-release-channel.sh
./tests/test-exact-sha-installer-provenance.sh
./tests/test-version-governance.sh
python3 tests/test-pre-release-exhaustive-gates.py
python3 tests/test-cli-feature-scenario-remediation.py
python3 tests/test-system-backup-help-no-artifact.py
python3 tests/test-cli-reconciliation-role-parser-regression.py
python3 tests/test-permission-dependency-recovery.py
python3 tests/test-internet-access-recovery-guidance.py
python3 tests/test-doctor-egress-sqlite-authority.py
python3 tests/test-agent-status-policy-generation.py
python3 tests/test-enrollment-retention-recovery-guidance.py
python3 tests/test-public-help-required-operands.py
python3 tests/test-cli-name-spelling-and-examples.py
python3 tests/test-ai-path-scope-patterns.py
python3 tests/test-execution-exceptions.py
python3 tests/test-central-execution-accounts.py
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
python3 tests/test-native-public-consent.py
python3 tests/test-enrollment-public-guidance.py
python3 tests/test-release-attest-binding.py
python3 tests/test-release-attest-subjects.py
python3 tests/test-stable-publication-projection.py
./tests/test-release-gate-target.sh
python3 tests/test-release-manifest-schema.py
./scripts/check-release-governance.sh
./tests/test-install-txn-rollback.sh
python3 tests/test-install-txn-state-query.py
python3 tests/test-rollback-stale-control-socket.py
python3 tests/test-port-reservation-identity.py
./tests/test-fresh-install-sandbox-rollback.sh
./tests/test-install-egress-db-readable.sh
python3 tests/test-audit-log.py
python3 tests/test-audit-tail-validation.py
python3 tests/test-public-audit-control-history.py
./tests/test-frp-compatibility.sh
./tests/test-backup-restore.sh
./tests/test-server-uninstall-fail-closed.sh
python3 tests/test-v24-upgrade-reconcile.py
python3 tests/test-v24-status-parity.py
python3 tests/test-v24-reference-delete-upsert-race.py
python3 tests/test-v24-bootstrap-catalog-convergence.py
python3 tests/test-v24-managed-host-policy.py
python3 tests/test-v24-ux02-remote-service-wizard.py
python3 tests/test-v24-managed-remote-service-wizard.py
python3 tests/test-v24-wizard-supported-service-choices.py
python3 tests/test-v24-wizard-group-and-noop.py
python3 tests/test-egress-session-peer-reauth.py
# Native Linux IPC requires the real packaged worker and freshly built probe.
# This is a regression gate, not a replacement for installed User E2E.
if [[ "$(uname -s)" == Linux ]]; then
  nra_target="$(rustc +1.75.0 -vV | sed -n 's/^host: //p')"
  case "$nra_target" in
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
    *) echo "ERROR: unsupported native Egress qualification target: $nra_target" >&2; exit 1 ;;
  esac
  cargo +1.75.0 build --locked --target "$nra_target" --manifest-path native/drlink-egress/Cargo.toml --example ipc_probe
  nra_probe="$ROOT/native/drlink-egress/target/$nra_target/debug/examples/ipc_probe"
  nra_worker="$ROOT/lib/native/$nra_target/drlink-egress-worker"
  test -x "$nra_probe" && test -x "$nra_worker"
  DRLINK_NRA_IPC_PROBE="$nra_probe" DRLINK_NRA_WORKER="$nra_worker" python3 tests/test-nra-egress-handoff.py
fi
python3 tests/test-mcp-universal-client-compat.py
python3 tests/test-session-expiry-admission-only.py
python3 tests/test-v24-ai-claim-revalidation.py
python3 tests/test-v24-central-queue-lifecycle.py
python3 tests/test-central-queue-operation-state.py
python3 tests/test-server-epoch-protocol.py
python3 tests/test-batch-transaction-ownership.py
python3 tests/test-v24-file-executor-safety.py
python3 tests/test-v24-mgmt-response-integrity.py
python3 tests/test-v24-ux03-service-diagnosis.py
python3 tests/test-v24-ux03-remote-service-show-diagnosis.py
python3 tests/test-v24-ux06-rule-expiry.py
python3 tests/test-v24-ux06-oneshot-expiry.py
python3 tests/test-v24-ux06-queued-ai-job-expiry.py
python3 tests/test-v24-ux06-bundle-expiry.py
python3 tests/test-v24-ux06-wizard-expiry.py
python3 tests/test-v24-ux06-show-expiry.py
python3 tests/test-v24-ux06-expiry-audit.py
python3 tests/test-v24-ux06-policy-expiry-audit.py
python3 tests/test-v24-ux06-expiry-persistence.py
python3 tests/test-v24-runtime-allocator.py
python3 tests/test-remote-service-activation-exit.py
python3 tests/test-doctor-agent-runtime-projection.py
python3 tests/test-agent-idle-runtime-health.py
python3 tests/test-v24-mgmt-api-auth.py
python3 tests/test-nra-allocator-tls-fixture.py
python3 tests/test-v24-cli-product-scenarios.py
python3 tests/test-v24-cli-product-closure.py
python3 tests/test-v24-false-pass-hardening.py
python3 tests/test-v24-final-closure.py
python3 tests/test-v24-doc-consistency.py
python3 tests/test-v24-ai-policy-cli-parity.py
python3 tests/test-v24-manual-e2e-findings.py
python3 tests/test-v24-cli-workflow-semantic-parity.py
python3 tests/test-v24-rule-activation-ack.py
python3 tests/test-v24-readonly-selector-operands.py
python3 tests/test-v24-revision-rollback.py
python3 tests/test-v24-direct-revision-guard.py
python3 tests/test-v24-admin-concurrency-ux.py
python3 tests/test-v24-ai-access-reference-integrity.py
python3 tests/test-v24-ai-path-scope-public-parity.py
python3 tests/test-v24-group-policy-test-false-assurance.py
python3 tests/test-v24-service-policy-consistency.py
python3 tests/test-v24-access-broadening-bundle-order.py
python3 tests/test-v24-bundle-stale-plan-safety.py
python3 tests/test-v24-bundle-omitted-enabled-preservation.py
python3 tests/test-v24-bundle-incomplete-access-rule-message.py
python3 tests/test-enrollment-active-state-wording.py
python3 tests/test-v24-bundle-duplicate-mapping-keys.py
python3 tests/test-v24-public-name-namespace-ambiguity.py
python3 tests/test-v24-rule-mutation-security-impact.py
python3 tests/test-v24-referenced-selector-mutation-security-impact.py
python3 tests/test-v24-restore-security-impact.py
python3 tests/test-v24-restore-client-inventory.py
python3 tests/test-v24-managed-host-retirement.py
python3 tests/test-v24-user-lifecycle-ux.py
python3 tests/test-v24-ai-auth-convergence.py
python3 tests/test-v24-ai-job-safety.py
python3 tests/test-mcp-job-timeout-race.py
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
python3 tests/test-mcp-startup-config.py
python3 tests/test-v24-managed-host-liveness.py
python3 tests/test-v24-ai-jobs-json1-independence.py
python3 tests/test-v24-authoritative-connectivity-convergence.py
python3 tests/test-v24-internet-runtime-parity.py
python3 tests/test-v24-managed-host-reference-safety.py
python3 tests/test-v24-network-mutation-atomicity.py
python3 tests/test-v24-oneshot-strict-partial-edit.py
python3 tests/test-v24-real-managed-host-executor.py
python3 tests/test-v24-remote-service-distributed-atomicity.py
# Structural-violation ratchet: new violations and unremoved fixed entries both fail.
python3 tools/structure_lint.py --check
python3 tests/test-structure-lint.py
python3 tests/test-structure-lint-rules-v2.py
python3 tools/retro_detect.py --verify-manifest
python3 tests/test-v24-wizard-draft-fidelity.py
python3 tests/test-projection-refresh-atomicity.py
python3 tests/test-pki-key-pairing.py
python3 tests/test-sbom-dependency-inventory.py
python3 tests/test-v24-bundle-strict-schema.py
python3 tests/test-upgrade-restart-closure.py
python3 tests/test-v24-offline-tombstone-duplicate.py
python3 tests/test-v24-restore-atomic-cutover.py
python3 tests/test-v24-unified-disaster-recovery.py
python3 tests/test-v24-upgrade-policy-preservation.py
python3 tests/test-v24-whitelist-last-rule-outage-safety.py
python3 tests/test-v24-empty-state-cli.py
python3 tests/test-human-ux-framework-unit.py
bash tests/run-human-ux-e2e.sh
./tests/test-agent-runtime-payload.sh
# Every newly added deterministic functional regression is executed by the
# full suite; orphan coverage must remain a hard gate, not an
# allowlist waiver for missing functional tests.
python3 tests/test-agent-catalog-progress.py
# Direct bugfix workflow prerequisites: each newly introduced LAB-P0 /
# Codex-finding regression must run in the full CI suite.
python3 tests/test-e2e-lab-readiness.py
python3 tests/test-e2e-host-inventory.py
python3 tests/test-e2e-scenario-lifecycle.py
python3 tests/test-e2e-execution-plan.py
python3 tests/test-cli-e2e-mission-plan.py
python3 tests/test-e2e-proof.py
python3 tests/test-full-e2e-campaign.py
python3 tests/test-qualification-tools.py
python3 tests/test-conditional-limits.py
python3 tests/test-durable-admin-records.py
python3 tests/test-e2e-owner-preflight-procedure.py
# CLI-only E2E source/ledger policy and durable load runner contract.
# These are deterministic non-live regressions; real CLI/soak runs keep
# their independent owner-scoped RUN_ID and do not block unrelated CI.
python3 tests/test-cli-only-e2e-contract.py
python3 tests/test-e2e-candidate-identity.py
python3 tests/test-cli-only-e2e-persistent-load.py
python3 tests/test-v24-e2e-actionable-doc-parity.py
python3 tests/test-cli-rule-selector-and-runtime-recovery.py
python3 tests/test-doctor-proxy-identity.py
python3 tests/test-full-e2e-public-recovery-regressions.py
python3 tests/test-guided-configuration-input.py
python3 tests/test-human-ux-cli-session-timeout.py
python3 tests/test-v24-ai-completion-delivery.py
python3 tests/test-v24-denied-upload-response.py
bash tests/test-v24-legacy-update-check-readonly.sh
python3 tests/test-v24-pass1-output-regressions.py
bash tests/test-v24-upgrade-egress-account.sh

echo "=== leftover test allocators ==="
# shellcheck source=lib/frp-test-procs.sh
. "$ROOT/tests/lib/frp-test-procs.sh"
if ! frp_test_assert_no_tmp_allocators; then
  echo "FAIL leftover test-owned allocators after run-all" >&2
  frp_test_stop_tmp_allocators || true
  exit 1
fi
echo "POST_RUN_ALL_TEST_ALLOCATORS=0"

echo "=== secret scan ==="
./scripts/secret-scan.sh

echo "=== public metadata scan ==="
./scripts/check-public-metadata.sh

echo "=== whitespace ==="
git diff --check HEAD -- . ':!third_party/frp/v0.72.1/LICENSE'

echo
echo "RUN_ALL=PASS"
echo "Note: bundle parity is ./scripts/build-bundles.sh && git diff --exit-code dist/"
echo "Note: SHA256SUMS is ./scripts/verify-sha256sums.sh"
echo "Note: full artifact chain is ./scripts/build-release-artifacts.sh"
