# UEI document reconciliation and pre-implementation gate

**2026-12-16 — UEI-1 IN_PROGRESS; design not frozen; feature implementation NOT STARTED.**

Product base `3c720e80a6f2228e264d499f2e542eb803b68f6a`, existing integration lane. Public docs base `3beda8eb12303d6682b24d7a120633807a136986`, local docs-only commit `44bfc54e07c0292d98bda89702c714730689135a` (not published).

Tracked repository scan: product 1072 paths (1058 UTF-8 text, 14 binary/non-UTF-8, 0 other); public docs 236 paths (174 text, 62 binary/non-UTF-8, 0 other). Broad execution-contract keyword scan matched 145 product and 56 public text paths. This is discovery, not proof of semantic review of every code path. All affected current documents must be reconciled before design freeze; repeat at candidate freeze.

UPDATED = target/status text changed in the local document work; UNAFFECTED = no target change identified for the specified reason in this pass; HISTORICAL = dated evidence retained. Current-version executable signatures and captures are not UEI features. Open source/generated contract items are explicitly tracked below, not treated as complete.

## Product Markdown inventory

| Path | Status | Reason |
|---|---|---|
| `.github/ISSUE_TEMPLATE/ai-work-packet.md` | UNAFFECTED | Generic engineering work packet template; does not define product execution semantics. |
| `AGENTS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `CHANGELOG.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `GITHUB_SETUP.md` | UNAFFECTED | Repository upload procedure; not an execution-account contract. |
| `LICENSING.md` | UNAFFECTED | Licensing is unchanged by UEI. |
| `README.ko.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `README.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/AI_ACCESS_MCP.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CLI_EXHAUSTIVE_AUDIT.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CLI_ONLY_E2E_BLOCKER_AUDIT.md` | HISTORICAL | Prior non-AI E2E blocker/evidence audit; preserve recorded findings. |
| `docs/CLI_ONLY_E2E_CRITERIA.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CLI_ONLY_E2E_SCENARIOS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CLI_REFERENCE.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CONFIGURATION_BUNDLE.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CONTROLLED_EGRESS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/CONTROL_PLANE_ARCHITECTURE.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/DATA_RELAY_ROADMAP.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/DEPLOYMENT_MODES.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/DOCUMENTATION_INDEX.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/Data Relay Link CLI Information Architecture.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/E2E_EXECUTION_PROCEDURE.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/E2E_TEST_METHOD_POLICY.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/F001_F007_RUNTIME_CONTINUITY_REMEDIATION.md` | HISTORICAL | Prior FRP continuity remediation evidence; preserve actual findings. |
| `docs/FRP_UPGRADE.md` | UNAFFECTED | Upstream FRP version pin workflow; product account migration requirements belong to UPGRADE.md. |
| `docs/FULL_USER_E2E_APPLICATION_MATRIX_DRAFT.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/FULL_USER_E2E_SCENARIOS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/HUMAN_UX_ADVERSARIAL_E2E.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/INSTALLATION.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/MACOS_CLIENT.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/MANAGED_HOST_LONG_JOBS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/MCP_BRIDGE_DISPATCH_DESIGN.md` | HISTORICAL | Explicitly historical dispatch design; current authority is the UEI target in Control Plane Architecture. |
| `docs/NRA_FINAL_RUST_SOURCE_AUDIT_20261214.md` | HISTORICAL | Dated NRA audit; exact results and closed porting scope retained. |
| `docs/PACKAGE_DISTRIBUTION.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/PRODUCT_MASTER.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/RELEASE_CHECKLIST.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/RELEASE_VALIDATION.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/REMOTE_ACCESS.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/SECURITY.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/SERVER_NATIVE_MCP.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/TROUBLESHOOTING.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/UPGRADE.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/VERSION_POLICY.md` | UNAFFECTED | Version governance remains unchanged; new compatibility floor is in UPGRADE and release gates. |
| `docs/WINDOWS_CLIENT.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/WINDOWS_CLIENT_DESIGN.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/performance/LPERF_20261123.md` | HISTORICAL | Dated performance evidence; not UEI evidence. |
| `examples/pfsense-firewall.md` | UNAFFECTED | Network firewall example; Remote Access connectivity unchanged. |
| `experiments/r1-rust-egress-poc/README.md` | HISTORICAL | Prior native Egress PoC; not a current execution contract. |
| `experiments/ur08-windows-supervisor-poc/README.md` | HISTORICAL | Prior Windows supervisor PoC; retain historical experiment. |
| `native/drlink-egress/NRA_IMPLEMENTATION.md` | UNAFFECTED | Egress transport implementation; UEI does not alter native network path. |
| `native/drlink-egress/README.md` | UNAFFECTED | Egress transport README; network connectivity contract unchanged. |
| `native/drlink-mcp-runtime/README.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `tests/PERSONA_FEEDBACK.md` | HISTORICAL | Early persona feedback ledger, not proof of current UEI behavior. |
| `third_party/frp/README.md` | UNAFFECTED | Pinned third-party FRP documentation; no change to FRP scope. |
| `windows/README.md` | UPDATED | UEI target, status, existing behavior or relevant validation/recovery requirement reconciled. |
| `docs/UEI_DOCUMENT_RECONCILIATION.md` | UPDATED | New per-path audit and gate receipt. |

## Public documentation source inventory (EN/KO)

| Path | Status | Reason |
|---|---|---|
| `.github/ISSUE_TEMPLATE/ai-work-packet.md` | UNAFFECTED | Documentation-repository engineering governance/template; product UEI is governed in product AGENTS.md. |
| `AGENTS.md` | UNAFFECTED | Documentation-repository engineering governance/template; product UEI is governed in product AGENTS.md. |
| `deployment/modes.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `docs.json` | UNAFFECTED | Existing page navigation unchanged; no new route or page. |
| `docs/ENGINEERING_FULL_USER_E2E.md` | UNAFFECTED | Existing documentation audit/E2E framework remains binding; UEI product gates are in product documentation. |
| `docs/ENGINEERING_SURFACE_RECONCILIATION.md` | UNAFFECTED | Existing documentation audit/E2E framework remains binding; UEI product gates are in product documentation. |
| `docs/WORKFLOW_AUDIT_20261029.json` | HISTORICAL | Retain capture provenance and dated workflow audit; not UEI verification. |
| `drlink/cli-reference.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `drlink/configuration-bundle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `feedback/index.mdx` | UNAFFECTED | Feedback intake, not execution configuration. |
| `getting-started/choose-workflow.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/concepts.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/full-lifecycle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/linux-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/macos-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/oci-drlink-install.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `getting-started/oci-network-vm.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `getting-started/quickstart.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/server-installation.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `getting-started/windows-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `guides/ai-access.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `guides/custom-tcp-lan.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/enrollment.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `guides/groups.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/http-https.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/internet-access.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/mcp-clients.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `guides/remote-access.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/services.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/ssh.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `guides/zero-touch.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `images/cli-captures/README.md` | HISTORICAL | Retain capture provenance and dated workflow audit; not UEI verification. |
| `images/cli-captures/provenance.json` | HISTORICAL | Retain capture provenance and dated workflow audit; not UEI verification. |
| `index.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/deployment/modes.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/drlink/cli-reference.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/drlink/configuration-bundle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/feedback/index.mdx` | UNAFFECTED | Feedback intake, not execution configuration. |
| `ko/getting-started/choose-workflow.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/concepts.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/full-lifecycle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/linux-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/macos-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/oci-drlink-install.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/getting-started/oci-network-vm.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/getting-started/quickstart.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/server-installation.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/getting-started/windows-client.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/guides/ai-access.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/guides/custom-tcp-lan.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/enrollment.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/guides/groups.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/http-https.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/internet-access.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/mcp-clients.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/guides/remote-access.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/services.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/ssh.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/guides/zero-touch.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/index.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/operations/backup-restore.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/operations/lifecycle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/operations/overview.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/operations/troubleshooting.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/operations/updates.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/reference/alternatives.mdx` | UNAFFECTED | Product alternatives comparison; no new UEI capability asserted. |
| `ko/reference/architecture.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/reference/glossary.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/reference/license.mdx` | UNAFFECTED | License unchanged; preserve separate licensing PR. |
| `ko/reference/mcp-tools.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/reference/mcp-validation.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/reference/platforms.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/security/overview.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/ai-full-access.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/ai-readonly.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/ai-server-control.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/backup-recovery.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/bulk-onboarding.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/configuration-bundle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/fixed-tcp-database.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/github-egress.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/index.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `ko/use-cases/lan-relay.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/office-allowlist.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/private-web.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/remote-ssh.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `ko/use-cases/ubuntu-updates.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `operations/backup-restore.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `operations/lifecycle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `operations/maintenance.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `operations/updates.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `reference/alternatives.mdx` | UNAFFECTED | Product alternatives comparison; no new UEI capability asserted. |
| `reference/architecture.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `reference/glossary.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `reference/license.mdx` | UNAFFECTED | License unchanged; preserve separate licensing PR. |
| `reference/mcp-tools.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `reference/mcp-validation.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `reference/platforms.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `schemas/coordinator-decision.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/coordinator-watch-host.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/coordinator-watch.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/execution-profile.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/knowledge-index.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/runtime-contract.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/skills-contract.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/trust-evidence-boundary.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/trust-evidence-receipt.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/user-acceptance-evidence.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/verification-contract.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `schemas/worker-adapter-result.schema.json` | UNAFFECTED | Engineering System workflow/evidence schema, not the Link execution-account schema. |
| `security/overview.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `troubleshooting/overview.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/ai-full-access.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/ai-readonly.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/ai-server-control.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/backup-recovery.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/bulk-onboarding.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/configuration-bundle.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/fixed-tcp-database.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/github-egress.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/index.mdx` | UPDATED | Version-scoped planned UEI guidance; no unsupported tool signature advertised. |
| `use-cases/lan-relay.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/office-allowlist.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/private-web.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/remote-ssh.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |
| `use-cases/ubuntu-updates.mdx` | UNAFFECTED | Connectivity, infrastructure or network-only procedure; UEI does not change the network path. Recheck for indirect execution prerequisites at freeze. |

## Related portfolio website and plugin surfaces

| Repository / path | Status | Reason |
|---|---|---|
| `datarelay-docs/index.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/ko/index.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/projects.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/ko/projects.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/project-map.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/ko/project-map.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/choose-project.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/ko/choose-project.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/principles.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-docs/ko/principles.mdx` | UNAFFECTED | Existing portfolio describes Link connectivity, AI Access and OS rights; no account-selection promise identified. Detailed target is on Link docs site. |
| `datarelay-link-plugin/docs/architecture.md` | UNAFFECTED | Existing proxy passes through upstream tools/list and tools/call; does not establish account semantics. |
| `datarelay-link-plugin/docs/submission/review-cases.json` | UNAFFECTED | Existing byte-for-value upstream schema/annotation passthrough tests remain binding. |
| `datarelay-link-plugin` other tracked docs/config | REVIEW OPEN | Canonical remote HEAD and full source reconciliation still required; inspected clean feature checkout `75187b58` only. Do not alter active plugin lane. |

## Executable and generated surfaces — open reconciliation, not implementation

The following existing paths must be checked against the final design, updated where affected, and regenerated from the implemented source. Preserve current truthful installed contracts until then. No manual editing of generated manifests to invent new support.

| Path | Required treatment |
|---|---|
| `.engineering/release.yaml` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `.engineering/tests.yaml` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `RELEASE_MANIFEST.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/frp_cli_final_commands.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/native/aarch64-apple-darwin/runtime-build.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/native/aarch64-unknown-linux-gnu/runtime-build.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/native/x86_64-unknown-linux-gnu/runtime-build.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `lib/server-project-files.manifest` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `release-manifest.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/coordinator-decision.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/coordinator-watch-host.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/coordinator-watch.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/execution-profile.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/knowledge-index.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/runtime-contract.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/skills-contract.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/trust-evidence-boundary.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/trust-evidence-receipt.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/user-acceptance-evidence.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/verification-contract.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `schemas/worker-adapter-result.schema.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |
| `server/config.example.json` | Review existing contract, reconcile only affected fields, verify generation/provenance and release checks after implementation. |

### Whole-repository keyword discovery — product source follow-up

These tracked text paths matched the account/identity/lifecycle discovery expression. They are candidate review inputs (including tests and historical docs), not a claim that every file needs a change. Reconcile exact PR/worktree code before design freeze.

- `.github/workflows/macos-client.yml`
- `CHANGELOG.md`
- `README.md`
- `docs/AI_ACCESS_MCP.md`
- `docs/CLI_EXHAUSTIVE_AUDIT.md`
- `docs/CLI_ONLY_E2E_SCENARIOS.md`
- `docs/CLI_REFERENCE.md`
- `docs/CONFIGURATION_BUNDLE.md`
- `docs/CONTROLLED_EGRESS.md`
- `docs/CONTROL_PLANE_ARCHITECTURE.md`
- `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`
- `docs/DATA_RELAY_ROADMAP.md`
- `docs/DEPLOYMENT_MODES.md`
- `docs/DOCUMENTATION_INDEX.md`
- `docs/Data Relay Link CLI Information Architecture.md`
- `docs/F001_F007_RUNTIME_CONTINUITY_REMEDIATION.md`
- `docs/FULL_USER_E2E_SCENARIOS.md`
- `docs/HUMAN_UX_ADVERSARIAL_E2E.md`
- `docs/MANAGED_HOST_LONG_JOBS.md`
- `docs/NRA_FINAL_RUST_SOURCE_AUDIT_20261214.md`
- `docs/PRODUCT_MASTER.md`
- `docs/RELEASE_CHECKLIST.md`
- `docs/REMOTE_ACCESS.md`
- `docs/SECURITY.md`
- `docs/SERVER_NATIVE_MCP.md`
- `docs/TROUBLESHOOTING.md`
- `docs/UPGRADE.md`
- `docs/WINDOWS_CLIENT.md`
- `docs/ZERO_TOUCH_REGRESSION_CONTROL.md`
- `install-server.sh`
- `lib/drlink_agent_jobs.py`
- `lib/drlink_agent_lifecycle.py`
- `lib/drlink_ai_agent.py`
- `lib/drlink_control_cli.py`
- `lib/drlink_control_db.py`
- `lib/drlink_control_plane.py`
- `lib/drlink_frpc_supervisor.py`
- `lib/drlink_mcp_bridge.py`
- `lib/drlink_mcp_full_control.py`
- `lib/drlink_mcp_server_executor.py`
- `lib/drlink_mcp_tls.py`
- `lib/drlink_mgmt_sync.py`
- `lib/drlink_v24.py`
- `lib/drlink_v24_bundle.py`
- `lib/drlink_v24_cli.py`
- `lib/drlink_v24_runtime.py`
- `lib/drlink_v24_wizard.py`
- `lib/frp-client-common.sh`
- `lib/frp_cli_catalog.py`
- `lib/frp_cli_final_commands.json`
- `lib/frp_doctor.py`
- `native/drlink-egress/NRA_IMPLEMENTATION.md`
- `native/drlink-mcp-server/src/main.rs`
- `scripts/verify-native-mcp-server-assets.py`
- `tests/human-ux-e2e/framework/harness.py`
- `tests/human-ux-e2e/framework/state_machine.py`
- `tests/human-ux-e2e/scenarios/bundle.py`
- `tests/human-ux-e2e/scenarios/consistency.py`
- `tests/human-ux-e2e/scenarios/cross_role.py`
- `tests/human-ux-e2e/scenarios/discovery_agent.py`
- `tests/human-ux-e2e/scenarios/lifecycle.py`
- `tests/human-ux-e2e/scenarios/remote_service.py`
- `tests/mcp_sdk_interop_client.py`
- `tests/run-nra-mcp-performance.py`
- `tests/run-production-realistic-qualification.sh`
- `tests/test-agent-held-claim.py`
- `tests/test-agent-idle-runtime-health.py`
- `tests/test-agent-lifecycle-reconnect-sync.py`
- `tests/test-agent-residue-safety.py`
- `tests/test-agent-runtime-proxy-render.py`
- `tests/test-agent-status-policy-generation.py`
- `tests/test-agent-upgrade-runtime-preservation.py`
- `tests/test-ai-agent-unit-lifecycle.sh`
- `tests/test-cli-feature-scenario-remediation.py`
- `tests/test-cli-information-architecture.sh`
- `tests/test-cli-navigation-consistency.py`
- `tests/test-cli-only-e2e-contract.py`
- `tests/test-cli-reconciliation-role-parser-regression.py`
- `tests/test-client-upgrade-new-payload-file.sh`
- `tests/test-client-upgrade-provenance.sh`
- `tests/test-e2e-owner-preflight-procedure.py`
- `tests/test-enrolled-routed-target-parity.py`
- `tests/test-frontend-proxy.py`
- `tests/test-frp-update.sh`
- `tests/test-frpctl.sh`
- `tests/test-held-claim-wake.py`
- `tests/test-hsi-service-hostnames.py`
- `tests/test-install-grant-shell.sh`
- `tests/test-legacy-identity-migration.sh`
- `tests/test-macos-launchctl-enable.sh`
- `tests/test-macos-launchd-plist.sh`
- `tests/test-mcp-managed-host-jobs.py`
- `tests/test-mcp-owner-default-access.py`
- `tests/test-mcp-server-full-control.py`
- `tests/test-mcp-server-self.py`
- `tests/test-nra-allocator-tls-fixture.py`
- `tests/test-portability.sh`
- `tests/test-projection-refresh-atomicity.py`
- `tests/test-qualified-artifacts.py`
- `tests/test-qualified-artifacts.sh`
- `tests/test-remote-service-upsert-no-churn.py`
- `tests/test-single443-mgmt-origin.py`
- `tests/test-umcp-rust-server.py`
- `tests/test-user-facing-branding.sh`
- `tests/test-v24-ai-completion-delivery.py`
- `tests/test-v24-ai-job-safety.py`
- `tests/test-v24-ai-path-scope-public-parity.py`
- `tests/test-v24-ai-policy-cli-parity.py`
- `tests/test-v24-bootstrap-catalog-convergence.py`
- `tests/test-v24-bundle-omitted-enabled-preservation.py`
- `tests/test-v24-cli-product-closure.py`
- `tests/test-v24-cli-product-scenarios.py`
- `tests/test-v24-cli-slice-a.py`
- `tests/test-v24-cli-workflow-semantic-parity.py`
- `tests/test-v24-doc-consistency.py`
- `tests/test-v24-e2e-readiness-targeted.py`
- `tests/test-v24-empty-state-cli.py`
- `tests/test-v24-false-pass-hardening.py`
- `tests/test-v24-final-closure.py`
- `tests/test-v24-managed-host-long-jobs.py`
- `tests/test-v24-managed-host-reference-safety.py`
- `tests/test-v24-manual-e2e-findings.py`
- `tests/test-v24-mgmt-api-auth.py`
- `tests/test-v24-oneshot-strict-partial-edit.py`
- `tests/test-v24-real-managed-host-executor.py`
- `tests/test-v24-remote-service-distributed-atomicity.py`
- `tests/test-v24-runtime-allocator.py`
- `tests/test-v24-status-parity.py`
- `tests/test-v24-ux03-remote-service-show-diagnosis.py`
- `tests/test-workflow-cli-ux-closure.py`
- `tests/test-zero-touch-entry-approval.py`
- `tests/test-zero-touch-short-url.sh`
- `tests/test-zero-touch-windows-pin.py`
- `tests/windows/test-autostart.ps1`
- `tests/windows/test-client-id-reinstall.ps1`
- `tests/windows/test-public-operator-guidance.ps1`
- `tools/coordinator_watch_host.py`
- `tools/frp-create-client`
- `tools/frpctl`
- `tools/operator-native-mcp-full-control.py`
- `tools/skills-contract.py`
- `windows/README.md`
- `windows/lib/FrpAutostart.ps1`
- `windows/lib/FrpState.ps1`
- `windows/tools/FrpClient.ps1`

## Evidence and remaining gate

- Existing Linux account-launch fixture `sj_c46a4d8121c4bc4733def0fdbee0cb23` PASS for UID/GID, groups, HOME, created-file owner, temporary Git init, dummy root-only file denied, environment sanitization and unprivileged cross-UID denial. No installed helper, descendant containment, offline expiry, real GitHub authentication, or macOS/Windows validation.
- Public docs checks `sj_929a05a5858c4400aa3eb94aa6e8973e`: workflow/link (106 pages, 690 links), use cases, 53 bilingual page pairs, 728 matching CLI examples, 221 internal link targets, lifecycle, showcase and portfolio PASS. Local docs-only commit retained; no publication.
- Product documentation/version and current-surface checks `sj_afdf42588ad3ff1a05e92218721958d4` PASS (`test-release-docs.sh`, `test-no-legacy-current-surface.py`); no new runtime implementation or CI result.
- Exact PRs #337/#348/#349/#355 reviewed at recorded remote heads; #349 and #355 local deltas reviewed at `2e7207f7` and `83d966b8`: preserve broker/deferred-request cleanup ownership, profile-consistency-gated discovery, allowlisted bounded parsing, default-directory migration and pinned-preview upgrade refusal. Integrate those exact changes with the current ACTIVE packets; retain prior certificate/Web work. #355 lint failed; #349 cancelled/skipped checks are not PASS.
- UEI-1 remains open: complete exact source and native launcher/IPC boundary comparison, final architecture selection, remaining plugin/current public and generated-interface review, and all document consistency checks before any implementation. Native and actual user qualification remains UEI-4.
- Do not mark unsupported current versions as supporting UEI, or weaken existing tests. No production, release, service account or actual permission changes.
