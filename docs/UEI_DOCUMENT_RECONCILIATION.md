# UEI document reconciliation and pre-implementation gate

**2026-12-16 — UEI-1 architecture and pre-implementation document design baseline established; UEI-2 common identity/grant and bounded native Command/File/Process dispatch integrated; UEI-3 signed short lease source increment verified; remaining lifecycle/configuration integration pending. Final candidate reconciliation remains mandatory.**

Product base `3c720e80a6f2228e264d499f2e542eb803b68f6a`, existing integration lane. Public docs base `3beda8eb12303d6682b24d7a120633807a136986`, local docs-only commits `44bfc54e07c0292d98bda89702c714730689135a` and `867743fac2e36b4648ac1725b77903077f7b1a8d` (not published).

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
| `datarelay-link-plugin/.engineering/execution-profile.yaml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.engineering/governance-migration.yaml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.engineering/project.yaml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.engineering/release.yaml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.engineering/tests.yaml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.github/ISSUE_TEMPLATE/ai-work-packet.md` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/.github/workflows/engineering-system.yml` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/AGENTS.md` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/LICENSING.md` | UNAFFECTED | License unchanged. |
| `datarelay-link-plugin/README.md` | UNAFFECTED | Plugin package and relay documentation, not a product execution-account contract. |
| `datarelay-link-plugin/docs/ENGINEERING_FULL_USER_E2E.md` | UNAFFECTED | Existing actual-user and surface audit gates remain mandatory; requalify new upstream tool schemas. |
| `datarelay-link-plugin/docs/ENGINEERING_SURFACE_RECONCILIATION.md` | UNAFFECTED | Existing actual-user and surface audit gates remain mandatory; requalify new upstream tool schemas. |
| `datarelay-link-plugin/docs/architecture.md` | UNAFFECTED | Opaque upstream tools/list and tools/call passthrough; retain metadata and input schema exactly. |
| `datarelay-link-plugin/docs/auth-seam.md` | UNAFFECTED | OAuth binding to upstream; no OS-account authority. |
| `datarelay-link-plugin/docs/openai-plugin-assumptions.md` | UNAFFECTED | Opaque upstream tools/list and tools/call passthrough; retain metadata and input schema exactly. |
| `datarelay-link-plugin/mcp.json` | UNAFFECTED | Plugin registration/remote MCP transport declaration, not an upstream tool schema. |
| `datarelay-link-plugin/plugin.json` | UNAFFECTED | Plugin registration/remote MCP transport declaration, not an upstream tool schema. |
| `datarelay-link-plugin/schemas/coordinator-decision.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/coordinator-watch-host.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/coordinator-watch.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/execution-profile.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/knowledge-index.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/mcp.schema.json` | UNAFFECTED | Plugin registration/remote MCP transport declaration, not an upstream tool schema. |
| `datarelay-link-plugin/schemas/plugin.schema.json` | UNAFFECTED | Plugin registration/remote MCP transport declaration, not an upstream tool schema. |
| `datarelay-link-plugin/schemas/runtime-contract.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/skills-contract.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/trust-evidence-boundary.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/trust-evidence-receipt.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/user-acceptance-evidence.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/verification-contract.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/schemas/worker-adapter-result.schema.json` | UNAFFECTED | Engineering System governance, CI or evidence contract; not the product execution-account model. |
| `datarelay-link-plugin/docs/submission/review-cases.json` (feature checkout `75187b58`) | UNAFFECTED | Exact upstream schema/annotation passthrough tests remain binding. |

Plugin main `bb94ba7d` verified against GitHub, 31 documentation/config/schema paths dispositioned; feature checkout preserved. No plugin schema rewrite or new relay-side account policy.

## Executable and generated surfaces — pre-implementation contract and freeze worklist

Current emitted schemas/help/manifests must remain truthful for the existing runtime until feature implementation. The target interface is specified in AI_ACCESS_MCP, SERVER_NATIVE_MCP, CLI Master/Reference, ConfigurationBundle and Control Plane Architecture. Do not manually edit generated artifact hashes or advertise unsupported tools. Affected generated content must be synchronized from implemented source during UEI-2/3 and verified again at UEI-4. Existing release policy is not weakened.

| Path | Pre-implementation disposition | Required implementation / freeze treatment |
|---|---|---|
| `.engineering/release.yaml` | UNAFFECTED | Exact HEAD, hashes, SBOM, operational E2E, two full passes and surface/user acceptance gates stay binding. |
| `.engineering/tests.yaml` | UNAFFECTED in design | Keep existing gates; register new actual UEI regression/native scenarios as implemented. |
| `RELEASE_MANIFEST.schema.json` | UNAFFECTED in design | Existing versioned release metadata/artifact format; do not add speculative features. |
| `lib/frp_cli_final_commands.json` | Current-version generated contract | Existing set ai-access help says accounts/default-account Server-self only and old expiry semantics. Update canonical help/grammar/catalog with UEI-2/3, verify actual installed help; target specified in CLI docs. |
| `lib/native/aarch64-apple-darwin/runtime-build.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `lib/native/aarch64-unknown-linux-gnu/runtime-build.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `lib/native/x86_64-unknown-linux-gnu/runtime-build.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `lib/server-project-files.manifest` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `release-manifest.json` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `schemas/coordinator-decision.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/coordinator-watch-host.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/coordinator-watch.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/execution-profile.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/knowledge-index.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/runtime-contract.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/skills-contract.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/trust-evidence-boundary.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/trust-evidence-receipt.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/user-acceptance-evidence.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/verification-contract.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `schemas/worker-adapter-result.schema.json` | UNAFFECTED | Shared Engineering System coordination/evidence schema, not runtime AI Access or OS-account binding. |
| `server/config.example.json` | Current-version example | Existing network settings unchanged; any new local account setup example must explicitly default to no execution and use reviewed CLI, not root/service-account preset. |
| `SHA256SUMS` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `SOURCE_STAMP` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `dist/bootstrap-client.sh` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `dist/bootstrap-client.ps1` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `dist/bootstrap-server-core.tar` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `dist/bootstrap-server.sh` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |
| `dist/bootstrap-server-online.sh` | HISTORICAL / current build receipt | Preserve existing immutable provenance until exact implemented source freeze; regenerate/package and verify actual hashes and payload closure. |

### Source integration map (implementation pending)

| Existing path(s) | Required change / reuse |
|---|---|
| `lib/drlink_v24.py`, `lib/drlink_control_db.py`, `lib/drlink_control_plane.py` | Single versioned rule/account binding; reuse complete-rule reference and current snapshot resolver, target readiness and signed claim/complete. Remove Server-self-only restriction after negotiation; deny null/old account-bearing claims. |
| `lib/drlink_mcp_full_control.py`, `lib/drlink_mcp_server_executor.py`, `lib/drlink_mcp_runtime.py` | Reuse Account, path/cwd validation, account launch, bounded worker I/O and existing compatibility entry points; no privileged file execution or duplicate launcher. FullControlRuntime becomes shared lifecycle adapter. |
| `lib/drlink_ai_agent.py`, `lib/drlink_agent_jobs.py`, `lib/drlink_mgmt_sync.py`, `lib/frp_mgmt_auth.py` | Existing Agent signed transport and durable JobSupervisor. Replace inherited service identity and child-written exit receipt, implement account-bound claims, owner-controlled durable state, local renewable expiry and native watchdog/containment. |
| `lib/drlink_mcp_bridge.py`, `lib/drlink_mcp_control.py`, `native/drlink-mcp-server/src/main.rs`, `native/drlink-mcp-server/src/control_transport.rs` | Existing dispatch and tool schema authority, no new public gateway. Optional account/cwd only on start/applicable calls; no job continuation override; discovery and actual capability negotiation. |
| `native/drlink-mcp-server/src/file_worker.rs`, `native/drlink-mcp-runtime/src/file_ops.rs`, `native/drlink-mcp-runtime/src/lib.rs` | Reuse account-scoped one-shot file worker and bounded native process I/O; no additional policy or Rust engine. |
| `lib/drlink_v24_cli.py`, `lib/drlink_v24_wizard.py`, `lib/drlink_v24_bundle.py`, `lib/drlink_control_cli.py`, `lib/frp_ctl_grammar.py`, `lib/frp_cli_catalog.py`, `tools/frpctl` | Existing role-aware local setup and AI Access Rule flow, default selection, optional approved alternatives; Bundle and one-shot round-trip, truthful errors and help. |
| `lib/frp_doctor.py`, `lib/drlink_agent_payload.py`, `lib/drlink_agent_lifecycle.py`, `lib/drlink_runtime_policy.py` | Shared readiness separate from connectivity, verified payload, explicit unsupported/unknown diagnosis, compatibility floor and retained policy. |
| `client/drlink-ai-agent.service`, `server/drlink-mcp-bridge.service`, `client/com.datarelay.drlink.lifecycle.plist` | Retain management service identity, integrate bounded owner/child lifecycle; Linux native cgroup/watchdog, qualify other OS separately; no account override of installed service. |
| `windows/lib/FrpAiExecutor.ps1`, `windows/lib/FrpProcess.ps1`, `windows/lib/FrpV24.ps1`, `windows/lib/FrpState.ps1`, `windows/lib/FrpBootstrap.ps1`, `windows/tools/FrpLifecycleWorker.ps1` | Reuse Windows native executor/token and Job Object only with actual account/provider/containment evidence; otherwise deny unsupported execution. |
| `install-server.sh`, `install-client.sh`, `windows/install-client.ps1`, `lib/frp-server-upgrade.sh`, `lib/drlink_upgrade_reconcile.py`, `tools/frp-backup`, `tools/frp-restore` | Explicit migration/restore/downgrade security floor, preserve network service/enrollment and private state; refuse incompatible old executors rather than silently restore root. |
| Existing tests `test-mcp-server-full-control.py`, `test-mcp-full-control-rollout.py`, `test-mcp-bridge-workers.py`, `test-mcp-managed-host-jobs.py`, `test-v24-managed-host-long-jobs.py`, `test-v24-bundle-strict-schema.py` | Extend original deterministic security and lifecycle assertions; add real native fixture coverage, no weakening existing assertions; register new tests in existing runner. |

### Whole-repository keyword discovery — product source follow-up

These tracked text paths matched the account/identity/lifecycle discovery expression. They are candidate review inputs (including tests and historical docs), not a claim that every file needs a change. Use these candidate source paths during the final integrated review; the selected owner/launcher boundary and source integration map above define implementation scope.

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
- Linux actual IPC/exit-receipt fixture `sj_a558e15f5c7b824791fedaeab37d3c53`: same-UID call PASS, other UID denied by filesystem and SO_PEERCRED; existing child-written exit receipt missing under selected nonowner account. Linux process-group vs cgroup fixture `sj_ff1036e1b6f79ee8a43396544a06efbd`: detached child survived old group kill; native fixed local expiry killed both selected-account processes (4.12 s observed). RuntimeMaxSec mutation refused by systemd (`sj_992ca0622ce3df18cf00d012b03676c7`); owner watchdog and dependent job termination fixture `sj_02a48520447eb4390e5224862d340fc7` PASS (6.3 s observed). All scoped test units cleaned. These fixtures establish primitives only, not integrated UEI or production qualification.
- Architecture selected: existing privileged management owner, restricted account-scoped native launch, common JobSupervisor; no new cross-UID helper or parallel policy engine. Existing same-UID IPC is not a cross-UID helper test. Exact identity and signed lease renewal, owner-controlled receipt, native lifecycle, security-floor and platform support are implementation/qualification requirements. Remaining source/generated interface implementation follows the target contract; no new capability is advertised before proof.
- Public target contract synchronized in the same 66 EN/KO pages, eight refined after architecture selection. Current public checks `sj_a25e2fa84b30ed2bb6b70bc949c07420` PASS, product release/current-surface checks `sj_866d7529f4b4801797b68e3f9a445f3f` PASS. Existing integrated source contains profile-consistency, allowlisted parser and broker startup cleanup symbols; PR #337 is ancestor, #348/#349/#355 and their local successors are not exact ancestors. Preserve their actual semantic deltas during implementation; do not assume merge/CI from ancestry or reapply parallel branches blindly.
- Architecture and version-scoped document design baseline established. UEI-2 may implement the canonical contract and synchronously update actual generated interfaces; native installed behavior, current-source integration, all affected source changes and final documentation/capability parity are still unqualified. Do not treat this design checkpoint as full product or release acceptance.
- Do not mark unsupported current versions as supporting UEI, or weaken existing tests. No production, release, service account or actual permission changes.

## UEI-2 source checkpoint — common identity and grant contract

The existing Account and File/Process Worker now accept a reviewed versioned local identity record. Linux local passwd/group/NSS source metadata, exact name/UID/GID/HOME/shell/groups and selected roots/cwd are captured and revalidated at resolution and native launch. The approved profile generation and canonical selected-account digest bind an internal complete Rule decision. No implicit legacy singleton/reader or null binding is allowed in the new resolver mode; host-default excludes explicitly administrative accounts and alternatives, and UID 0 requires explicit approval. Administrative classification is not proof that a nonzero UID lacks OS-granted escalation. Remote POSIX rules use exact/tree lexical checks against both approved local roots and Rule scopes; real target path and OS checks remain mandatory. Other platforms and unqualified identity providers are not claimed supported. Existing public schema deliberately remains unchanged; no operator-facing profile writer, transport attestation, durable execution dispatch, lifecycle or cutover is complete. The historical Managed Host path has NOT yet been replaced and must not be mistaken for UEI fail-closed behavior. No installed config or authority changed.

Targeted tests in existing suites: AI Access 30/30 PASS, Native Full Control 27 PASS / 1 SKIP of 28, job `sj_8afc5610093c47c7d87e812ae792c6d5`. Previous HEAD reproduced the profile diagnostic fixture failure (`sj_5c561e026805b0812915d66362148743`); fixture now exercises missing stored profile NOT TESTED and matching stored/running profile with original DENY/ALLOW assertions, without relaxing product validation. Next wire protected local configuration, versioned signed target readiness/claim admission and exact generation/attempt revalidation to real dispatch, then common lifecycle and public interfaces; no activation or release until all security gates are met.

## UEI-2 source checkpoint — protected approval and signed execution negotiation

Reuse the existing root-private Linux `client-state.json` and existing software-upgrade then synchronization locks. An explicit execution_identity record binds the approved profile to the local machine identity, supports compare-and-swap on approval generation, re-resolves approved accounts, preserves unrelated services, commits durably and rereads. Refuse unsafe state files, ownership/mode, symlinks, duplicate state keys, identity mismatch, stale generation and changed content with unchanged generation. Withdrawal is explicit null, not permission to run as the service owner. The existing Agent payload/critical lineage inventory includes the reused full-control runtime. No installed configuration or account was changed.

The existing signed `/v1/ai-jobs/claim` request and nonce-bound HMAC response carry a versioned profile/readiness exchange. A negotiated host persists protocol floor 1, canonical profile (or null) and enrollment public-key fingerprint in the existing clients table. An authenticated report is not an execution grant. The transactional claim engine rejects legacy claim admission for this host (including held/deferred and direct/bearer paths); legacy dispatch readiness is false, while network connectivity and other hosts are unchanged. The configured Agent cannot fall back after a rejected/missing receipt or receive legacy jobs as an execution grant. New UEI job dispatch is not yet implemented: its receipt is deliberately NOT_READY with no jobs. Historical unconverted Agents retain baseline behavior during source integration only; the final cutover must deny unconfigured/incompatible execution globally and qualify backup/downgrade/restart floor. This checkpoint is NOT a deployable UEI candidate. Clearing/replacing/returning to older approval state, enrollment replacement and native running-job expiry/recovery require the remaining UEI-2/3 authority checks; no claim of rollback-safe grant lifecycle. Do not advertise a new capability or deploy the partial source.

Real signed HTTP fixture with enrolled P-256 keys and response MAC: host-specific negotiated floor, null and actual local-account profile, DB reopen, same-generation changed-profile refusal, withdrawal, old signed/core/held claims denied, unrelated host unaffected, authenticated legacy response refused before execute_local. Latest extended test PASS `sj_eeb799cd21e72fd47ce596d7e0c66cf0`. Native root-owned disposable state fixture PASS and Agent payload closure 3/3 PASS `sj_9d9b957ba3ff22e3ea1d985ddc9b98dd`. Focused regression real Managed Host 15/15, Claim revalidation 28/28, Held Claim 11/11 PASS `sj_2829db0c60a12bd47e583dd45b791ea1`; existing historical positive tests retained. Next implement actual account-bound queue admission and claim envelope through existing ai_jobs attempt/claim state and complete-rule resolver; bind exact principal/target/enrollment/rule/version/profile generation/operand/arguments/expiry, validate at native dispatch and never route an account-bound job into execute_local inherited-identity command. Integrate existing File/Process Worker and common JobSupervisor, then synchronize actual public interfaces. No further standalone profile refactoring or alternate runtime.

## UEI-2 source checkpoint — actual account-bound File/Process dispatch

The existing MCP Bridge dispatch budget, `ai_jobs` admission/claim/attempt state, signed Management API, AgentLoop, native account launch, File/Process Worker, result spool and audit are connected for six File/Process capabilities. The versioned authenticated `file-v1` negotiation permits one exact selected-account worker claim at a time. The existing clients row stores a monotonic execution-change epoch in addition to enrollment and profile generation. Withdraw/re-report or change the profile/worker/enrollment invalidates previously queued authority even if the reported profile is identical to a previously selected profile. Queue admission derives one complete Rule under the owner SQL transaction; revalidate identical identity, destination, account digest, selected Rule and typed references, arguments digest, path scope, approval epoch, expiry and stored timeout/deadline at claim. Legacy claims cannot consume account-bound jobs, even through the idle fast path; legacy pending work is never converted into a grant. The claim carries the existing token and attempt. Completion requires the signed enrolled identity and exact attempt, rechecked in the existing completion transaction; reporting the result does not renew execution authority.

The Agent checks the authenticated receipt, exact envelope/argument/path/attempt binding, local owner-private approval and actual OS identity again under the existing synchronization lock; it cannot route account-bound work into inherited-identity execute_local. A fixed short (at most 30 seconds, reduced by the job and Rule expiry) operation authority window and monotonic launch budget are enforced by the existing worker. This is not proof of renewable/offline expiry for arbitrary commands, ongoing revocation/containment, durable at-most-once effects across all possible restores or complete Native Job recovery. Generic AI executor readiness remains unqualified; Command/Async Job and any unsupported negotiated operation remain denied. Unconverted historical executors are unchanged until global fail-closed migration. Current public Rule editor, generated schemas, discovery and installed capability claims remain version-scoped; the new Rule representation is used in the disposable DB test only. No partial-source deployment.

Actual native Linux root-owned disposable Agent state and signed HTTP / MCP Bridge fixture exercised selected non-root UID file ownership (workspace setup only, no post-execution chown), read, write, upload, download, delete, process listing; all six PASS. Reused existing Python account-scoped File Worker with Rust capture/drain where available (Rust File ABI unavailable in this fixture, do not claim Rust File Worker execution). Authenticated legacy completion without exact attempt denied, duplicate claim denied, altered arguments denied, reported withdrawal/reapproval expires old queue, local withdrawal after claim denies launch, Rule-version change expires queue, expired launch budget denies before write, unrelated account roots denied, and unsupported command refused. Latest expanded fixture `sj_46624c8f40d7c3128974977d7443d899` PASS; latest Claim revalidation 28/28 PASS, Full Control 27 PASS/2 SKIP of 29 in same job. Earlier focused batch `sj_a40ed693707640abc808d7e31d7d87d7`: AI Access 30/30, Claim revalidation 28/28, Held Claim 11/11, Managed Host 15 PASS/1 root-fixture SKIP of 16; root fixture was then executed separately, not counted twice. No whole-product CI, installed UEI or release qualification. Next integrate actual Command and Async Job lifecycle on existing JobSupervisor and selected native containment/owner receipt boundary, then all supported surfaces and the global security floor. Do not add further staging-only authority helpers or a parallel job registry.

## UEI-2/3 source checkpoint — native bounded Command via existing JobSupervisor

The existing `JobSupervisor` now owns account-scoped Linux transient systemd service launch, launch intent, selected account and authority digest, boot identity, unique unit and invocation identity, output files, terminal receipt, stop and restart recovery. Existing supervisor admission, owner and quota checks and cursors are reused. A selected-account child checks UID/GID/groups/cwd and latest start deadline before exec; sanitized environment and OS HOME are applied. The nondelegated systemd cgroup has a fixed maximum and bounded stop, independently of the Agent connection. A local approval change or Agent stop invalidates the supervisor check; recovery stops an identified old active unit and does not replay it. The old child-written exit-file wrapper is not used in this native path. Ambiguous setup/exit codes and missing invocation evidence remain UNKNOWN rather than success. Unit cleanup is limited to the identified failed unit after terminal receipt.

The existing signed Management API, queue, complete-rule resolver, enrolled attempt and Bridge dispatch now negotiate `native-short-v1` for short `exec`; existing `file-v1` is retained for compatible File/Process only. No new queue, service or public job registry. Account-bound jobs cannot use the old local test fallback. Fixed short authority is at most 30 seconds, reduced by the claim/rule deadline and startup/stop budget; this is not a renewable long job SLA. Async Job start/poll/input/stop for negotiated hosts and Server-self common supervisor adaptation are still pending. This checkpoint is not installed qualification. The selected Linux provider and transient unit do not prove macOS or Windows support.

**Evidence:** direct native JobSupervisor fixture `sj_c035d12b2209d25700978a5640856a30` PASS (selected nonroot UID/HOME/file owner, exit 7, separated descendants stopped on local revoke, owner restart UNKNOWN without replay; prior source before final cleanup). Earlier signed Bridge fixture `sj_d3b69fe6515ce9f07b11334798fd8d00` FAILED (actual unit exit 7 but old hermetic 5-second Bridge wait expired before completion). The account-bound path now uses normal bounded product wait and prohibits hermetic inherited-identity fallback. Corrected actual signed MCP/Agent native fixture `sj_dc806e8e8a93d13d9235612d60bfa6f0` PASS in 70.028s: six File/Process operations, default HOME/UID, Git init/actual selected account ownership, exit 7/output, denied root and out-of-scope cwd, denied unsupported async start, local withdrawal while command runs prevented subsequent file creation, no legacy executor. Entire fixture elapsed time is not command latency. Previous focused Supervisor regression `sj_828510d2105c3a70b0caf64ad7634200`: 32 PASS + 1 native fixture SKIP of 33; following Claim regression interrupted with exit -9 (14 dots, no final result; NOT RUN to completion). Actual host IO PSI full avg10 ~46–50%, observed jbd2 commit wait; do not infer exact cause of killed job or weaken product timeout/authority. No further whole-product rerun before integrated freeze.

**Next:** implement renewable signed authority for running work via existing ai_jobs and existing AgentLoop/JobSupervisor, exact advancing sequence, boot-bound monotonic local expiration independent of transport, bounded completed-check owner watchdog and BindsTo containment; preserve fixed OS maximum. Harden owner durability (directory fsync failure must fence native admission, terminal receipt/output ordering, crash/pending-submission and retention reconciliation), bounded output under storage stalls and exact non-replay. Integrate actual Async Job and Server-self adapter on that same owner, then public setup/discovery/CLI/Wizard/Bundle and migration security floor. Existing code is an incremental source checkpoint, not a deployable candidate: live remote rule revocation during running command is not yet an authenticated renewable lease; old binaries/DB restores and unconverted hosts are not yet globally fail-closed. No production/config/account changes.

## UEI-3 source checkpoint — authenticated short lease and native launch/durability fences

The existing `ai_jobs` row owns the exact enrolled attempt, original grant digest,
renewal sequence, expiry and sticky revoke. The existing signed Management
claim route and response MAC carry renewal without claiming new jobs. A current
complete Rule, target approval/profile, enrollment and references must still
match. The local monotonic receipt subtracts request transit time, is boot-bound
and cannot revive expired/revoked authority. TTL is at most 8s, never beyond the
original 30s or Rule deadline. Native pre-exec checks the first lease deadline
as well as the fixed OS hard maximum. Exact owned transient systemd submission
may stay STARTING before InvocationID assignment; no acceptance, signaling or
recovery of an unbound identity. Native receipt metadata write/rename/fsync and
output fsync failures fence new admission and suppress unconfirmed public
receipts/retention in the current process; cross-restart security floor remains
open. No new queue, public surface, account, installed permission or service.

**Evidence (2026-12-16, source integration lane):**
- Actual native systemd observation `sj_fc3f51160848e739c5db1ed059880aaa` reproduced
  an exact owner description, loaded/inactive/dead unit with empty InvocationID,
  followed by a valid invocation. Before fix, source regression
  `sj_0a5a9f7da09eb6d48d00af39f9a3862a` failed; after fix
  `sj_d46a8739dacf1d3bd3b3071d1b13d7d7` passed. Strict mismatched-owner, missing
  local submitter and previously bound invocation rejection retained.
- Final source test job `sj_b075e5e1097b07ac1eb1eb7ed81679bd`: full supervisor
  36/36 PASS (37.518s), signed renewal and actual Native MCP/Agent
  2/2 PASS (16.202s); real local withdrawal marker observed in 0.407s.
  Includes selected nonroot account/HOME/Git ownership, local and remote revoke,
  delayed actual systemd launch after lease deadline rejected (125, no file),
  directory/file fsync fault and unconfirmed terminal retention denial, detached
  descendant stop and native restart UNKNOWN, sequence/tampered/foreign receipt
  rejection and sticky remote revocation. The source-only fixture uses Rust
  capture/drain where available; Rust File ABI remains unavailable in this fixture.
  No installed, whole-product CI, performance or release qualification.

**Next:** complete the existing owner-watchdog/BindsTo contract with heartbeats
only after bounded authoritative checks, independently prove offline expiry,
transport loss and descendant stop even if the supervisor fails/hangs, then
renewable long-job fixed OS maximum, durable pending/recovery/output handling
under stalls, shared Async Job and Server-self adaptation. Follow with public
surfaces and a cross-restart/mixed-version/restore floor, then UEI-4 final
qualification and full document reconciliation. Preserve earlier Web and NRA
work; no push/CI before the coordinated freeze.

## UEI-3 source checkpoint — Linux owner watchdog and dependency containment

The existing Agent unit now uses Type=notify, NotifyAccess=main, a fixed
six-second systemd watchdog, bounded startup/stop and disabled core dumps.
The same JobSupervisor verifies the actual owner PID/start token, invocation,
unit and watchdog settings, recovers before READY, and feeds only after a
completed authority/lifecycle scan within two seconds under its admission
lock. Native job intent binds the owner identity and the transient workload
unit uses BindsTo/After. The selected-account pre-exec guard rejects owner
replacement. Installed-root Command readiness requires the watchdog; isolated
fixture compatibility is retained. No additional watchdog daemon or job
registry, no installed service or OS permission changes.

**Evidence:** final source logs /tmp/uei-owner-supervisor-final.log (38/38,
55.153s), /tmp/uei-owner-native-final.log (3/3, 14.375s), and
/tmp/uei-owner-python-unit-final.log (4/4, 7.417s). Actual systemd fixture
local lease expiry without renewal stopped both separately sessioned
descendants in 7.794s; deliberately blocked supervisor stopped both in 5.829s
with owner Result=watchdog. These are isolated fixture timings, not installed
or network-loss acceptance. Unit lifecycle script emitted 12 PASS markers
but its final exit was not available (job poll denied/unavailable); remaining
unit-lifecycle assertions are unconfirmed. No test weakening, no whole-product
CI or release qualification.

**Next:** verify actual signed transport loss and recovery; complete durable
pending/retention and output handling under stalls, renewable Async Job and
Server-self lifecycle on the same owner. Finish account lifecycle, public
surfaces and non-widening upgrade/rollback/restore floor before integrated
freeze/qualification. Preserve prior Web/NRA and parallel PRs.


## UEI-3 source checkpoint — real Management transport interruption

Native signed HTTP fixture sj_827556273f306bee42cac895ab31c50d completed
with exit 0 (1/1 PASS, 5.238s). After actual selected-account execution
started, the disposable Management TCP listener was closed. The native
workload stopped in 1.918s with STOPPED/authority_revoked, no subsequent
marker, and the original attempt remained unchanged after reconnect to a
new listener; no second execution. No mocked renewal receipt. This tests
actual HTTP listener loss, not installed TLS/WAN blackhole or restart
qualification. Continue durable recovery/retention and renewable Async
Job implementation. No public or installed changes.

## UEI-3 source checkpoint — native submission and retention recovery

The existing supervisor persists prepared intent, synchronizes output files,
then persists submitting before issuing the native request. Prepared-only
recovery may restore empty output files; uncertain submissions never invent
missing output. Owner binding is verified before creating the job directory.
Manager absence requires a successful, complete inactive/dead observation.
Retention keeps native receipts until exact unit absence is verified;
reset-failed only for the same boot and bound invocation. Unconfirmed
terminal recovery or deletion fences admission. No second registry.
The process-local durability fence is still not a cross-restart security
floor; atomic crash-safe retention, independent output stall bounds, and
renewable long jobs remain open.

Final source job sj_dbb976dfc3bf4b279fb6c095d66ea3da: supervisor 40/40
PASS (53.404s), signed/native/actual TCP-loss fixtures 3/3 PASS (21.323s).
Offline descendant stop 7.844s, watchdog hang stop 5.733s, actual TCP
disconnect stop 1.963s and no replay. Expected injected-fault cleanup
warnings present; no installed or whole-product qualification.

## UEI-3 source checkpoint — renewable native owner primitive

The internal supervisor start path now distinguishes bounded short Command
from renewable native Job. Short Command retains the 30s ceiling. Renewable
admission requires the verified owner watchdog/dependency, an initial
lease no longer than 8s, an existing account-bound authority predicate,
and a fixed hard maximum within the requested/local/24h limits. The
immutable execution duration and renewable mode are bound to the original
request fingerprint. No public tool or signed negotiation advertises
renewable Job yet. The existing runtime maximum is set once, never mutated.

Actual native owner fixture sj_7cbca5698e9159674a2d71d02d09eefb exit 0,
1/1 PASS with three scenarios (47.916s): offline descendants stopped
7.830s, owner hang 5.900s, renewable local authority predicate sustained
execution past 30s and stopped both descendants at 31.283s after withdrawal.
Observed same invocation and RuntimeMaxUSec=42.963s at two live checks.
This is a local predicate fixture, not signed long-job transport,
hard-max expiry, or installed qualification. Prior full regression at
f5588610: 43/43 PASS; this increment has targeted native evidence.

Next: integrate signed long-job claim/renewal and Async Job start/poll/input/
stop with this same owner, ensure hard-bound output during supervisor stalls,
durable cross-restart/retention and upgrade/rollback/restore security floor,
Server-self adapter and public schema. Do not advertise incomplete support.

## UEI-3 source checkpoint — signed renewable attempt

Existing durable ai_jobs claim and signed renewal bind the requested
execution_timeout to the original account, policy references, enrollment,
attempt and argument digest. Only native-job-v1 negotiation permits the
renewable path. Agent uses bounded transport tasks, sharing JobSupervisor
for process ownership and capacity; ordinary exec cannot select the long
duration. No public Async Job operation is enabled by this increment.
Actual native signed fixture sj_4608e31501f2760c63d1df888499bdee: 1/1 PASS
(37.447s), workload stopped at 33.138s after Rule revision, sequence 16,
same InvocationID and fixed RuntimeMaxUSec=47.232s, concurrent short
command PASS. Previous regression checkpoint f5588610 remains distinct.
Next: public Async Job start and signed follow-up operations against
the immutable original attempt, output stall bound and persistent floor,
Server-self adapter and integrated qualification.

## UEI-3 source checkpoint — public Managed Host Async Job lifecycle

The existing public job_start/poll/input/stop interface now selects the
account-bound path only for a compatible native-job-v1 enrolled host.
Start reserves existing host/principal capacity and queues the original
signed exec attempt in one transaction. STARTING is queue admission,
not a native start receipt. The public mhj handle resolves that original
row; follow-ups use a separate bounded signed operation that binds the
parent job ID, attempt ID, grant digest, owner, host, account and approved
identity. The current original policy and local account are rechecked;
no follow-up launches a command or renews the original lease. Queued
cancellation and terminal reservation reconciliation use existing state.
Existing short Command continues to refuse internal job arguments.
Matched Rule duration cap is enforced on original long-job authorization.
The Server cap is checked before public queue admission; Agent cap
remains independently enforced before native launch. Public schema has
not been expanded to optional account/cwd parameters in this increment.

Native signed fixture sj_c209facdd2bc1612cf1ac3e0cb370810 exit 0,
1/1 PASS (41.024s), public start/poll/input/eof/stop/terminal poll,
invalid base64 and account override denial, original attempt/cursor
retained, no post-stop marker. Signed long attempt 32.735s with sequence
16, unchanged RuntimeMaxUSec=47.621s and concurrent short Command PASS.
This is targeted real Linux integration evidence, not installed or
whole-product qualification. Additional fault cases remain: prelaunch
terminal outcome, bounded stdin across authority expiry, hard output
cap under supervisor stalls, durable cross-restart/retention floor,
shared Server-self adapter, generated public surfaces and UEI-4.

## UEI-3 source checkpoint — independently bounded native output

Native workloads now receive stdout/stderr pipes rather than owner-private
regular file descriptors. One bounded output drain per submission uses the
existing Rust drain API (existing Python compatibility selection before
consuming bytes); only each configured prefix is written to private disk.
The drain has no independent authorization or lifecycle authority.
Overflow is observed even when the monitor is locked; stalled readers
backpressure the kernel pipe rather than allowing disk growth. Terminal
success requires EOF, output fsync and reader completion before reaping.
On owner restart without the old drain receipt the native outcome is
UNKNOWN, not complete output. No changed OS account rights or global
filesystem quota on the selected account.

Fixture sj_ca3f586f1c7e0fffc9cc85189a45865f exit 0, 2/2 PASS (2.046s):
actual 8 MiB burst, 4096 bytes maximum each stream while supervisor lock
held, exact-cap normal output remains DONE, overflow becomes OUTPUT_LIMIT.
Initial fixture failed due to malformed embedded test command quoting;
corrected fixture and passed without changing assertions. Initial native
execution and delayed launch tests 2/2 PASS before final refinement
(sj_49e19321acbafd7c8a691683e094c876). This is bounded-pipe source
evidence, not full installed qualification or total filesystem quota.
Next: bounded stdin under the original lease and durable cross-restart
receipt/retention floor, Server-self and public surface reconciliation.

## UEI-3 source checkpoint — stdin lease and persistent receipt floor

Native stdin uses bounded nonblocking writes with the original live
account/lease predicate checked before each write and before EOF. Each
request retains its initial monotonic lease ceiling even if renewal
extends the parent. Partial acceptance is recorded, stdin is closed on
expiry, and the same input must not be replayed. A durable pending
receipt marker precedes irreversible input and native metadata updates.
The marker is cleared only after the replacement is durable; restart
reconciles surviving dirty records as UNKNOWN after exact unit observation.
Retirement persists a private tombstone before deleting the receipt
payload; startup resumes interrupted deletion and cannot reuse that key.
Tombstones are intentionally retained; pruning requires a separately
proven replay floor. This is not a claim of atomic clock-check/write at
the kernel syscall boundary or protection against total disk loss/rollback.

Focused fixture sj_98a77f90782e477b179fb2665d4ecc78 exit 0,
5/5 PASS (1.530s): injected lease withdrawal after first native stdin
write, partial byte accounting and closed input; metadata rename/fsync
failure across fresh owner recovery, interrupted retirement recovery and
replay refusal; existing durability, absence and native supervisor
regressions. Public signed lifecycle fixture
sj_ff177a778c313e0b940f326fb1d8b086 exit 0, 1/1 PASS (41.711s):
start/poll/input/EOF/stop, 33.241s renewable job, sequence 16,
unchanged fixed runtime cap 47.255s and concurrent Command.
Next: unify Server-self full-control execution with the existing native
account/authority/job lifecycle without widening its opt-in scopes;
account lifecycle, public surface reconciliation, migration floor and
integrated qualification. No installed/whole-product qualification claim.


## UEI-3 source checkpoint — Server-self shared execution adapter

Server-self now has an internal Bridge-selected adapter over the existing
JobSupervisor, using the same approved account evidence, exact current
rule revision and paths, durable native binding, systemd cgroup, watchdog,
fixed OS maximum, bounded output/input, and recovery/retirement machinery.
No new policy or execution engine. Python remains the existing control
plane/orchestration boundary; existing Rust process I/O and file worker
selection remain unchanged. Direct argv preserves literal arguments without
shell interpretation; shell requests retain the original shell path and
fingerprint. Durable terminal context survives reopening the same root,
subject to current original grant/profile/owner checks. File/process actions
reuse the existing account-scoped worker. Explicit native selection never
falls back to legacy singleton grants, restricted mode, or a competing
remote full-control socket.

Isolated actual systemd owner + public Bridge dispatch fixture:
sj_0b6496a90543be618399afad18917351, 6/6 PASS (7.579s, including nested
actual native owner fixture), selected nonroot account, literal argv,
file create/read/delete with actual ownership, UTF-8 stdin/EOF,
stop, durable terminal reopen, foreign owner and rule/profile denial;
legacy Bridge authorization regressions included. Native supervisor and
pre-exec guard: sj_fbfa6ddbd5cff790392bc156c0ffaba4, 2/2 PASS (5.238s).
The isolated DB uses the future UEI rule binding representation; the
public rule writer and installed protected profile lifecycle are not yet
switched. No real installed Rust listener/Control Adapter E2E or actual
process restart of Server-self is claimed.

Public compatibility remains a qualification item: current common engine
uses a fixed output prefix rather than the legacy tail ring, 64 KiB encoded
argv admission, cumulative bounded stdin, and rejects <=2-second timeouts
that cannot reserve native startup/stop time. Do not advertise these as
stable public behavior until the public contract and migration tests are
reconciled. No account, permission, installed service, production or
release mutation. Next: bind Rust main-process watchdog to fresh completed
Python supervisor sweeps through the existing private control transport,
load only a protected local approved Server profile, wire installed startup
and recovery with no legacy fallback once the security floor is set;
then account lifecycle, CLI/Wizard/Bundle, upgrade/rollback/restore and UEI-4.

## UEI-3 source checkpoint — Rust main-owner watchdog

The Rust MCP main process sends systemd READY and WATCHDOG only after a
fresh advancing completed JobSupervisor sweep from its exact Python
control child. The private request verifies both Unix peer identities,
systemd MainPID/invocation, parent PID/start token, Type=notify,
NotifyAccess=main and six-second watchdog; no notification socket is
inherited by the child. The Rust read-only proof exchange is bounded
to 900 ms and is not a replayable detached request. Stale or repeated
proofs do not feed the watchdog; loss of fresh evidence exits the owner.
Workload Cgroups bind to that exact owner unit, retaining the fixed
execution cap and native receipt/retirement recovery. No second engine.

Explicit native owner selection loads a machine-bound approved profile
from the existing protected Server config.json and private durable
server-jobs state. Missing/withdrawn approval denies native execution;
foreign/invalid approval fails startup. The installed service remains
unchanged pending reviewed account lifecycle and non-widening
migration. Source uses the existing Rust/Python boundary; no new
public permission, runtime service or live account changes.

Actual isolated Rust HTTP MCP + systemd Type=notify/NoNewPrivileges
fixture sj_b42ea0dcaf7afd70911e0fbd74156a30 PASS (14.853s): approved
nonroot discovery and command, two detached descendants, seven seconds
healthy owner, wrong local peer denial, frozen Python adapter stopped
both descendants in 5.758s and owner left active state. Rust unit
suite sj_97c3f9af2efe09bf97047da8e6af71ce 17/17 PASS; existing Agent
watchdog/native supervisor sj_3bece2628bd023daa29b9ef7aab626d9 2/2 PASS.
Local debug binary only; packaged binary/provenance rebuild deferred
to coordinated source freeze. Native installed unit migration, abrupt
main-process crash stale socket recovery, persistent approval writer,
global downgrade/restore floor and public setup remain pending.

## UEI-3 source checkpoint — Server approval lifecycle and restart ownership

Existing Server config.json and lifecycle lock now own the local approval
generation transaction. A reviewed account configuration creates a fresh
machine-bound generation; withdrawal writes a fresh generation with no
profile, never deletes the marker. Reapproval cannot reuse the prior
generation. Ordinary atomic Server config changes cannot replace/remove
the marker. Stale generation, foreign machine, malformed profile,
unsafe inode and changed config snapshots deny. Existing legacy Bridge
execution and monitored jobs are fenced once the migration marker exists;
legacy adapter startup is refused. No public remote writer was added.

Canonical Linux service source now selects the existing native owner
with Type=notify, main-only six-second watchdog and a dedicated
systemd RuntimeDirectory (0700, no preserve). The control socket and
existing installed source observer agree on
/run/drlink-mcp-control/mcp-control.sock. Only systemd owns the directory
lifecycle; no speculative stale-socket unlink or cleanup of the shared
/run/drlink directory. No installed service changes. Before coordinated
migration, the public setup/wizard must collect an explicitly reviewed
account and approval, not auto-approve legacy service identity; without
approval Native Server execution denies. Global rollback/restore and
installer preservation across older binaries/config rewrites remain
unqualified.

Actual local Rust debug build sj_8b3c846aefceba4405a70fbc96dcbd95 PASS.
Bridge/approval suite sj_d58ccd688f788fd124c23dd56d757900 7/7 PASS
(10.455s): generation CAS, withdrawal/reapproval, unrelated config
preserved, generic config marker deletion denied, legacy admission and
live-job revocation, foreign/tampered/unsafe record denied.
Actual isolated Rust HTTP/systemd fixture
sj_8e5b93569b9de541f0628d67b124f45e 1/1 PASS (17.668s):
adapter stall stopped both detached descendants in 6.299s, private
runtime dir retired, subsequent fresh invocation recovered old receipt
as incomplete, abrupt main SIGKILL followed by another clean startup,
live withdrawal denied command discovery. Installed source-observer
regression sj_d0adfb3e302e0f900d7344748d4b95d9 3/3 PASS.
Next: complete shared account lifecycle/public CLI, Wizard, Bundle,
explicit migration workflow and non-widening upgrade/rollback/restore
floor. Source unit changes are not installed-candidate or packaging
qualification. All other lanes preserved.

## UEI-3 source checkpoint — local operator workflow and Rule surfaces

The existing local Server/Agent approval transactions are exposed by
role-aware system execution [status|configure|withdraw] and the Server
MCP settings wizard. One reviewed local workflow requires the installed
host's interactive root operator, explicit existing accounts, roots,
default cwd, administrative intent and final confirmation. The protected
Server writer compares reviewed identity with the locked commit snapshot.
Agent withdrawal now has a distinct durable generation rather than
reusing the initial None CAS token; previous null withdrawals remain
denied. Old unbound rules/account profiles are not auto-approved.

The existing AI Access CRUD, CLI grammar/catalog, Rule Wizard and
ConfigurationBundle use the same host-default or explicit account binding.
Host-default selects only an approved nonadministrative default;
explicit account names require one negotiated Managed Host or server:self.
Legacy unqualified dispatch does not use account-bound Rules. Retarget
requires a fresh binding; Bundle never imports local OS eligibility.
Server native mode uses its protected approval as the explicit local
authority; absent historical environment flags are not required to grant
it, explicit legacy disables remain ceilings. No new legacy enable flags
or service account changes. Status distinguishes stored approval from
live owner/OS qualification.

Combined targeted suite sj_6598bbf19c68702a002c9e2b5ad5988f exit 0:
AI Access 31/31, strict Bundle 17/17, Bridge/approval 9/9, actual
signed Managed Host File dispatch 1/1 (14.247s; local withdrawal
marker 0.405s). Includes new host-default public CLI/grammar/Wizard/
Bundle roundtrip, explicit alternate denial, malformed/mixed/null
binding refusal, local review/cancel and noninteractive mutation denial,
Server/Agent withdrawal/reapproval. Actual signed fixture uses existing
Python account file worker where Rust file ABI unavailable; no claim of
full native packaged qualification. Remaining global security floor
(install/upgrade/rollback/restore, old binary/config rewrites), generated
public surface parity and integrated native/platform qualification.

Public grammar and rule discovery sj_d860e48f41055d021cee519aacfe3876 PASS, 15/15 discovery tests. Actual Rust HTTP/systemd fixture without historical execution enable flags sj_3f93ee642a39c76c5c99e43a89298a0f PASS (17.014s), adapter stall 5.851s, durable restart and live withdrawal. Total targeted unittest cases 74/74 plus grammar parity.

## UEI-3 source checkpoint — retained execution compatibility floor

Retain an execution compatibility floor in the existing system_meta
transaction on signed negotiation and new UEI rule bindings; removing
the last client/rule does not remove that marker. Detect existing
negotiated epochs, lease and reservation evidence, and local protected
approval/withdrawal records. Existing legacy explicit Server account
bindings are not by themselves a negotiated UEI floor. Installed Agent
main requests account-bound negotiation even without local approval;
no automatic service-account execution on that entry path. Keep
historical direct fixture paths until global cutover is qualified.

Server and Agent staging and snapshot-restore source paths inspect the
candidate compatibility declarations without importing candidate code.
Server also requires the verified native owner unit contract. The
existing lifecycle lock rechecks Server staging before snapshot.
The declarations are a compatibility check, not a cryptographic proof
of binary behavior; final verified artifact closure remains required.

Full DR validation/apply and database-only restore currently refuse
replacement of retained or incoming UEI execution authority. This is
a conservative safety gate, NOT complete DR support. Backup creation
and forensic integrity checks remain possible. The next implementation
must provide a reviewed quiesced restore transaction preserving the
non-replay and approval floor, cover candidate bootstrap/older installer
entry points, and enforce global legacy admission denial without
network/enrollment regression. No unsupported arbitrary root-driven
replacement of installed software is claimed preventable.

Verification: new actual protected local state/software snapshot and
restore-floor test sj_8e6d8cafefdbeefb16a78588f1119dfd PASS; syntax and
diff sj_05b42bc1583dfdf4378dd6840c2ea220 PASS. Existing restore preflight
8 checks PASS, DB restore atomic cutover 15/15 and AI Access 31/31 PASS
in sj_3d99bd4c34ac7e90a5e1dceaaed47c3b. Corrupt-current restore 4/7 PASS,
3 failures with existing external frontend error public_ip is not
configured. Representative failure independently reproduced on exact
previous HEAD be03c617 in temporary archived source
sj_971382cf4d76f7ad6e0ff784e2c41fc1. Do not weaken existing tests or
claim full restoration qualification. No packaged artifact, service,
account, permission, production or release changes.

## UEI-3 source checkpoint — reviewed quiescent withdrawal recovery

Full disaster recovery now has an explicit withdrawal mode, rather
than blanket refusal of UEI archives. Existing lifecycle/control locks,
pre-restore backup and pending marker are reused. Reject unresolved
live attempts/reservations; verify again after a durable marker and
MCP owner stop in the real service path. A SQLite writer barrier drains
prior claim mutations. The marker fences local/remote AI admission and
renewal, without changing network/enrollment authority. Stage independent
sanitized config and checkpointed DB copies for candidate and rollback;
do not publish historical local approval, credential or job authority.
Both copies retain a fresh recovery epoch, local withdrawal marker,
disabled AI identities/Rules, revoked bearer/OAuth credentials, cleared
negotiation readiness and terminalized/revoked old jobs. Restore/rollback
verify this state before marker removal. Preserve the existing native
receipt directory, original backup and pre-restore snapshot. Restored
legacy AI claims are denied globally in that recovered DB; network
connectivity stays separate. Public system restore PATH withdraw-execution
uses the same interactive confirmation and preflight.

Actual isolated full backup/restore fixture success and injected restart
failure/automatic rollback: sj_e5a840f4d2e792d1c5be583eea248de5 PASS;
final focused recheck sj_4d73dabf7ed56bd1786207290c761364 PASS (1 restore,
6 interactive boundary, 1 software/floor; public grammar parity PASS).
Combined targeted suite sj_cb02529450ef5f381ecdcdbb47a8e361 PASS:
8/8 full restore including the new test; 8 existing restore preflight
checks; 15/15 atomic cutover; 31/31 AI Access; 9/9 Bridge (63 unittest
cases plus 8 preflight checks). Prior three restore fixture errors fixed
by specifying required TEST-NET public_ip; no acceptance test relaxed.
The retained receipt assertion uses a fixture file, not an actual
installed-job restart. Real systemd stop/restart path and cross-host
upgrade/rollback are NOT_RUN in this increment. Current history must
be readable and quiescent; missing/corrupt history and interrupted
pending recovery remain fail-closed. Database-only UEI restore remains
denied. No auto-approval or production/service changes. Next: complete
installed updater-before-candidate bootstrap guard, global migration
legacy denial and safe missing-history recovery policy; verify actual
artifact closure and full native install/upgrade/rollback/restore.

## UEI-3 source checkpoint — pre-bootstrap compatibility and global cutover

Supported running Server updater checks local source or checksum-verified
downloaded bootstrap before execution, including check-only. Agent updater
checks candidate source before staging and verified downloaded bootstrap
before executing it. Inspect exact generated base64 heredoc members as
bounded data; do not execute shell or import candidate modules. The floor
v2 declaration distinguishes this cutover implementation from earlier
floor-v1 source snapshots. Existing staged/snapshot checks also require v2.
This is a compatibility contract under existing trusted artifact verification,
not proof of arbitrary candidate code behavior or a defense against an
operator manually installing arbitrary old root software.

The verified Native Server owner startup retains the existing DB floor
and sets a durable global cutover marker before the private socket becomes
available. Reject cutover while nonterminal legacy jobs exist; do not
relabel inherited-account work as a signed native attempt. After marker,
legacy AI queue/claim/readiness and Server-self legacy admission/monitor
paths deny globally, without changing network/enrollment authority. The
marker is idempotent and survives DB reopen. It is not an account approval.
Recovery epoch already imposes the same legacy denial. The first transition
still needs installed candidate qualification, including service activation,
rollback handling, retained state and old in-flight work. The Agent local
prelaunch floor is retained approval/withdrawal history; unsupported direct
root installers and an unconverted installation are outside this guarantee.

Actual source updater fixture (normal and check-only) refuses incompatible
source before executing its sentinel; Server/Agent generated-format bundle
inspection passes compatible members, denies floor-v1 and absent members
without evaluating the candidate. Final focused sj_fa85aefb7d904a01fb1a4545dd4eee20
PASS and floor/snapshot recheck sj_9c100895ccc6f5542c704a37183c7ccc 2/2 PASS.
Combined regression sj_f2b67b000ca2d29088165199d98d6506: Bridge 10/10,
AI Access 31/31, full DR 8/8 PASS; actual isolated Rust HTTP/systemd
fixture sj_884b825ba6c602edfd02b7d55c5da8c0 PASS (17.349s, 5.608s
containment, verified durable global cutover, restart and withdrawal).
These precede final floor number bump; focused compatibility tests
rechecked v2. No packaging rebuild, remote push, CI, installed service,
account or permission changes. Remaining: safe missing/corrupt current
history and interrupted pending recovery policy, audit of transactional
rollback across cutover, full qualified artifact install/upgrade/rollback/
restore, global product surface and final integrated native verification.

## UEI-3 bounded source closure — 2026-12-17 owner sequence WP1

The owner selected the four large work packages after the roadmap review.
Close the admitted source inventory now; no speculative automatic recovery
engine or additional Rust migration. The missing/corrupt-current-history
case and interrupted UEI restore journal explicitly fail closed
(RECOVERY_REQUIRED). Ordinary updater prelaunch validates the retained
journal even with a selected release line; interrupted journal/snapshots
are evidence for reviewed operator recovery, not automatically cleared
or resumed. A compatible software rollback also verifies that the
protected local approval record/generation is unchanged before replacing
files. Existing legacy snapshots remain supported with valid config.
This disposition is a bounded implementation decision, not installed
full-disk-loss recovery qualification or an authorization to disable
mandatory acceptance.

Focused final source tests sj_2cddb3b88bdfb3df0ee5b5d90099db28 2/2 PASS
(includes lost/corrupt current history, interrupted marker preservation,
pre-bootstrap updater rejection, compatible snapshot stale-generation
refusal and unchanged-generation success). Affected regression
sj_84e64fe4125a700e10ad0a886010b8c9 PASS: 8/8 full restore,
6/6 interactive boundary, 8 restore preflight checks, existing
installer transaction rollback shell suite PASS. Correct legacy
installer fixture config.json to valid JSON; no validation weakened.
No live service/account/permission changes. WP2 is source reconciliation
and exact-candidate audit/build/CI, WP3 measured performance/tuning,
WP4 native installed/user acceptance. Required test-discovered defects
remain in scope; no release or production approval.

## WP2 integration inventory — 2026-12-17

Freeze source input b9abde46d58e66f5462cb91db448b80a060da080 for
development native package builds, not release or installed qualification.
GitHub main 93224ea7 and #337 13325be5 are ancestors. #349 remote
3a8e0bb6 and follow-up local 2e7207f7 were imported in 571c08d8;
128/128 admitted implementation paths byte-equal to the latter at import.
#355 85fa8fa0 and local follow-up 83d966b8 imported in 5a024476;
9/12 implementation paths identical at import, three shared files evolved
with previously integrated code. #360 98a44232 source reconciled by
9905d784 and later Web/Relay lifecycle work; 7 implementation paths present,
one equal and six evolved at import. Its derived packages are intentionally
not reused. Current tree comparison sj_762ddada9ffc5a646375b249a01070ae:
NRA 177 non-derived inventory paths, 103 equal/74 evolved/0 missing;
profile 13, 9 equal/4 evolved/0 missing; ingress 12, 1 equal/11 evolved/
0 missing. These are inventory and lineage checks, not a semantic equivalence
or test PASS for changed paths. Existing full suite includes the affected
frontend, restore, native signed execution and installer rollback tests.
Preserve other draft PRs; no blind merge of older snapshots. Remaining
cross-component audit and exact artifact/installed qualification mandatory.

Reconciled stale implementation status in CLI Master, CLI Information
Architecture, CLI Reference, Product Master, ConfigurationBundle and AI
Access contract. Historical checkpoints above remain historical.
Native package inputs differ from stored provenance 7d7bc1ac. Build
the three supported target packages with the pinned native workflow;
no reuse of stale binaries. Source push verified at b9abde46; actual
native-assets-only workflow 49921374716 started, no final outcome yet.

Local pinned Linux x86 development build sj_0dc9a6304acbb051f1169cfa7a399b75:
Egress and MCP runtime release compilation completed (66s and 18.36s);
whole command timed out at the 180s tool deadline (exit -9) while MCP Server
dependencies compiled. No complete native assets published. Do not restart
the redundant local build; use existing target-native CI run 49921374716
for verified artifacts, subject to actual job and provenance checks.
Remote source HEAD confirmed exactly b9abde46 (sj_fb1c55c0f94fcb029aa33e8fb80d1e1a).
The documentation-only follow-up does not modify native build inputs.

## WP2 integrated source audit — first remediation batch (2026-12-17)

WP1 source closure at b9abde46 is verified (clean worktree at entry).
Existing source integration imports NRA 2e7207f7 and MCP profile
consistency, and includes Managed Remote Service ancestry. HSI
9905d784 and its descendants reconcile the HTTPS ingress P0 change
with the shared SNI owner; do not reapply the older hotfix blindly.
Latest PR delta reconciliation and remaining admitted HSI source
are not yet complete. The expensive whole-history git cherry scan
sj_9bae3b0640a122e06f4feb687c0cd4cf terminated -9, not evidence
of equivalence; use bounded source/PR comparisons instead.

Actual structure audit sj_a6f917f4a8da1d4705bb07df9c5f907e FAIL:
S2 6, S3 1, S5 16, S6 342 (total including baseline).
Use existing writer scopes for UEI floor, Web Relay durable head/lease,
mixed Bundle port projection and restore quiescence; check the
terminal Managed Job reservation reconciliation count under the
existing writer transaction. No structural baseline or rule changes.
Recheck sj_793d1fd6ce2d63c69c9074cdcce98818 FAIL, S2=0, S3=0,
S5=15, S6=342, stale baseline entries 3. Remaining findings require
semantic review (including fail-closed cleanup vs swallowed failure),
not blanket suppression. Affected tests 16/16 PASS:
sj_29fd8815030ff2f8b240ce5c5357387f 12/12 (UEI floor 2,
full restore 8, managed sweeper 2); sj_e563f7dfbc8ca8bf211d3c8bea19c234
3/3 managed relay reservation/replacement/renewal; and
sj_eefd95f28b06e489fc6b3bb6fe1f19ac 1/1 mixed Bundle compensation.
AST and diff checks pass. All four broader native/restore/ingress
suites are already registered in run-all.sh; do not duplicate the
full gate in Fast PR merely to count registrations.

Existing packaged artifacts are stale: MCP verifier
sj_bf0a5c0d399f9d8a02c2f82b068b1bce exit 1 (Linux aarch64
source changed since build); runtime verifier
sj_af09c520d0ac80dacad5b5a83bda944a exit 1 (macOS arm64 source
changed since build). Existing metadata source 7d7bc1ac is not the
current source. Pinned Rust 1.75.0 with both Linux targets is present.
No candidate freeze, package build, push, CI, installed service or
production changes. Next: finish the remaining structural audit and
cross-lane source reconciliation, then one verified native build
and derived artifact closure, exact-candidate CI; measured WP3 and
WP4 remain pending. No release claim.

## WP2 consolidated structural audit remediation (2026-12-17)

Reused ControlPlane connection-owner termination methods at all 15
remaining S5 call sites, preserving existing BEGIN/lock/read-snapshot
boundaries. Reviewed new S6 handlers: distinguish ENOENT from I/O or
permission failures through shared exact lstat/readlink observations;
retain unconfirmed process/socket/lease cleanup evidence; report excluded
accounts, deferred retirement and failed successor stop without secrets;
retain approved-file-only Agent readiness when native owner fails.
Unknown Relay config now fails maintenance preflight closed. No new
authorization, runtime or policy engine. No analyzer changes or additions
to the structural baseline. Pruned three genuinely stale baseline
entries sj_49193ff930788119f9cb6b4f4de17b37. Final monotonic structural
check against merge-base origin/main sj_cc522f52307b47c2372aa2ad3e16351b
PASS: S1/S2/S3/S4/S5/S7=0, S6=290 existing baseline only. Diff/AST PASS.

Combined regression sj_bd20a0bbb4eece83fe8792bae4a07b57 passed 88
tests outside HSI: batch ownership 15, ConfigurationBundle 27,
certificate scope 25, DR 8, Bridge 10, native job output/input 2,
mixed Bundle compensation 1. Initial HSI run as root failed the
existing nonroot worker_uid fixture invariant (1 failure, 11 subcase
errors, 1 skip, 103 cases). Reproduced focused failure
sj_72f2247dd63a11158d5f62903876275a; no validator or test weakened.
Full HSI suite rerun as repository user aella
sj_3b5e23734acdb4347e47e420de424044 103/103 PASS (61.209s), including
new absence-versus-I/O-fault regression. Final affected count 191
passing tests; initial mixed-run exit 1 retained, not relabeled PASS.
Native fixture ABI auto-fallback diagnostic remains; no installed
native performance or packaging qualification from this test.

Prior asset-only CI #49921374716 linux x86_64 job 153860640284:
Rust MCP 17/17 passed under pinned 1.75.0; Zig download timed out at
180s after 41,058,049/49,086,504 bytes, so no artifact. Add bounded
curl retry/deadline policy, retain exact pinned archive hash and ABI
verification. Download policy source changed; previous Linux build
script provenance cannot qualify the next candidate. Build retry
not yet exercised. Do not dispatch duplicate old-source CI; check
other jobs and verified input provenance. PR #337/#349/#355/#360
still open (GitHub read verified), no wholesale remerge. Remaining
admitted HSI source and latest PR delta audit, integrated artifact
closure and exact-head CI remain WP2. WP3 and WP4 not begun.
No installed service, account, permission, release or production change.
