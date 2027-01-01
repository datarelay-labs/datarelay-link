# Data Relay Link — Documentation Index

> **Purpose:** Identify the authoritative specification for each product area and prevent historical/internal documents from being mistaken for the current public contract.
> **Target:** v2.4.0 development; AI Access and MCP Bridge are included in v2.4.0 product scope, even when excluded from an explicitly narrowed CLI-only test.

## Native Runtime improvement roadmap and execution authority

The [Data Relay Link Roadmap](DATA_RELAY_ROADMAP.md), NRA-0–6 and [Issue #302](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7672280146), records the integrated Native Runtime source scope and remaining qualification work. Product Master remains the product authority; Control Plane Architecture, Controlled Egress, Server Native MCP, AI Access MCP, Security, Windows Client Design and platform/lifecycle guides define domain boundaries. AGENTS.md governs the one-batch implementation and focused-test scheduling; E2E Execution Procedure, E2E Test Method Policy, Release Validation and Release Checklist preserve final mandatory qualification. Historical LPERF and AUD-21 evidence does not establish current installed behavior or new full-path performance.

The final NRA source audit records NRA-1A/2A/2B/3A/4A as source-integrated, and NRA-5A/4B as CLOSED/RETAIN. The first-batch `c1414072` remains historical package evidence; source closure does not establish current packaging, performance, installed acceptance or release qualification. See the [roadmap](DATA_RELAY_ROADMAP.md) and [implementation ledger](../native/drlink-egress/NRA_IMPLEMENTATION.md).

## Authority order

Separate intended contract from observed implementation. For intended product behavior, use the domain authority below; for what is installed or implemented, use exact candidate source, runtime and evidence. A mismatch is a tracked defect or explicitly marked pending design, not permission to revive an old behavior.

1. `PRODUCT_MASTER.md` — product charter and product-level decisions.
2. `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md` — canonical public CLI behavior.
3. `VERSION_POLICY.md` — version, release-channel, provenance, tag, and release-line rules.
4. Area-specific canonical documents listed below.
5. Generated views and examples must derive from those contracts and exact-candidate code.

Historical documents and internal storage names never override the public SSOT. Retired redirect-only documents and superseded integration snapshots are removed from the active tree; their original versions remain in Git history. Current OCI qualification uses Full User E2E and Release Validation; SQLite deployment and migration use Control Plane Architecture, Upgrade and Release Validation.

External copies, Project/chat attachments, exported snapshots, and same-named documents outside the active repository are reference-only and never override the repository SSOT or exact-candidate runtime. Pre-v2.4 CLI snapshots using the retired Clients/Services root model or retired direct-command families are not valid v2.4 validation inputs.

## Canonical product and CLI specifications

The source-integrated Rust Native Universal MCP Bridge & Server and its four-client parity/upgrade qualification are tracked in [DATA_RELAY_ROADMAP.md, DL-9](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30).

| Area | Canonical document |
|---|---|
| Product model / scope | `PRODUCT_MASTER.md` |
| CLI | `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md` |
| Direct CLI grammar | `CLI_REFERENCE.md` |
| Guided CLI / UX | `Data Relay Link CLI Information Architecture.md` |
| ConfigurationBundle | `CONFIGURATION_BUNDLE.md` |
| Internet Access datapath/security | `CONTROLLED_EGRESS.md` |
| Security / trust boundaries | `SECURITY.md` |
| Version governance | `VERSION_POLICY.md` |
| Package distribution and R2 test workflow | `PACKAGE_DISTRIBUTION.md` |
| Release signing and provenance | `RELEASE_SIGNING.md` |
| Managed Host long-running jobs | `MANAGED_HOST_LONG_JOBS.md` |
| Release qualification | `RELEASE_CHECKLIST.md`, `RELEASE_VALIDATION.md` |
| User acceptance test (UAT) principles | `UAT_PRINCIPLES.md` |
| Feature ↔ CLI/AI ↔ Operator Workflow reconciliation | `CLI_FEATURE_SCENARIO_RECONCILIATION.md` — `FCS_CLI_ONLY` (13 Direct) or `FCS_FULL` (15 with AI/MCP) |
| Exhaustive direct CLI audit | `CLI_EXHAUSTIVE_AUDIT.md` |
| Internal control-plane architecture | `CONTROL_PLANE_ARCHITECTURE.md` |
| Rust-native public MCP migration and four-client acceptance | [DL-9 UMCP-1–7](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30) (source integrated; installed and four-client qualification remains open) |

## Operator lifecycle documents

| Task | Document |
|---|---|
| Install Server / Agent | `INSTALLATION.md` |
| Upgrade / release channels | `UPGRADE.md` |
| Remote Service + Remote Access operation | `REMOTE_ACCESS.md` |
| MCP Server Settings / AI Access | `AI_ACCESS_MCP.md` |
| Native Server-self execution (optional for Managed Host-only use; qualification separate) | `SERVER_NATIVE_MCP.md` |
| Troubleshooting | `TROUBLESHOOTING.md` |
| Zero-Touch design and acceptance | `ZERO_TOUCH_REGRESSION_CONTROL.md` |
| Deployment topology | `DEPLOYMENT_MODES.md` |
| Windows Agent details | `WINDOWS_CLIENT.md` |
| macOS Agent details | `MACOS_CLIENT.md` |

## Audit execution documents

| Trigger / audit | Canonical document |
|---|---|
| Full real-user E2E / `FULL_USER_E2E` | `FULL_USER_E2E_SCENARIOS.md` |
| E2E execution and optional lab diagnostics | `E2E_EXECUTION_PROCEDURE.md` |
| CLI-only functional E2E (no AI/MCP) | `CLI_ONLY_E2E_SCENARIOS.md`, generated by `tools/generate_cli_only_e2e_contract.py` |
| CLI-only prerequisite/blocker audit | `CLI_ONLY_E2E_BLOCKER_AUDIT.md` |
| Full User E2E: how to run (the one execution document), hosts, order and time, missions and shared proof, criteria of the AI roles, audits of 25 December 2026 | `FULL_USER_E2E_RUNBOOK.md`, `CLI_E2E_EXECUTION_MATRIX.md`, `CLI_E2E_INTEGRATED_MISSION_MATRIX.md`, `FULL_E2E_AI_CRITERIA.md`, `FULL_E2E_AUDIT_20261225.md`, `CLI_E2E_AUDIT_20261225.md` |
| Feature ↔ CLI/AI ↔ Operator Workflow reconciliation | `CLI_FEATURE_SCENARIO_RECONCILIATION.md` — `FCS_CLI_ONLY` (13 Direct) or `FCS_FULL` (15 with AI/MCP) |
| Direct public CLI exhaustive audit | `CLI_EXHAUSTIVE_AUDIT.md` |
| Retained AI/MCP behavior | `CLI_FEATURE_SCENARIO_RECONCILIATION.md` (`FCS_FULL`) and applicable `FULL_USER_E2E_SCENARIOS.md` cases |

These are executable audit contracts. An unqualified trigger starts execution immediately; it is not a request to merely summarize the documents. Retained AI/MCP behavior is tested only in applicable product scenarios; external AI configuration-adviser workflows are retired.

## Qualification and evidence documents

`MCP_BRIDGE_DISPATCH_DESIGN.md` and `F001_F007_RUNTIME_CONTINUITY_REMEDIATION.md` contain bounded investigation or candidate evidence. They are not current runtime/configuration oracles. Use exact HEAD source and the active roadmap for current behavior.

These documents are useful for qualification but do not redefine product semantics:

- [`FULL_USER_E2E_SCENARIOS.md`](FULL_USER_E2E_SCENARIOS.md) — canonical real-user black-box product-quality contract. It resolves deterministically from `datarelay-labs/datarelay-link/docs/FULL_USER_E2E_SCENARIOS.md`, starts immediately on an unqualified trigger, exercises novice/manual-free user workflows with real traffic/lifecycle/failure/recovery/performance/concurrency, accumulates findings without pausing, and updates the active Work Packet once after the run is exhausted.
- [`performance/MCP_ACCEPTANCE.md`](performance/MCP_ACCEPTANCE.md) — approved MCP response-time limits of 2.4, their definitions and how they are measured.
- `CLI_FEATURE_SCENARIO_RECONCILIATION.md` — canonical non-destructive Product feature ↔ canonical CLI + applicable AI/MCP support ↔ operator-workflow coherence audit. It deterministically resolves the Data Relay Link canonical path, uses runtime only for read-only evidence, never mutates product state, accumulates findings without pausing, and updates the active Work Packet only after the audit is fully exhausted. State-changing lifecycle qualification belongs to FULL_USER_E2E (116 IDs) or the independently selected CLI_ONLY_E2E (102 direct-user IDs; 14 AI/MCP-only IDs excluded), never the non-destructive FCS audit.
- `CLI_EXHAUSTIVE_AUDIT.md` — trigger-driven black-box audit of public CLI syntax, usability, safety, workflow closure; it invokes the dedicated reconciliation contract when structural product-surface qualification is required
- `HUMAN_UX_ADVERSARIAL_E2E.md`

Together, a clean `CLI_FEATURE_SCENARIO_RECONCILIATION=PASS` and `FULL_USER_E2E=PASS` on the same supported product candidate constitute `PRODUCT_QUALITY_CLOSURE=PASS`: no known in-scope product defect and no unresolved actionable product/usability improvement remains under the two exhaustive quality contracts. This is not a release declaration; `RELEASE_VALIDATION.md` and `RELEASE_CHECKLIST.md` still govern the existing release procedure.

## Internal implementation, migration and evidence documents

- `FRP_UPGRADE.md` — Relay Engine/upstream compatibility and migration detail. FRP/internal helper names in this file are not public Data Relay Link CLI vocabulary.
- `WINDOWS_CLIENT_DESIGN.md` — platform design notes; public command behavior remains governed by the CLI Master.
- `DATA_RELAY_ROADMAP.md` — outstanding and deferred design work, including privilege separation.

## Current v2.4.0 public model

```text
Managed Host / DRLink Agent

Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group

AI Identity
Remote Service

Remote Access      — BLACKLIST / WHITELIST
Internet Access    — WHITELIST only, deny-by-default
AI Access          — WHITELIST only, deny-by-default

ConfigurationBundle
```

Public command examples should use `drlink`, not internal `frp-*` helpers.

## Engineering development standard

Software-development process, AI-agent workflow, testing strategy, change lifecycle, and release workflow are governed by the canonical Engineering System:

```text
https://github.com/datarelay-labs/engineering-system
```

Product specifications in this repository define **what Data Relay Link must do**. The Engineering System defines **how product changes are designed, implemented, tested, reviewed, released, and operated**.

Engineering System managed-adoption files such as `AGENTS.md` and `.engineering/*` are lifecycle/governance surfaces, not substitutes for the product specifications above. Their adoption or version upgrade must follow the Engineering System adoption workflow rather than being hand-copied as part of a documentation-only change.

## Documentation maintenance rule

A product behavior change is incomplete until the affected canonical document, source, catalog/help, installer and generated artifacts, and relevant regression/acceptance tests are updated in place in the same candidate, with superseded public wording removed. Do not silently backport an unmerged design as installed behavior. Remove superseded executable examples and redundant design sections rather than leaving them as alternatives. Keep historical release/evidence and required migration fixtures immutable; never use them as current product oracles. Regenerate derived CLI-only scenario inventory and checksums whenever their inputs change.

A historical/internal document may retain implementation names only when the document clearly labels them as internal or historical and does not present them as current public CLI.

Before release qualification, run a documentation consistency review against the exact candidate HEAD and verify that README, Product Master, CLI Reference, release documents, and generated/help output describe the same behavior.


## Exhaustive audit trigger routing

The following user requests are execution shortcuts:

~~~text
CLI, 기능, 시나리오의 연계성을 테스트 진행
CLI 기능 시나리오 연계성 테스트
GitHub에서 CLI_FEATURE_SCENARIO_RECONCILIATION 문서 찾아서 테스트 진행해
FULL_USER_E2E 수행해
GitHub에서 FULL_USER_E2E 문서 찾아서 수행해
CLI 전수 감사해줘
CLI 명령 전수 감사해줘
AI 지원 명령 전수 감사해줘 (retained AI/MCP behavior only)
AI지원 전수 감사해줘 (retained AI/MCP behavior only)
CLI 및 AI지원 명령을 전수 감사해줘 (CLI audit plus applicable FCS_FULL / Full User E2E scenarios)
CLI와 AI 지원 명령 전수 감사 (CLI audit plus applicable FCS_FULL / Full User E2E scenarios)
~~~

`CLI, 기능, 시나리오의 연계성을 테스트 진행`, `GitHub에서 CLI_FEATURE_SCENARIO_RECONCILIATION 문서 찾아서 테스트 진행해`, and equivalent wording execute `CLI_FEATURE_SCENARIO_RECONCILIATION.md` immediately. Resolve `datarelay-labs/datarelay-link/docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md` deterministically instead of broad-searching GitHub. Immediate execution means feature inventory → public CLI discovery → operator-workflow reconciliation → post-hoc hidden/parser/doc enumeration. Runtime use is read-only; state-changing commands are audited via contract/source/isolated tests. Findings are accumulated and execution continues; GitHub Issue reporting happens once after all executable checks finish.

`FULL_USER_E2E 수행해`, `GitHub에서 FULL_USER_E2E 문서 찾아서 수행해`, and equivalent wording execute `FULL_USER_E2E_SCENARIOS.md` immediately. Resolve `datarelay-labs/datarelay-link/docs/FULL_USER_E2E_SCENARIOS.md` deterministically, use the active-worktree pointer first, do not broad-search unrelated repositories, and execute the full `PRODUCT_FUNCTIONAL_PERFORMANCE_OPERATIONAL` profile unless the user explicitly narrows scope. Findings accumulate while all independent lanes continue; the active Work Packet is updated once after the run is exhausted.

AI-supported-command audit wording does not start a separate external configuration-adviser audit. Execute `CLI_FEATURE_SCENARIO_RECONCILIATION.md` (`FCS_FULL`) for read-only feature consistency and applicable `FULL_USER_E2E_SCENARIOS.md` scenarios for real retained AI Identity/Access, OAuth, and Native MCP behavior.

CLI-only exhaustive requests execute `CLI_EXHAUSTIVE_AUDIT.md`. Retained AI/MCP evidence is collected only for applicable `FCS_FULL` and Full User E2E scenarios. FULL_USER_E2E remains responsible for live state-changing journeys.

## Pending owner-approved IE/AP design (2026-12-11)

[Product Master](PRODUCT_MASTER.md) and [Roadmap](DATA_RELAY_ROADMAP.md) own the approved scope; [Controlled Egress](CONTROLLED_EGRESS.md), [Deployment Modes](DEPLOYMENT_MODES.md), [Security](SECURITY.md) and [Zero-Touch](ZERO_TOUCH_REGRESSION_CONTROL.md) define boundaries; CLI, installation, OS and upgrade docs describe the current public/source contract and mark remaining native or installed qualification explicitly. Existing CLI catalog and E2E IDs remain authoritative for public grammar and acceptance. No separate design document or new proxy subsystem.

## UEI document authority (P0)

The [Product Master](PRODUCT_MASTER.md) and [AI Access contract](AI_ACCESS_MCP.md) define the owner-approved target; [Control Plane Architecture](CONTROL_PLANE_ARCHITECTURE.md#unified-execution-identity-uei-target) carries the design candidate; [Roadmap](DATA_RELAY_ROADMAP.md) and [file inventory](UEI_DOCUMENT_RECONCILIATION.md) track the mandatory all-document reconciliation before design freeze and at final qualification. Historical 2026-11-28 Server-self-only statements are not current UEI policy; installed capability claims still require exact evidence.
