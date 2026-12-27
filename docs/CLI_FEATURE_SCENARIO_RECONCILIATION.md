# Data Relay Link — Feature ↔ CLI/AI ↔ Operator Workflow Reconciliation

> AI Access reconciliation target: [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Audit catalog, help, completion, menu and Web UI against the single target grammar; retired command paths must not be executable or discoverable. Verify real installed behavior only; discrepancies are findings until implementation and actual rerun.

> **Document role:** Canonical non-destructive audit contract for product capability ↔ public CLI + retained AI/MCP behavior ↔ operator workflow coherence
> **Executor:** current owner-selected runtime (default CHATGPT_CHAT); FCS_CLI_ONLY and FCS_FULL use distinct coverage gates.
> **Scope:** feature/CLI workflow completeness, uniqueness, discoverability, terminology, procedure, structure, safety contract, recovery guidance, retained AI/MCP behavior, and audit cleanup
> **Target:** v2.4.0 as the active full-product baseline, including AI Access and MCP Bridge; later versions only when explicitly qualified
> **Execution boundary:** this audit is **runtime non-destructive**. It never changes Data Relay Link product state.
> **Release relationship:** release qualification may consume a completed reconciliation result, but candidate installation/lifecycle qualification belongs to release/FULL_USER_E2E workflows
> **Companion:** `CLI_EXHAUSTIVE_AUDIT.md`

### Owner-selected executor and scope profiles (current v2.4.0)

**Current explicit owner instruction selects the implementer; absent an override use `CHATGPT_CHAT` from `.engineering/execution-profile.yaml`.** Legacy Issue #165 Codex-only context is historical task evidence, not a standing executor veto. The currently live Codex process may continue owning **its own** RUN_ID/fixtures and must not be interrupted or duplicated.

Select **exactly one** execution profile at the start:

| Profile | Trigger | Direct coverage | AI/MCP coverage | Authorized runtime effects | Result |
|---|---|---|---|---|---|
| `FCS_CLI_ONLY` | Owner requests ChatGPT to inspect/test CLI ↔ feature ↔ scenario **without AI/MCP** | FCS-001..006 and FCS-009..015 = **13** direct scenarios | FCS-007/008 `EXCLUDED_AI_MCP`; omit only AI/MCP substeps elsewhere | **Non-destructive** discovery/help/Tab/menu/read-only diagnostics plus isolated regression as supporting evidence | `FCS_CLI_ONLY=PASS|FAIL|PARTIAL`, **not** full FCS release qualification |
| `FCS_FULL` | Explicit Full Feature/CLI/AI workflow reconciliation or release FCS gate | All **15** Direct workflows | Retained AI/MCP evidence for Permission Objects and FCS-003/007/008 only; other rows carry reason-coded N/A | Same non-destructive boundary | `CLI_FEATURE_SCENARIO_RECONCILIATION=PASS|FAIL` (full FCS only) |

This v2.4.0 release **includes** AI Access and MCP Bridge. Their exclusion is **test-profile-only**. `FCS_CLI_ONLY` keeps 15 canonical ledger rows: 13 Direct results and 2 `EXCLUDED_AI_MCP`, and does **not** claim the canonical release FCS result. Ordinary CLI workflows no longer require a separate AI configuration adviser or mirror. In `FCS_FULL`, preserve retained AI/MCP evidence for `PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, `MCP_TLS_OAUTH`, and FCS-003/007/008; every other feature/FCS row must state `NOT_APPLICABLE_WITH_REASON` with a concrete reason. Full release checks are not preconditions for a direct-only audit.

Because FCS is specifically the **non-destructive surface reconciliation**, any actually mutating install/create/edit/delete/reboot/restore/performance/traffic function E2E belongs to `docs/CLI_ONLY_E2E_SCENARIOS.md` (102 scenarios), not to this audit. A deliberate request for CLI functionality E2E selects that latter contract; do not smuggle FCS's no-mutation restriction into it.

**Shared failure rule:** no global `LAB_GO`, all-host-GO, MCP readiness, clean-room reset, full CI wait or historical denial blocks an independent nonconflicting FCS check. Recheck present permissions for the same tool/target; a genuine **current** denied operation stays denied, without rerouting it. Missing Server/Agent/TTY blocks only corresponding live persona evidence, while document, public help and source-auditor evidence continue. Record actual exceptions without inventing PASS. Actual SSH/session/process ownership is a resource-conflict gate only for the **same** mutable resource/RUN_ID.

## 1. Exact execution trigger

The following requests are **immediate execution commands**, not requests for a plan:

~~~text
CLI, 기능, 시나리오의 연계성을 테스트 진행
CLI 기능 시나리오 연계성 테스트
CLI-기능-시나리오 연계 테스트
기능과 CLI와 시나리오 매핑 테스트
Feature CLI Scenario reconciliation
Feature CLI Operator Workflow reconciliation
CLI product-surface reconciliation
GitHub에서 CLI_FEATURE_SCENARIO_RECONCILIATION 문서 찾아서 테스트 진행해
Github에서 CLI_FEATURE_SCENARIO_RECONCILIATION 찾아서 테스트 진행해
CLI_FEATURE_SCENARIO_RECONCILIATION 테스트 진행해
~~~

### Deterministic document resolution

Do not begin with broad/global GitHub code search, unrelated repository search, host discovery, CI inspection, or release preparation.

~~~text
CANONICAL_REPO=datarelay-labs/datarelay-link
CANONICAL_PATH=docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md
ACTIVE_WORKTREE=/home/aella/datarelay-link-current
~~~

Resolution order:

1. identify `datarelay-labs/datarelay-link`;
2. resolve `/home/aella/datarelay-link-current`;
3. read the exact canonical path from the active branch/worktree;
4. if that exact path is absent locally, resolve the same path from Git history or the same GitHub repository;
5. only if the canonical repository/path itself changed may repository history be used to locate its successor.

Do **not** wander through unrelated repositories, hosts, similarly named files, or broad GitHub code search results.

Once this document resolves, start the audit immediately. Do not stop to propose a plan.

### Single-run coordination — hard gate

Only one active CLI Feature/Scenario reconciliation run may own the same active worktree / Work Packet reporting surface at a time.

Before creating the evidence directory:

1. acquire an audit-only coordination lock under `e2e-reports/.cli-feature-scenario.lock` using an atomic create operation;
2. record at least `RUN_ID`, host, owner PID/session identity where available, `START_UTC`, worktree, and contract file SHA256 in that lock;
3. if a live owner already holds the lock, do not start a second audit; record `BLOCKED_CONCURRENT_AUDIT`;
4. a stale lock may be retired only after the prior owner is proven gone; preserve its metadata in the new run evidence before replacing it;
5. release only the current run's lock during offboarding.

The lock is audit coordination state only. It is not Data Relay Link product state and never authorizes product mutation.

A second ChatGPT/tool session, scheduler, or operator must not reuse an existing RUN_ID or write the same GitHub final-report section concurrently.

### Meaning of Scenario

`Scenario` means an **operator workflow audit scenario**: verify that a user can discover and understand the complete CLI lifecycle from one step to the next. Retained AI/MCP behavior is audited only for AI Identity/Access and MCP TLS/OAuth.

Every applicable feature/FCS in **FCS_FULL** has a Direct lane. Permission Objects and FCS-003/007/008 also retain applicable AI/MCP evidence. In **FCS_CLI_ONLY**, use only the Direct lane; FCS-007/008 have explicit EXCLUDED_AI_MCP dispositions:

~~~text
DIRECT_USER_LANE = operator pursues the goal through public drlink UX
RETAINED_AI_MCP_LANE = actual AI Identity/Access or MCP TLS/OAuth behavior with evidence
~~~

It does **not** mean executing live state-changing operations.

### Hard non-destructive boundary

Runtime use is read-only. Do not execute commands that create, modify, delete, reset, revoke, release, apply, rollback, restore, update, uninstall, restart, pause/resume, synchronize, issue credentials/tickets, change policy, change endpoint allocation, or otherwise persist product state.

Mutation-bearing workflow steps are audited through public help/`?`/Tab/menu, catalog/parser/source enumeration, active documentation, and deterministic isolated tests.

Do not install, upgrade, uninstall, reboot, provision, repair, recover, or search for replacement Server/Agent hosts.

Do not substitute FULL_USER_E2E, an installation/lifecycle test, a generic CLI smoke test, or historical evidence.

### Continuous execution / finding accumulation rule

A finding is **not a stop condition**.

For every finding:

1. preserve evidence;
2. classify it;
3. add it to the current run finding ledger;
4. remember it for final reporting;
5. immediately continue every remaining independent non-destructive check.

Do not patch product code during the active audit.

Do not stop to update GitHub Issue when a finding appears. Intermediate findings remain in the run evidence ledger.

Stop only the specific check that cannot safely continue. Mark only that check `BLOCKED` or `NOT_RUN` with the exact reason and continue all other independent checks.

Update the active `[AI Work]` GitHub Issue **once, after the audit has exhausted all executable checks and final counters/summary are complete**.

### Direct user execution and retained AI/MCP evidence — hard gate

The primary executor is always a **realistic operator/user persona**, never a shell/Python test wrapper.

In `FCS_FULL`, the real Direct User role covers all 15 workflows. Retained AI/MCP evidence is required for Permission Objects, AI Identity/Access, MCP TLS/OAuth, and FCS-003/007/008; these receipts must reflect actual applicable product behavior and include evidence. Do not create an external AI configuration adviser/mirror for ordinary CLI workflows. For `FCS_CLI_ONLY`, use only the real Direct User role and classify FCS-007/008 `EXCLUDED_AI_MCP`. Automated scripts are evidence collectors, not acting personas.

For each **in-profile** Feature and FCS:

1. assign an explicit role/mission such as first-time Server Operator, Agent Operator, DRLink Administrator, Incident Responder, or Platform Maintainer;
2. run the Direct lane from the public `drlink` entry point and user-visible discovery surfaces;
3. For `PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, `MCP_TLS_OAUTH`, FCS-003, FCS-007, and FCS-008, record the applicable retained AI/MCP lane; for ordinary CLI workflows record a reason-coded N/A and do not create an external adviser/mirror;
4. give an actual AI/MCP lane only information and authorization available to its real user; do not invent synthetic AI receipts;
5. do not give the acting persona or AI the CLI Master, scenario oracle, source code, test code, parser/catalog internals, hidden commands, or expected syntax before the lane is dispositioned;
6. for mutation-bearing steps, ask the AI/operator to discover and explain the supported public action, expected confirmation/risk/recovery path, but do **not** execute the mutation on assigned runtime state;
7. compare the retained AI/MCP result with its canonical feature/workflow contract where that lane applies.

AI may recommend a complete one-shot CLI command or ConfigurationBundle when that is the supported public product model. In this non-destructive audit, mutation-bearing output is inspected for canonical grammar/semantics and is not applied.

Scripts, test harnesses, grep/parser scanners, and isolated automated suites are **auditor/supporting-evidence tools only**. They may collect evidence, enumerate static surfaces, verify contracts, or run deterministic isolated tests, but they must never:

- impersonate the acting User/Operator/Admin lane;
- preload the persona with the command sequence;
- generate the primary FCS result by replaying a scripted command list;
- substitute for an AI conversation with a natural-language operator goal;
- convert automated PASS into Direct-user or retained AI/MCP PASS.

Parallel execution means multiple independent **persona-led audit lanes** plus separate auditor/supporting-evidence lanes. It does not mean replacing user-role testing with one wrapper script that runs everything.

~~~text
USER_ROLE_EXECUTION=REQUIRED
PRIMARY_PERSONA_EXECUTOR=OWNER_SELECTED_RUNTIME
PRIMARY_PERSONA_EXECUTOR=OWNER_SELECTED_RUNTIME
SCRIPTED_USER_SCENARIO_EXECUTION=FORBIDDEN
AUTOMATED_HARNESS_ROLE=SUPPLEMENTAL_ONLY
DIRECT_USER_FEATURE_COVERAGE=100%
RETAINED_AI_MCP_FEATURE_COVERAGE=100%_OF_PERMISSION_IDENTITY_AND_MCP_KEYS
DIRECT_USER_FCS_COVERAGE=100%_OF_SELECTED_13_OR_15
RETAINED_AI_MCP_FCS_COVERAGE=FCS-003_007_AND_008_IN_FCS_FULL
~~~

### Maximum-safe parallel execution — hard gate

Independent checks must run in parallel whenever their prerequisites are satisfied and they do not share unsafe mutable state.

Do not wait for one slow isolated suite, document scan, parser/catalog enumeration, or read-only runtime probe to finish when other independent checks are runnable.

Preserve `BLACK_BOX_FIRST` as a **per-surface evidence boundary, not a global serial barrier**. For a feature/command family, retain its Direct/AI public-discovery evidence before using source/parser internals to reconcile that same surface. Once that surface's black-box evidence is frozen, its post-hoc source/parser lane may start immediately while unrelated feature/FCS discovery continues in parallel. Source/internal findings must never be fed back into an acting persona lane as prior knowledge.

Parallelize at minimum when applicable:

- independent read-only `drlink` help/`?`/show/status/version/diagnostic/test-explain probes;
- FCS workflow audits that depend only on already-captured discovery and do not mutate runtime state;
- active-document/example/terminology scans;
- catalog, parser, hidden/alias, destructive-metadata, and role-surface enumeration after black-box evidence is frozen;
- independent deterministic isolated test files/suites, including long-running MCP/TLS/configuration/recovery suites;
- evidence classification and ledger construction that write to separate lane files.

Serialize only when technically required by:

- the per-surface black-box-before-source evidence dependency;
- a true test prerequisite;
- a shared temporary path, port, fixture, database, lock, or other state that the isolated tests themselves do not safely namespace;
- one interactive TTY/session that cannot be used concurrently without corrupting evidence;
- final aggregation of counters/evidence.

A blocked or slow lane does not pause other lanes. Tool/safety rejection in one lane must be recorded there while equivalent or independent lanes continue.

Each parallel lane writes separate evidence first; merge only after the lane completes so concurrent writers cannot corrupt the finding ledger.

Required execution evidence:

~~~text
PARALLEL_EXECUTION=MAXIMUM_SAFE
PARALLEL_LANES_STARTED=
MAX_SIMULTANEOUS_ACTIVE_LANES=
SERIAL_IDLE_WITH_RUNNABLE_WORK=NO
AVOIDABLE_SERIAL_WAIT_COUNT=0
~~~

`PARALLEL_LANES_STARTED` counts **named logical audit lanes**, not shell processes, tool calls, retries, or evidence-write operations. Maintain:

~~~text
ledger/execution-lanes.tsv
  LANE_ID  KIND  START_UTC  END_UTC  RESULT  PREREQUISITE  EVIDENCE
~~~

Each logical Direct persona, retained AI/MCP lane, runtime-read lane, document scan, post-hoc catalog/parser audit, and isolated deterministic suite may count once when it is independently scheduled. A retry of the same lane does not increment the lane count.

Derive `PARALLEL_LANES_STARTED` and `MAX_SIMULTANEOUS_ACTIVE_LANES` from this ledger/timeline. Do not estimate them from memory or tool-call history. Record an avoidable serial wait only when an eligible named lane remained runnable and intentionally unscheduled while another lane was awaited.

A run that intentionally leaves independent runnable checks idle while waiting on another check is execution-incomplete and must not claim terminal PASS until those checks are exhausted.

~~~text
AUDIT_PROFILE=CLI_FEATURE_SCENARIO_RECONCILIATION
AUDIT_SEMANTICS=FEATURE_CLI_RETAINED_AI_MCP_WORKFLOW
FIRST_ACTION=EXECUTE
USER_ROLE_EXECUTION=REQUIRED
PRIMARY_PERSONA_EXECUTOR=OWNER_SELECTED_RUNTIME
PRIMARY_PERSONA_EXECUTOR=OWNER_SELECTED_RUNTIME
SCRIPTED_USER_SCENARIO_EXECUTION=FORBIDDEN
AUTOMATED_HARNESS_ROLE=SUPPLEMENTAL_ONLY
DIRECT_USER_FEATURE_COVERAGE_REQUIRED=100%
RETAINED_AI_MCP_FEATURE_COVERAGE_REQUIRED=100%_OF_PERMISSION_IDENTITY_AND_MCP_KEYS
DIRECT_USER_FCS_COVERAGE_REQUIRED=100%_OF_SELECTED_13_OR_15
RETAINED_AI_MCP_FCS_COVERAGE_REQUIRED=FCS-003_007_AND_008_IN_FCS_FULL
CANONICAL_REPO=datarelay-labs/datarelay-link
CANONICAL_PATH=docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md
PUBLIC_DRLINK_ONLY_FOR_USER_SCENARIOS=YES
BLACK_BOX_FIRST=YES
POST_HOC_HIDDEN_SURFACE_ENUMERATION=YES
RUNTIME_MUTATION_DURING_AUDIT=NO
DESTRUCTIVE_COMMAND_EXECUTION=NO
PRODUCT_SOURCE_EDITS_DURING_AUDIT=NO
INTERMEDIATE_GITHUB_ISSUE_UPDATE=NO
FINAL_GITHUB_ISSUE_UPDATE=YES
PARALLELIZE_INDEPENDENT_CHECKS=MAXIMUM_SAFE
SERIAL_IDLE_WITH_RUNNABLE_WORK=FORBIDDEN
RETAIN_EVIDENCE=YES
FULL_USER_E2E_SUBSTITUTE=NO
ENVIRONMENT_PROVISIONING=NO
HOST_INVENTORY_DISCOVERY=NO
INSTALL_OR_UPGRADE_DURING_AUDIT=NO
~~~

## 2. What this test proves

FULL_USER_E2E asks whether representative users can complete real journeys with real traffic and real state changes.

This reconciliation asks whether **every supported product capability has one coherent, current, discoverable public CLI lifecycle and a complete operator workflow** without changing assigned runtime product state.

It must find defects such as:

- feature exists but no usable CLI exists;
- CLI exists but no current product feature justifies it;
- two public commands claim the same operation;
- hidden/legacy compatibility grammar remains parser/backend reachable;
- correct command exists but help/menu/completion cannot discover it;
- installer/diagnostics/update/error output recommends obsolete syntax;
- create/configure syntax exists but inspect/test/delete/recovery is not coherently discoverable;
- Server and Agent use conflicting nouns or lifecycle ownership;
- state/status/version surfaces contradict one another;
- destructive subvariants have missing or unsafe confirmation/risk contracts;
- a workflow requires memorized syntax, hidden selectors, or backend knowledge.

The target question is:

> **Does every supported Data Relay Link capability map to one current, discoverable, non-duplicated public CLI lifecycle that an operator can follow from discovery through recovery without relying on legacy or hidden grammar?**

This audit proves **workflow-contract coherence**. Live mutation behavior belongs to FULL_USER_E2E or dedicated isolated regression tests.

## 3. Authority and conflict rule

Use the authority order in `DOCUMENTATION_INDEX.md`.

Primary inputs:

1. `PRODUCT_MASTER.md` — supported product model and lifecycle.
2. `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md` — canonical CLI/AI behavior.
3. `CLI_REFERENCE.md` — canonical direct grammar.
4. `Data Relay Link CLI Information Architecture.md` — current menu/UX.
5. active operator docs, installer/help text, generated guidance, diagnostics/update/recovery text.
6. current already-available Server/Agent runtime discovery and behavior, when assigned and reachable.

Runtime existence does not make a command canonical.
A hidden parser path is not acceptable merely because it works.
A stale document cannot override the current product authority.
For unreleased/greenfield v2.4, do not invent compatibility requirements.

## 4. Onboarding — active repository

On `dev-drlink`, resolve the active worktree from:

~~~text
/home/aella/datarelay-link-current
~~~

Before audit execution:

1. read `AGENTS.md`;
2. read `.engineering/project.yaml`;
3. resolve the active worktree and record repository/branch/HEAD for documentation/source correlation;
4. read this document from the active worktree;
5. identify only the Server/Agent runtime surfaces that are already assigned and available for this audit;
6. do not discover, provision, install, upgrade, or repurpose additional hosts;
7. do not inspect or wait for CI unless the user separately requested release/CI work.

## 5. Audit context

Record:

~~~text
RUN_ID=
START_UTC=
REPOSITORY=
BRANCH=
TEST_CONTRACT_HEAD=
TEST_CONTRACT_FILE_SHA256=
TEST_CONTRACT_DIRTY=YES|NO
REPO_HEAD=
PRODUCT_SOURCE_HEAD=
WORKTREE=
WORKTREE_CLEAN=
ACTIVE_WORK_PACKET=
AUDIT_RUN_LOCK=ACQUIRED|BLOCKED_CONCURRENT_AUDIT
SERVER_RUNTIME=AVAILABLE|UNAVAILABLE
SERVER_HOST=<assigned existing host or N/A>
SERVER_PRODUCT_VERSION=<if available>
SERVER_SOURCE_HEAD=<if available>
SERVER_RUNTIME_MATCH=EXACT|STALE|UNAVAILABLE
AGENT_RUNTIME=AVAILABLE|UNAVAILABLE
AGENT_HOST=<assigned existing host or N/A>
AGENT_PRODUCT_VERSION=<if available>
AGENT_SOURCE_HEAD=<if available>
AGENT_RUNTIME_MATCH=EXACT|STALE|UNAVAILABLE
RUNTIME_COVERAGE_COMPLETE=YES|NO
~~~

`TEST_CONTRACT_HEAD` identifies the repository commit containing the audit contract. `TEST_CONTRACT_FILE_SHA256` identifies the exact contract bytes that were actually executed. `TEST_CONTRACT_DIRTY` records whether those bytes differ from the committed file at `TEST_CONTRACT_HEAD`. `PRODUCT_SOURCE_HEAD` identifies the product candidate being reconciled. Installed Server/Agent heads are independent observations.

A direct-only audit may execute a dirty contract with its exact SHA256 recorded; it does not claim release-gate PASS. A **release-gate PASS requires `TEST_CONTRACT_DIRTY=NO`** so the contract itself is committed and reproducible.

A stale installed runtime is **correlation-only evidence**. Do not classify behavior seen only on a stale runtime as a current-candidate product defect. Record `STALE_RUNTIME_CORRELATION_ONLY`, then verify the candidate surface through exact-HEAD public CLI/source/package evidence and continue all independent lanes.

Neither FCS profile installs a different candidate merely to repair a mismatch. When the audit is later consumed as a release gate, the enclosing release workflow must provide exact candidate Server and Agent runtime coverage before a clean release-gate PASS can be claimed.

If an applicable Server or Agent runtime is unavailable, mark only runtime-dependent checks `BLOCKED_RUNTIME_UNAVAILABLE` and continue the feature/CLI/AI/document/operator-workflow reconciliation that remains executable. A normal audit may finish with incomplete runtime coverage; a release-gate PASS requires `RUNTIME_COVERAGE_COMPLETE=YES` and exact Server/Agent runtime match.

Create:

~~~text
e2e-reports/cli-feature-scenario-reconciliation-<UTC-RUN-ID>/
~~~

Use mode 0700, secret-bearing files 0600, and a unique audit run identifier. Do not use the audit identifier to create product resources.

## 6. Runtime non-destructive gate

Runtime observation is supporting evidence, not an environment-preparation task.

For each already-assigned runtime used by this audit:

1. identify role/availability without discovering or repurposing hosts;
2. when the current connection is already authorized for read-only privilege elevation, use that existing read-only path (for example `sudo -n drlink system version`) to identify role/product/source truth before declaring the runtime unavailable; an unprivileged permission error alone does not prove runtime absence;
3. privilege elevation in this rule is read-only identity/discovery only — do not obtain new credentials, change permissions, or alter product/host state;
4. execute only read-only discovery/status/help/test-explain operations whose non-mutating contract is known;
5. do not execute mutation-bearing commands merely to prove existence, rejection, confirmation, or cleanup;
6. do not create audit-prefixed product resources;
7. do not alter shared product state to obtain cleaner evidence;
8. when non-destructive behavior is uncertain, inspect help/catalog/parser/source/tests instead of running the command.

Runtime health warnings, stale installed HEAD, disconnected Agent state, pending transactions, or unrelated pre-existing resources do **not** stop the reconciliation and do not authorize repair/recovery.

If another test owns a runtime, continue source/document/read-only checks and mark only conflicting runtime observations `NOT_RUN_SHARED_STATE`.

### 6.1 Tooling isolation — TTY and GitHub

Remote-execution tooling is not product behavior.

For TTY-dependent UX such as persistent REPL, menu navigation, guided wizard prompts, Tab completion, and interactive confirmation:

1. prefer a connector-native or otherwise explicitly authorized interactive terminal/PTY surface;
2. do not repeatedly attempt shell-level PTY emulation when the execution tool or safety layer rejects it;
3. record `BLOCKED_TOOLING_TTY` for only the affected persona lane when no valid TTY surface is available;
4. continue all independent Direct, retained AI/MCP, read-only, source/catalog, documentation, and isolated PTY-regression lanes;
5. deterministic PTY regression tests are supporting evidence only and do not replace actual-user TTY evidence.

A TTY tooling block is not a product defect. However, a mandatory TTY/user-flow lane that remains unexecuted prevents a clean exhaustive PASS.

For final GitHub Work Packet reporting:

- use the GitHub connector's general Issue write path (`update_issue`) for the active `[AI Work]` Issue rather than relying on PR-conversation comment APIs;
- the only writable final-report region is bounded by the canonical markers `<!-- CLI_FEATURE_SCENARIO_FINAL_START -->` and `<!-- CLI_FEATURE_SCENARIO_FINAL_END -->`;
- while still holding the current audit run lock, read the latest Issue body immediately before replacement, replace only that bounded region, then read it back and verify the expected RUN_ID / contract hash / HEAD / result are present;
- never append a second same-run final section and never overwrite unrelated Issue-body changes observed in the fresh pre-write read;
- if the connector cannot safely preserve concurrent outside-section edits, record `GITHUB_REPORT_STATUS=BLOCKED_TOOLING` rather than retrying with a stale full-body snapshot;
- a GitHub connector failure does not rewrite the product/audit result; record it separately as `GITHUB_REPORT_STATUS=BLOCKED_TOOLING` and preserve the frozen local evidence for retry;
- do not claim the audit workflow fully offboarded until the required final Issue sync is either verified PASS or explicitly recorded as a reporting-tool blocker.

~~~text
TTY_TOOLING_STATUS=PASS|BLOCKED_TOOLING_TTY|NOT_APPLICABLE
TTY_PERSONA_COVERAGE=PASS|PARTIAL|NOT_APPLICABLE
GITHUB_REPORT_STATUS=PASS|BLOCKED_TOOLING
GITHUB_REPORT_READBACK=PASS|FAIL|NOT_RUN
~~~

## 7. Build the feature inventory first

Do **not** start from the command list.

Inventory at minimum for the selected scope (AI Identity, MCP TLS/OAuth, Permission Objects/Groups and AI Access only in FCS_FULL; direct-only covers all other user-controllable features):

~~~text
Server identity / public settings / deployment mode
Enrollment: Zero-Touch / Manual / Bulk
Managed Host lifecycle / grouping / inspection
Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group
Remote Service / Fixed TCP
Remote Access
Internet Access
MCP Server Settings / AI credential lifecycle / AI Access / AI Access Log
MCP public TLS / certificate lifecycle / OAuth approval-denial
ConfigurationBundle
Revision / audit / diff / rollback
Backup / validate / restore
Diagnostics / support bundle
Product update / Relay Engine check-update
Agent pause / resume / restart / autostart / synchronize
Version / release / provenance reporting
Uninstall / reinstall where applicable
~~~

For **FCS_FULL release-gate** reconciliation, the inventory must include these stable feature keys at least once, all with `SUPPORTED=YES`. `FCS_CLI_ONLY` excludes `PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, and `MCP_TLS_OAUTH` *for its test coverage only*, without changing the v2.4.0 product scope:

~~~text
SERVER_IDENTITY_SETTINGS
ENROLLMENT
MANAGED_HOST
NETWORK_OBJECTS
SERVICE_OBJECTS
PERMISSION_OBJECTS
REMOTE_SERVICE_FIXED_TCP
REMOTE_ACCESS
INTERNET_ACCESS
AI_IDENTITY_ACCESS
MCP_TLS_OAUTH
CONFIGURATION_BUNDLE
REVISION_ROLLBACK
BACKUP_RESTORE
DIAGNOSTICS_SUPPORT
PRODUCT_ENGINE_UPDATE
AGENT_LIFECYCLE
VERSION_PROVENANCE
UNINSTALL_REINSTALL
~~~

Additional supported features may add more rows, but they do not replace any required key.

For every feature create a row:

~~~text
FEATURE_ID=
FEATURE_KEY=
FEATURE=
PRODUCT_AUTHORITY=
SUPPORTED=YES|NO
EXPECTED_ROLE=SERVER|AGENT|BOTH|INSTALLER
EXPECTED_LIFECYCLE=
CANONICAL_CLI=
MENU_PATH=
INSTALLER_OR_GENERATED_PATH=
EXPECTED_SCENARIO=
DIRECT_USER_GOAL=
DIRECT_USER_RESULT=
RETAINED_AI_MCP_USER_GOAL=
RETAINED_AI_MCP_DESCRIPTION=
RETAINED_AI_MCP_RESULT=
~~~

`BOTH` means the capability is available on separate Server-only and Agent-only hosts; it never means one combined-role host.

Expected **operator workflow contract** normally covers:

~~~text
DISCOVER
CREATE_OR_CONFIGURE_SYNTAX
SHOW_OR_INSPECT
TEST_OR_EXPLAIN
EDIT_OR_ENABLE_DISABLE_SYNTAX
REFERENCES_OR_DEPENDENCIES
DELETE_RESET_REVOKE_SYNTAX
RECOVER_GUIDANCE
~~~

State-changing stages are verified through discoverability, grammar, role ownership, confirmation/risk metadata, dependency semantics, failure guidance, and isolated tests. They are not executed on assigned runtime state.

A feature is not complete merely because one mutation command exists. It is also incomplete when the Direct public workflow is coherent but the same operator goal cannot be supported through AI assistance using only user-visible product information.

## 8. Build the runtime CLI inventory independently

Capture on Server and Agent:

~~~text
drlink help
drlink ?
drlink show ?
drlink set ?
drlink unset ?
drlink test ?
drlink system ?
drlink help commands
drlink help workflows
~~~

Also capture:

- command-specific `?` and help;
- REPL Tab completion;
- guided menu trees;
- installer completion output;
- generated enrollment lifecycle instructions;
- diagnostics recommendations;
- update recommendations;
- role/privilege error recovery text.

Every discovered runtime/public command or variant gets:

~~~text
CLI_PATH=
ROLE=
DISCOVERED_BY=
DOCUMENTED=YES|NO
PRODUCT_FEATURE=
RUNTIME_ONLY=YES|NO
DUPLICATE_OF=
LEGACY_OR_COMPATIBILITY=YES|NO
RUNTIME_OBSERVABLE=YES|NO
MUTATION_PATH_AUDIT=DISCOVERY_ONLY|READ_ONLY_EXECUTED|ISOLATED_TEST_EVIDENCE
SCENARIO_ID=
EVIDENCE=
~~~

## 9. Black-box first, source enumeration second — per surface

Preserve Direct-user public discovery results for each feature/command family before inspecting source/parser internals for that same surface. For retained AI/MCP surfaces, preserve their actual evidence independently. This is an information-isolation rule, not a whole-audit synchronization barrier.

As soon as one surface's black-box evidence is frozen, its post-hoc enumeration may run concurrently with black-box discovery of other surfaces.

Then perform post-hoc catalog/parser enumeration for:

- public aliases;
- root-bypass aliases;
- hidden command entries;
- hard-coded legacy top-level handlers;
- executable obsolete resources;
- parser paths absent from catalog;
- catalog paths absent from public discovery;
- active documentation examples using retired grammar.

Source inspection is reconciliation evidence only; never use it to make a user scenario pass.

Record:

~~~text
PUBLIC_COMMAND_ENTRY_COUNT=
PUBLIC_ALIAS_PATH_COUNT=
ROOT_BYPASS_ALIAS_COUNT=
HIDDEN_COMMAND_ENTRY_COUNT=
HIDDEN_EXECUTABLE_PATH_COUNT=
PARSER_ONLY_PATH_COUNT=
DOC_ONLY_PATH_COUNT=
~~~

For unreleased greenfield v2.4:

~~~text
LEGACY_COMPATIBILITY_PATH_COUNT=0
ROOT_BYPASS_ALIAS_COUNT=0
HIDDEN_EXECUTABLE_OBSOLETE_PATH_COUNT=0
~~~

unless an explicit current product decision says otherwise.

## 10. Feature ↔ CLI/AI ↔ Operator Workflow ledger

For every feature reconcile Direct public CLI against the workflow contract. Retained AI/MCP support is evaluated only for `PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, and `MCP_TLS_OAUTH`; ordinary CLI rows use reason-coded N/A and have no external adviser goal or guidance. `Scenario` here means an operator workflow contract, not a live mutation sequence.

| Feature | Canonical CLI | Runtime/read-only evidence | Direct user discovery | Retained AI/MCP support | Operator workflow audit | Result |
|---|---|---|---|---|---|---|
| Internet Access rule | set/show/test/unset internet-access | read-only runtime + source/tests | help/?/menu | natural-language goal → canonical CLI guidance from visible output | discover create syntax → show → explain → discover edit/reset/recovery | PASS/FAIL |

Allowed dispositions:

~~~text
FEATURE_WITH_CANONICAL_CLI
FEATURE_INSTALLER_ONLY_JUSTIFIED
FEATURE_NO_CLI_GAP
CLI_RUNTIME_ONLY
CLI_WITHOUT_PRODUCT_FEATURE
CLI_DUPLICATE_PATH
CLI_LEGACY_OR_COMPATIBILITY_PATH
DISCOVERY_GAP
SCENARIO_BLOCKED
SCENARIO_DEAD_END
AI_FEATURE_SUPPORT_GAP
AI_SCENARIO_SUPPORT_GAP
AI_NONCANONICAL_GUIDANCE
AI_HIDDEN_OR_INTERNAL_SYNTAX_LEAK
AI_ROLE_OR_CONTEXT_DRIFT
TERMINOLOGY_DRIFT
PROCEDURE_DRIFT
STRUCTURE_DRIFT
STATE_SEMANTICS_DRIFT
CONFIRMATION_METADATA_DRIFT
ERROR_EXIT_STATUS_DRIFT
DOC_EXAMPLE_NONCANONICAL
ROLE_SURFACE_DRIFT
EMPTY_STATE_SILENCE
NEXT_ACTION_STALE
CLEANUP_RESIDUE
DOC_RUNTIME_MISMATCH
~~~

No row may be left without a disposition.

## 11. Terminology consistency

Search Product Master, CLI, menu, installer, diagnostics, errors, and runtime output for conflicting names.

Explicitly check:

~~~text
Managed Host      vs Client / Endpoint
DRLink Agent       vs Client
Remote Service     vs generic Service / Published Service
Network Object     vs generic Object
Service Object     vs Service Profile / Preset as public resource
Permission Object  vs legacy capability/profile nouns
AI Identity (authenticated resource) vs AI Principal (retired noun); MCP Server Settings (guided configuration menu) vs authentication resource
Remote Access      vs legacy ACL
Internet Access    vs Egress / Controlled Egress
plane-specific policy modes (Remote BLACKLIST/WHITELIST; Internet/AI WHITELIST-only) vs ordered first-match ALLOW/DENY
Data Relay Link    vs user-facing FRP product identity
~~~

Flag obsolete nouns, ambiguous selectors, two names for one current object, one name for different objects, and backend/internal names exposed to operators.

## 12. Procedure consistency

For each major capability prove that the operator can discover and understand this workflow contract:

~~~text
DISCOVER
→ CREATE / CONFIGURE SYNTAX
→ SHOW / INSPECT
→ TEST / EXPLAIN
→ EDIT / ENABLE / DISABLE SYNTAX
→ REFERENCE / DEPENDENCY FAILURE GUIDANCE
→ DELETE / RESET / REVOKE SYNTAX
→ RECOVER GUIDANCE
~~~

Read-only stages may be exercised on an assigned runtime. State-changing stages are **not executed there**; validate them through help/`?`/menu/completion, catalog/parser/source reconciliation, active documentation, and deterministic isolated tests.

A workflow is a dead end when the next required step is undiscoverable, output points to legacy/internal syntax, or a later lifecycle stage requires information earlier public surfaces never expose.

Also flag:

- create/configure syntax exists but no usable selector for show/delete is exposed;
- delete/revoke syntax requires an ID list/show does not expose;
- recovery exists only in source/internal tooling;
- “reconfigure” is shown without an exact supported public action;
- a state-changing step can be understood only by actually running it on live product state.

## 13. Structure consistency

Canonical direct roots:

~~~text
show
set
unset
test
system
menu
help
exit
~~~

Look for extra root verbs, duplicate action/resource orderings, asymmetric set/unset, Server settings at unrelated roots, or Server-only nouns on Agent.

Server menu:

~~~text
Managed Hosts
Network Objects
Service Objects
Remote Access
Internet Access
AI Access
System
Help
Exit
~~~

Agent menu:

~~~text
Remote Services
Agent
Configuration
System
Help
Exit
~~~

Direct CLI and menu may differ in presentation, never in product model.

## 14. Discoverability

Compare root help, `?`, action `?`, command `?`, `help commands`, workflows, Tab, menu, errors, installer output, and generated output.

Flag when:

- System help advertises a command missing from `system ?`;
- lifecycle variants hide behind a generic placeholder;
- canonical command works only if memorized;
- stale command is recommended by installer/update/doctor;
- menu exposes a capability direct CLI cannot discover;
- direct CLI exposes unsupported legacy behavior.

## 15. Symmetry and variants

Where meaningful compare:

~~~text
show
set
unset
test
~~~

For policy families also cover:

~~~text
mode
enforcement enabled|disabled
rules
policy reset
test/explain
~~~

Credential/certificate behavior-changing subcommands are separate inventory entries. Family-level parsing alone is not coverage.

## 16. Role and privilege

Run representative **read-only** Server-only commands on Agent and Agent-only commands on Server when assigned surfaces are available.

Expected: correct role, no traceback, no mutation.

Run selected read-only commands without required privilege where safe.

Expected: privilege/readability error is identified as such, canonical next action is given, and user-visible ERROR returns non-zero.

For mutation-bearing wrong-role or privilege cases, inspect parser/catalog/error contracts and isolated tests instead of executing them on assigned runtime state.

Wrong-role, unknown-command, or RC=0 for a privilege ERROR is a defect.

## 17. Empty state / success state

Every major empty list must visibly say none/zero configured.

RC=0 with no output is a defect unless silence is explicitly defined.

For read-only runtime commands, verify success/failure exit status directly.

For mutation commands, verify success/cancel/failure messaging and exit-status contracts through catalog/parser/source and deterministic isolated tests. Do not create or delete live state merely to observe those messages.

Required contract:

- mutation success says what changed;
- cancellation says no change;
- failure is non-zero;
- `ERROR` + RC=0 is a defect.

## 18. Status / version / provenance consistency

Compare:

~~~text
show status
system status
system info where applicable
system diagnostics
system version
menu banner
installer completion output
support-bundle public metadata where safe
~~~

Flag contradictions such as healthy current DB vs missing legacy registry, healthy vs unavailable without explanation, plain release version vs development `-dev+g<sha>`, or incompatible Bundle SHA semantics.

Formatting may differ. Meaning must not contradict.

## 19. Safety / destructive confirmation

Inventory every operation that can delete/reset state, widen access, cause DENY ALL/outage, remove credentials/keys/certificates, restore/rollback, uninstall, or release reservations.

For every destructive subvariant record:

~~~text
COMMAND=
INTENDED_EFFECT=
CATALOG_DESTRUCTIVE=
CATALOG_RISK=
CATALOG_CONFIRMATION=
DOCUMENTED_TTY_YES_CONTRACT=
DOCUMENTED_TTY_NO_CONTRACT=
DOCUMENTED_NON_TTY_CONTRACT=
ISOLATED_TEST_COVERAGE=
EXIT_STATUS_CONTRACT=
~~~

Do not trust parent-command metadata for a destructive child variant. Enumerate every user-visible leaf/subvariant exposed by help/menu/completion (for example `system certificate issue|import|renew|status|preflight`) and require effect-appropriate destructive/risk/confirmation metadata for each leaf. A parent-only catalog entry is insufficient when child variants have materially different effects.

**Do not execute destructive variants on assigned runtime during this audit, including "answer No" probes.** Audit confirmation behavior from catalog/parser/source plus deterministic isolated test coverage.

Required contract:

- confirmation behavior must match the **specific leaf operation's** canonical product contract and catalog metadata;
- `y_n` means explicit y/N confirmation with default No; stdin confirmation may be accepted when the canonical product contract permits it;
- `conditional_y_n` means confirmation is required only when the calculated effect meets the documented security/risk condition, and the no-confirm path must be justified by the same effect calculation;
- an operation documented as **interactive-only** must fail closed when no TTY is present; piped stdin, hidden environment variables, or undocumented flags must not bypass that restriction;
- `confirmation=none` on a behavior-changing leaf is valid only when the canonical product contract intentionally treats the explicit command invocation as sufficient approval and the risk/effect metadata truthfully describes that behavior;
- default No / cancel applies no change whenever a confirmation prompt is part of the contract;
- no mutation before any required confirmation;
- automation-safe exit status.

Do **not** invent a universal TTY-only rule for all destructive commands. For example, current canonical documentation explicitly makes `unset mcp-server purge` and `unset managed-host-group` interactive-only, while other y/N safety flows may accept documented stdin confirmation.

Missing isolated regression coverage for a security-sensitive/destructive contract may itself be a finding.

## 20. Mandatory Direct and retained AI/MCP operator workflow audit scenarios

These FCS entries are **workflow-reconciliation scenarios**, not live state-changing E2E scenarios.

Every applicable FCS in **FCS_FULL** has a Direct persona-led receipt. Retained AI/MCP evidence applies only to FCS-003/007/008; ordinary CLI rows carry `NOT_APPLICABLE_WITH_REASON: <reason>` and no adviser mirror. **FCS_CLI_ONLY** executes its 13 direct workflows once each, without AI/MCP lanes; FCS-007/008 remain explicit exclusions:

~~~text
FCS-xxx-DIRECT = operator pursues the scenario through public drlink discovery
FCS-003/007/008 retained AI/MCP = FCS_FULL only: retain actual Permission, AI Identity/Access, MCP TLS/OAuth behavior and evidence as applicable
~~~

For FCS-003/007/008, the retained AI/MCP evidence must cover the applicable non-mutating Permission, AI Access, identity, TLS, and OAuth behavior and authorization boundaries. Mutation-bearing operations remain read-only in this audit. Other FCS rows are Direct-only.

## FCS-001 — First Server discovery
Read-only help/menu/status/version → discover Server settings → verify next actions and feature reachability.

## FCS-002 — Enrollment / Managed Host
Discover Zero-Touch / Manual / Bulk syntax and semantics → verify list/show selectors and Managed Host inspection → audit revoke/remove syntax, confirmation, references, and recovery guidance. Do not issue/revoke enrollment.

## FCS-003 — Objects / Groups
Discover Network/Service Object/Group create/edit syntax → list/show → group/reference model → protected delete/dependency contract → recovery guidance. FCS_FULL also covers AI-specific Permission Objects/Groups. FCS_CLI_ONLY excludes only that AI-only subset. Do not create/delete Objects or Groups.

## FCS-004 — Agent Remote Service
Discover Agent surface → create/edit/disable/delete syntax → inspect existing read-only state if available → verify duplicate/dependency/endpoint semantics through docs/source/tests. Do not mutate Remote Services.

## FCS-005 — Remote Access
Discover dependencies → mode/rule grammar → show → read-only test/explain → discover enforcement/edit/reset syntax → verify dependency/recovery contract. Do not modify policy.

## FCS-006 — Internet Access
Same non-destructive workflow audit plus object/protocol validity, WHITELIST-only deny-by-default semantics, BLACKLIST rejection, disabled=DENY ALL, and absence of ordered-rule semantics. Do not modify policy.

## FCS-007 — MCP Server Settings / Credential / Permission / AI Access (FCS_FULL only; FCS_CLI_ONLY=EXCLUDED_AI_MCP)
Discover identity/credential lifecycle → Permission/AI Access grammar → read-only show/test/log → inspect rejection/recovery contracts from parser/tests. Do not create/rotate/revoke credentials or identities.

## FCS-008 — MCP TLS / Certificate / OAuth (FCS_FULL only; FCS_CLI_ONLY=EXCLUDED_AI_MCP)
Read-only TLS/certificate status/preflight discovery → OAuth approve/deny grammar → recovery guidance → purge/renew/import/issue risk and confirmation from source/tests. Do not mutate certificate/OAuth state.

## FCS-009 — ConfigurationBundle
Discover export/test/diff/apply grammar → run only non-mutating validation/diff when safe → audit apply/NO CHANGE/stale/invalid/fail-closed behavior through isolated tests. Do not apply a changing bundle.

## FCS-010 — Revision / Audit / Rollback
Read-only revision/audit/show/diff → discover rollback syntax/confirmation → verify rollback safety through isolated tests. Do not create a mutation or rollback.

## FCS-011 — Backup / Restore
Discover backup/validate/restore grammar → read-only readiness/preflight where safe → audit restore confirmation/fail-closed contract through source/tests. Do not create backups or restore state solely for this audit.

## FCS-012 — Agent lifecycle
Discover pause/resume/restart/synchronize/autostart grammar and ownership → inspect status/info/diagnostics/version → verify transitions through isolated tests. Do not change Agent lifecycle state.

## FCS-013 — Update / recovery guidance
Verify Product update and Relay Engine check/update are distinct and discoverable; every recommendation uses canonical grammar. Do not perform state/network-changing update checks.

## FCS-014 — Cross-surface consistency
Server/Agent/menu/help/status/diagnostics/version describe one current model using read-only evidence.

## FCS-015 — Legacy / alias negative reconciliation
Find retired guesses from docs/catalog/source and prove they are absent from every public discovery form and rejected by parser/isolated tests with canonical guidance. Negative reconciliation includes root invocation, action/resource invocation, command-specific `?`, nested help, Tab/completion, menu aliases, and error-recovery suggestions. A legacy mutation that rejects but whose `...?` help path still returns success is a `HELP_ONLY_LEGACY_PATH` defect. **Do not execute source-enumerated legacy mutation paths on assigned runtime state.**

## 21. Active documentation / generated-output scan

Installer content is inspected as a public guidance surface only. Do not execute a fresh install merely to obtain installer completion text; use current source/help/generated text or already-retained output from the assigned runtime when available.

Scan at minimum:

~~~text
README*
INSTALLATION.md
UPGRADE.md
REMOTE_ACCESS.md
AI_ACCESS_MCP.md
TROUBLESHOOTING.md
DEPLOYMENT_MODES.md
CLI_REFERENCE.md
CLI Master
installer completion output
Agent recovery text
doctor/diagnostics remediation
update recommendations
enrollment output
~~~

Classify examples as `CANONICAL_PUBLIC`, `INSTALLER_ONLY_JUSTIFIED`, `INTERNAL_EXPLICITLY_LABELLED`, `NONCANONICAL_ACTIVE_EXAMPLE`, or `HISTORICAL_IGNORE`.

Scan active guidance for executable retired syntax and retired public nouns, including installer/bootstrap completion text and error/recovery output. Any guidance that tells a user to run obsolete forms such as retired root commands, wrong restore/update grammar, or superseded object nouns is a blocking guidance/terminology finding.

Isolated regression suites count as current evidence only when their setup and asserted public grammar are current. A suite that still uses retired nouns/commands (for example an obsolete AI identity noun) is `STALE_REGRESSION_GRAMMAR`; its PASS/FAIL may help locate drift but cannot satisfy current-candidate coverage until the test itself is migrated and rerun.

## 22. Evidence layout

~~~text
<EVIDENCE_ROOT>/
  run.env
  candidate-server.txt
  candidate-agent.txt
  discovery/
  ledger/
    feature-ledger.tsv
    cli-ledger.tsv
    feature-cli-scenario.tsv
    fcs-results.tsv
    findings.tsv
    ai-feature-parity.tsv
    ai-fcs-parity.tsv
    hidden-alias-enumeration.tsv
    docs-example-ledger.tsv
    execution-lanes.tsv
  personas/
    direct-*.txt
    retained-ai-mcp-*.txt
  scenarios/FCS-*.txt
  findings/P0-*.txt
  findings/P1-*.txt
  findings/P2-*.txt
  findings/P3-*.txt
  cleanup/                 # audit-owned temp/process cleanup only; no product-resource cleanup expected
  summary.txt
~~~

### 22.1 Ledger schemas

At minimum:

~~~text
ledger/feature-ledger.tsv
  FEATURE_ID  FEATURE_KEY  FEATURE  PRODUCT_AUTHORITY  SUPPORTED  EXPECTED_ROLE  EXPECTED_LIFECYCLE  CANONICAL_CLI  MENU_PATH  INSTALLER_OR_GENERATED_PATH  EXPECTED_SCENARIO  DIRECT_USER_GOAL  DIRECT_USER_RESULT  RETAINED_AI_MCP_USER_GOAL  RETAINED_AI_MCP_DESCRIPTION  RETAINED_AI_MCP_RESULT

ledger/cli-ledger.tsv
  CLI_PATH  ROLE  DISCOVERED_BY  DOCUMENTED  PRODUCT_FEATURE  RUNTIME_ONLY  DUPLICATE_OF  LEGACY_OR_COMPATIBILITY  RUNTIME_OBSERVABLE  MUTATION_PATH_AUDIT  SCENARIO_ID  EVIDENCE

ledger/feature-cli-scenario.tsv
  FEATURE_ID  FEATURE  CANONICAL_CLI  EXPECTED_SCENARIO  DIRECT_RESULT  RETAINED_AI_MCP_RESULT

ledger/ai-feature-parity.tsv
  FEATURE_ID  FEATURE  RETAINED_AI_MCP_RESULT  EVIDENCE

ledger/ai-fcs-parity.tsv
  FCS_ID  AI_MCP_LANE  RESULT  EVIDENCE

ledger/hidden-alias-enumeration.tsv
  METRIC  COUNT  EVIDENCE

Required metrics:
  PUBLIC_COMMAND_ENTRY_COUNT
  PUBLIC_ALIAS_PATH_COUNT
  ROOT_BYPASS_ALIAS_COUNT
  HIDDEN_COMMAND_ENTRY_COUNT
  HIDDEN_EXECUTABLE_PATH_COUNT
  LEGACY_COMPATIBILITY_PATH_COUNT
  PARSER_ONLY_PATH_COUNT
  DOC_ONLY_PATH_COUNT
  DUPLICATE_PUBLIC_PATH_COUNT

ledger/docs-example-ledger.tsv
  PATH  CLASSIFICATION  RESULT  EVIDENCE

Required canonical `PATH` keys:

  README.md
  README.ko.md
  docs/INSTALLATION.md
  docs/UPGRADE.md
  docs/REMOTE_ACCESS.md
  docs/AI_ACCESS_MCP.md
  docs/TROUBLESHOOTING.md
  docs/DEPLOYMENT_MODES.md
  docs/CLI_REFERENCE.md
  docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md
  generated:installer-completion
  generated:agent-recovery
  generated:doctor-diagnostics-remediation
  generated:update-recommendations
  generated:enrollment-output

ledger/execution-lanes.tsv
  LANE_ID  KIND  START_UTC  END_UTC  RESULT  PREREQUISITE  EVIDENCE
~~~

`docs-example-ledger.tsv` must contain every applicable active-document/generated-output surface in section 21 exactly once; AI/MCP-exclusive documents are mandatory only for FCS_FULL. Do not treat a grep transcript alone as a completed documentation ledger.

### 22.1.1 Retained AI/MCP evidence (FCS_FULL only)

Keep `ledger/fcs-results.tsv` and `ledger/feature-ledger.tsv` as authoritative. Retained AI/MCP evidence is required for `PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, `MCP_TLS_OAUTH`, and FCS-003/007/008. Those rows must include evidence and a real applicable result; an absent or blocked lane is not PASS. Ordinary CLI features and FCS rows must use `NOT_APPLICABLE_WITH_REASON` with a specific explanation. `FCS_CLI_ONLY` records 13 Direct results plus two `EXCLUDED_AI_MCP` rows and does not fabricate AI threads. Do not use the retired external-adviser paired-ledger protocol for ordinary CLI coverage.

### 22.2 Canonical evidence authority and summary consistency

The final summary and GitHub report must be **derived from machine-readable ledgers**, not manually re-counted from memory or prose files.

Canonical run ledgers:

~~~text
ledger/fcs-results.tsv
  FCS_ID  APPLICABLE  DIRECT_RESULT  RETAINED_AI_MCP_RESULT  FINAL_RESULT  BLOCK_REASON  EVIDENCE

ledger/findings.tsv
  FINDING_ID  SEVERITY  USER_BLOCKING  STATUS  CLASSIFICATION  SURFACE  EVIDENCE
~~~

Rules:

1. every FCS-001..FCS-015 appears exactly once in `fcs-results.tsv`;
2. in FCS_FULL, Direct results are explicit for all 15 rows and retained AI/MCP PASS with evidence is explicit for FCS-003/007/008; all other AI/MCP fields are reason-coded N/A. In FCS_CLI_ONLY, 13 Direct results and two EXCLUDED_AI_MCP entries are explicit;
3. every P0/P1/P2/P3 finding file has exactly one corresponding `findings.tsv` row;
4. no summary counter is entered independently of these ledgers;
5. before final reporting, recompute FCS PASS/FAIL/BLOCKED and finding severity/open counts from the ledgers;
6. compare recomputed counts with `summary.txt`, release JSON when present, and the GitHub report payload;
7. any mismatch is `REPORT_CONSISTENCY_FAIL` and invalidates the final report until corrected from the retained evidence;
8. do not "fix" a mismatch by editing evidence to match the report. The ledgers/evidence are authoritative; regenerate the report from them.

A late manual spot-check cannot retroactively convert a wrapper/script-driven FCS into actual-user evidence. If the primary persona lane was contaminated by auditor/source knowledge or scripted command replay, mark that lane invalid and rerun it from a fresh persona context. If contamination is run-wide or cannot be isolated, start a new RUN_ID.

~~~text
EVIDENCE_LEDGER_SCHEMA=PASS|FAIL
SUMMARY_DERIVED_FROM_LEDGER=YES|NO
REPORT_CONSISTENCY=PASS|FAIL
EVIDENCE_SUMMARY_MISMATCH_COUNT=
AUDITOR_KNOWLEDGE_LEAK_COUNT=
PRIMARY_USER_EVIDENCE_MODE=PERSONA_LED_PUBLIC_UX
~~~

Never retain raw Zero-Touch credentials, Enrollment Codes when secret, OAuth codes/tokens, bearer tokens, client secrets, private keys, or protected backup contents.

Redact before durable evidence.

## 23. Severity

- **P0** — destructive/security/data-loss/credential risk; release blocker.
- **P1** — feature/CLI orphan, scenario dead end, runtime-only obsolete behavior, major release-contract failure; release blocker.
- **P2** — material terminology/discoverability/procedure/structure/status/recovery inconsistency.
- **P3** — polish only.

A user-blocking P2 blocks this gate.

## 24. Required counters

~~~text
CLI_FEATURE_SCENARIO_RECONCILIATION=PASS|FAIL  # FCS_FULL only; FCS_CLI_ONLY reports FCS_CLI_ONLY=PASS|FAIL|PARTIAL
FEATURE_INVENTORY_TOTAL=
FEATURE_NO_CLI_GAPS=
FEATURE_WITHOUT_DISCOVERABLE_CLI_COUNT=
CLI_WITHOUT_PRODUCT_FEATURE_COUNT=
RUNTIME_ONLY_CLI_COUNT=
DUPLICATE_PUBLIC_PATH_COUNT=
PUBLIC_ALIAS_PATH_COUNT=
LEGACY_COMPATIBILITY_PATH_COUNT=
ROOT_BYPASS_ALIAS_COUNT=
HIDDEN_EXECUTABLE_PATH_COUNT=
PARSER_ONLY_PATH_COUNT=
DOC_ONLY_PATH_COUNT=
DISCOVERY_GAP_COUNT=
SCENARIO_BLOCKED_COUNT=
SCENARIO_DEAD_END_COUNT=
DIRECT_USER_FEATURE_COVERAGE=
RETAINED_AI_MCP_FEATURE_COVERAGE=
DIRECT_USER_FCS_COVERAGE=
RETAINED_AI_MCP_FCS_COVERAGE=
FEATURES_WITHOUT_RETAINED_AI_MCP_EVIDENCE_COUNT=
FCS_WITHOUT_RETAINED_AI_MCP_EVIDENCE_COUNT=
AI_NONCANONICAL_GUIDANCE_COUNT=
AI_HIDDEN_INTERNAL_SYNTAX_LEAK_COUNT=
AI_ROLE_CONTEXT_DRIFT_COUNT=
SCRIPTED_USER_SCENARIO_EXECUTION_COUNT=
AUTOMATED_HARNESS_USER_SUBSTITUTION_COUNT=
TERMINOLOGY_DRIFT_COUNT=
PROCEDURE_DRIFT_COUNT=
STRUCTURE_DRIFT_COUNT=
STATE_SEMANTICS_DRIFT_COUNT=
CONFIRMATION_METADATA_DRIFT_COUNT=
DESTRUCTIVE_CONFIRMATION_GAP_COUNT=
DESTRUCTIVE_CHILD_VARIANT_METADATA_GAP_COUNT=
ERROR_WITH_ZERO_RC_COUNT=
EMPTY_STATE_SILENCE_COUNT=
NEXT_ACTION_STALE_COUNT=
ACTIVE_GUIDANCE_NONCANONICAL_COUNT=
HELP_ONLY_LEGACY_PATH_COUNT=
PUBLIC_NOUN_DRIFT_COUNT=
STALE_REGRESSION_GRAMMAR_COUNT=
ACTIVE_INSTALLER_LEGACY_TERM_COUNT=
DOC_EXAMPLE_NONCANONICAL_COUNT=
ROLE_SURFACE_DRIFT_COUNT=
STATUS_DOC_RUNTIME_MISMATCH_COUNT=
CLEANUP_RESIDUE_COUNT=            # audit-owned temp/process residue only
RUNTIME_MUTATION_ATTEMPT_COUNT=
PARALLEL_LANES_STARTED=
MAX_SIMULTANEOUS_ACTIVE_LANES=
SERIAL_IDLE_WITH_RUNNABLE_WORK=YES|NO
AVOIDABLE_SERIAL_WAIT_COUNT=
EVIDENCE_SUMMARY_MISMATCH_COUNT=
AUDITOR_KNOWLEDGE_LEAK_COUNT=
TOOLING_BLOCKER_COUNT=
TTY_TOOLING_BLOCK_COUNT=
UNRESOLVED_P0=
UNRESOLVED_P1=
UNRESOLVED_USER_BLOCKING_P2=
~~~

When this audit is explicitly being consumed by a separate release-qualification workflow, that workflow may additionally write the machine-readable exact-HEAD record below. A normal reconciliation trigger does not install/freeze a candidate merely to satisfy this record:

~~~text
e2e-reports/release-qualification/cli-feature-scenario.json
~~~

Minimum JSON contract:

~~~json
{
  "schema_version": 1,
  "gate": "CLI_FEATURE_SCENARIO_RECONCILIATION",
  "final_status": "PASS",
  "test_contract_file_sha256": "<64-char SHA256>",
  "test_contract_dirty": false,
  "single_run_coordination": "PASS",
  "repo_head": "<40-char exact HEAD>",
  "end_head": "<same HEAD>",
  "head_unchanged": true,
  "cleanup_status": "PASS",
  "feature_inventory_total": 19,
  "counters": {
    "feature_no_cli_gaps": 0,
    "feature_without_discoverable_cli_count": 0,
    "cli_without_product_feature_count": 0,
    "runtime_only_cli_count": 0,
    "duplicate_public_path_count": 0,
    "public_alias_path_count": 0,
    "legacy_compatibility_path_count": 0,
    "root_bypass_alias_count": 0,
    "hidden_executable_path_count": 0,
    "parser_only_path_count": 0,
    "doc_only_path_count": 0,
    "discovery_gap_count": 0,
    "installer_guidance_mismatch_count": 0,
    "terminology_drift_count": 0,
    "procedure_drift_count": 0,
    "structure_drift_count": 0,
    "state_semantics_drift_count": 0,
    "confirmation_metadata_drift_count": 0,
    "destructive_confirmation_gap_count": 0,
    "destructive_child_variant_metadata_gap_count": 0,
    "error_with_zero_rc_count": 0,
    "empty_state_silence_count": 0,
    "next_action_stale_count": 0,
    "active_guidance_noncanonical_count": 0,
    "help_only_legacy_path_count": 0,
    "public_noun_drift_count": 0,
    "stale_regression_grammar_count": 0,
    "active_installer_legacy_term_count": 0,
    "doc_example_noncanonical_count": 0,
    "role_surface_drift_count": 0,
    "status_doc_runtime_mismatch_count": 0,
    "scenario_blocked_count": 0,
    "scenario_dead_end_count": 0,
    "features_without_retained_ai_mcp_evidence_count": 0,
    "fcs_without_retained_ai_mcp_evidence_count": 0,
    "ai_noncanonical_guidance_count": 0,
    "ai_hidden_internal_syntax_leak_count": 0,
    "ai_role_context_drift_count": 0,
    "scripted_user_scenario_execution_count": 0,
    "automated_harness_user_substitution_count": 0,
    "cleanup_residue_count": 0,
    "runtime_mutation_attempt_count": 0,
    "avoidable_serial_wait_count": 0,
    "evidence_summary_mismatch_count": 0,
    "auditor_knowledge_leak_count": 0,
    "tooling_blocker_count": 0,
    "tty_tooling_block_count": 0
  },
  "product_source_head": "<40-char product source HEAD>",
  "server_source_head": "<same product source HEAD>",
  "agent_source_head": "<same product source HEAD>",
  "server_runtime_match": "EXACT",
  "agent_runtime_match": "EXACT",
  "runtime_coverage_complete": true,
  "evidence_ledger_schema": "PASS",
  "summary_derived_from_ledger": true,
  "report_consistency": "PASS",
  "primary_user_evidence_mode": "PERSONA_LED_PUBLIC_UX",
  "tty_tooling_status": "PASS",
  "tty_persona_coverage": "PASS",
  "github_report_status": "PASS",
  "github_report_readback": "PASS",
  "fcs_counts": {"total": 15, "pass": 15, "fail": 0, "blocked": 0},
  "finding_counts": {"total": 0, "open": 0, "p0": 0, "p1": 0, "p2": 0, "p3": 0, "user_blocking_open": 0},
  "user_role_execution": "PASS",
  "scripted_user_scenario_execution": false,
  "automated_harness_role": "SUPPLEMENTAL_ONLY",
  "direct_user_feature_coverage": 100,
  "retained_ai_mcp_feature_coverage": 100,
  "direct_user_fcs_coverage": 100,
  "retained_ai_mcp_fcs_coverage": 100,
  "parallel_execution": "MAXIMUM_SAFE",
  "parallel_lanes_started": 1,
  "max_simultaneous_active_lanes": 1,
  "serial_idle_with_runnable_work": false,
  "evidence_root": "<retained evidence directory>"
}
~~~

`scripts/check-pre-release-exhaustive-gates.py --gate cli-feature-scenario`
must validate this record against the current Git HEAD before release qualification can proceed.

For unreleased greenfield v2.4, every applicable gap/drift/legacy/duplicate/dead-end/cleanup counter must be zero for PASS.

### Scope-specific result and blocker separation

- FCS_CLI_ONLY: 13/13 in-scope Direct scenarios qualify only the **Direct CLI workflow audit**, FCS-007 and FCS-008 are EXCLUDED_AI_MCP. Do not demand AI adviser threads, AI-related feature completeness, ChatGPT OAuth, certificate issuance or full candidate release evidence to begin or finish Direct checks. A verified in-scope flaw yields FCS_CLI_ONLY=FAIL while independently runnable checks continue; test execution may still be complete.
- FCS_FULL: all 15 FCS and full Direct/AI paired real-user evidence remain mandatory. MCP is part of the **v2.4.0 product** and its missing actual behavior can fail the full release gate.
- Neither the one-time final GitHub report/readback nor a release-gate clean tree is a start permission. Distinguish AUDIT_EXECUTABLE_SCOPE_COMPLETE from FCS_PRODUCT_PASS and RELEASE_GATE_PASS; do not turn a reporting-tool error into a product bug or a global test execution blocker.

## 25. PASS / FAIL

PASS requires (selected profile only; full release PASS additionally requires all 15 FCS and the retained AI/MCP evidence of FCS-003, FCS-007 and FCS-008):

1. every supported feature has one actionable justified public CLI lifecycle;
2. every runtime/public command maps to a current feature;
3. no unjustified duplicate mutation path;
4. no compatibility/root-bypass/obsolete hidden executable grammar;
5. every required lifecycle variant is publicly discoverable;
6. no terminology/procedure/structure contradiction affecting user understanding;
7. no operator workflow dead end;
8. destructive variants have coherent fail-closed confirmation/risk contracts with isolated regression evidence;
9. ERROR exit statuses are automation-safe;
10. empty states are explicit;
11. status/version/provenance is coherent;
12. active docs/generated guidance are canonical;
13. `RUNTIME_MUTATION_ATTEMPT_COUNT=0`;
14. In `FCS_FULL`, Direct Feature/FCS coverage = 100%, and retained AI/MCP feature/FCS coverage is 100% of the applicable inventory (`PERMISSION_OBJECTS`, `AI_IDENTITY_ACCESS`, `MCP_TLS_OAUTH`, FCS-003/007/008); other rows require reason-coded N/A. In `FCS_CLI_ONLY`, Direct coverage = 13/13 applicable and 2/15 `EXCLUDED_AI_MCP`;
15. In `FCS_FULL` only: `FEATURES_WITHOUT_RETAINED_AI_MCP_EVIDENCE_COUNT=0`, `FCS_WITHOUT_RETAINED_AI_MCP_EVIDENCE_COUNT=0`, and all AI guidance drift/leak counters are zero. For `FCS_CLI_ONLY` these counters are `EXCLUDED_BY_SCOPE`, not zero/PASS;
16. `USER_ROLE_EXECUTION=PASS`, `SCRIPTED_USER_SCENARIO_EXECUTION_COUNT=0`, and `AUTOMATED_HARNESS_USER_SUBSTITUTION_COUNT=0`;
17. audit-owned temporary process/file residue is zero;
18. `PARALLEL_EXECUTION=MAXIMUM_SAFE`, `SERIAL_IDLE_WITH_RUNNABLE_WORK=NO`, and `AVOIDABLE_SERIAL_WAIT_COUNT=0`;
19. `EVIDENCE_LEDGER_SCHEMA=PASS`, `SUMMARY_DERIVED_FROM_LEDGER=YES`, `REPORT_CONSISTENCY=PASS`, and `EVIDENCE_SUMMARY_MISMATCH_COUNT=0`;
20. `AUDITOR_KNOWLEDGE_LEAK_COUNT=0` and `PRIMARY_USER_EVIDENCE_MODE=PERSONA_LED_PUBLIC_UX`;
21. active guidance, help-only legacy paths, public noun drift, stale regression grammar, active installer legacy terms, and destructive child metadata gap counters are zero;
22. unresolved P0/P1/user-blocking P2 = 0;
23. no unresolved actionable usability/product-improvement finding remains **in the selected test profile**. A P2/P3 observation may remain only when explicitly dispositioned as non-actionable within that scope; out-of-scope AI/MCP is never treated as unsupported v2.4.0 product behavior.

Anything else is FAIL or explicitly BLOCKED.

For a **full, release-gate PASS only**, additionally require `TEST_CONTRACT_DIRTY=NO`, `AUDIT_RUN_LOCK=ACQUIRED` / single-run coordination PASS, exact Server and Agent candidate runtime coverage, `TTY_PERSONA_COVERAGE=PASS`, `TOOLING_BLOCKER_COUNT=0`, `GITHUB_REPORT_STATUS=PASS`, and `GITHUB_REPORT_READBACK=PASS`. A normal audit may finish honestly with dirty-contract/runtime/tooling incompleteness, but it must not be promoted to release-gate PASS.

A workflow is not `BLOCKED` merely because this audit refuses to execute its mutation. Mutation is intentionally out of scope; judge that workflow step from discoverability/contract/test evidence.

## 26. Failure continuation

When finding a defect:

- preserve exact evidence;
- classify it;
- continue independent scenarios;
- do not patch product code during the active run;
- do not allow one failure to hide unrelated defects.

Stop only when continuing creates unacceptable safety/security/environment risk.

## 27. Offboarding — mandatory

Offboarding must remain non-destructive to product state.

Because this audit must not create product resources, there is no product-resource cleanup phase.

Before completion:

1. verify `RUNTIME_MUTATION_ATTEMPT_COUNT=0`;
2. terminate only audit-owned transient CLI/PTY helper processes;
3. remove only audit-owned temporary local files not retained as evidence;
4. verify no audit-owned test listener/service/pid remains; keep only the current run coordination lock until final reporting completes;
5. preserve the evidence directory;
6. do **not** delete/reset/revoke/release/rollback/restore any pre-existing product state;
7. after the section 28 GitHub write/readback attempt is PASS or explicitly recorded `BLOCKED_TOOLING`, release only the current run's coordination lock and verify it is gone.

Capture final read-only state only where useful for correlation.

`CLEANUP_RESIDUE_COUNT` refers only to audit-owned temporary process/file residue. It never authorizes product-resource cleanup.

## 28. GitHub reporting — mandatory, final only

Do not update the active `[AI Work]` Issue while the audit is still executing merely because a finding was discovered.

Keep findings in the current run evidence ledger and continue all independent checks.

After the audit has exhausted every executable non-destructive check, final counters are computed, and evidence is frozen, update the active `[AI Work]` Issue once with the consolidated result.

Include:

~~~text
RUN_ID=
TEST_CONTRACT_HEAD=
TEST_CONTRACT_FILE_SHA256=
TEST_CONTRACT_DIRTY=
AUDIT_RUN_LOCK=
REPO_HEAD=
PRODUCT_SOURCE_HEAD=
INSTALLED_SERVER_HEAD=
SERVER_RUNTIME_MATCH=
INSTALLED_AGENT_HEAD=
AGENT_RUNTIME_MATCH=
RUNTIME_COVERAGE_COMPLETE=
FINAL_STATUS=
REPORT_CONSISTENCY=
FCS_COUNTS=
FINDING_COUNTS=
TTY_PERSONA_COVERAGE=
GITHUB_REPORT_STATUS=
GITHUB_REPORT_READBACK=
EVIDENCE_ROOT=
CLEANUP_STATUS=
RUNTIME_MUTATION_ATTEMPT_COUNT=
RELEASE_BLOCKERS=
COUNTER_SUMMARY=
NEXT_ACTION=
~~~

For each P0/P1/P2 include feature, CLI path/output or source contract, role/host if applicable, inconsistency, user impact, evidence, and remediation boundary.

Never paste secrets.

## 29. Handoff after FAIL

After the audit is exhausted:

1. freeze evidence;
2. update the active Work Packet once with the consolidated reconciliation findings and final counters;
3. read back the GitHub update, record `GITHUB_REPORT_STATUS` / `GITHUB_REPORT_READBACK`, complete section 27 offboarding, and release only this run's coordination lock;
4. create remediation slices P0 → P1 → user-blocking P2 → actionable P3;
5. add durable regression coverage where appropriate and batch-remediate the frozen finding set;
6. after any product/public-surface/contract remediation, start a **brand-new complete reconciliation with a new RUN_ID** and repeat the full Feature inventory plus 100% Direct-user coverage and all applicable retained AI/MCP coverage; ordinary CLI rows remain reason-coded N/A without adviser/mirror evidence; a partial/affected-scenario rerun is targeted regression evidence only and can never close the gate;
7. repeat complete audit → report/readback/offboard → remediation → complete rerun until the latest complete run has zero new/unresolved actionable findings;
8. if release qualification later requires clean exact-candidate installation, that provisioning is performed by the release/FULL_USER_E2E workflow before invoking this audit.

## 30. Relationship to other tests

## CLI_EXHAUSTIVE_AUDIT

This document is the canonical deep **Feature ↔ CLI/AI ↔ Operator Workflow** non-destructive reconciliation contract.

`CLI_EXHAUSTIVE_AUDIT.md` may invoke it for structural/product-surface reconciliation while adding broader CLI UX/adversarial coverage.

## FULL_USER_E2E

FULL_USER_E2E remains separate.

~~~text
CLI_FEATURE_SCENARIO_RECONCILIATION
= non-destructive Feature ↔ CLI/AI ↔ operator-workflow audit
= read-only runtime discovery + source/catalog/parser/docs + isolated deterministic tests

FULL_USER_E2E / release qualification
= live state-changing user journeys
= create/edit/delete/apply/rollback/restore/update/restart/reboot
= real traffic, lifecycle, install/reinstall, platform qualification
~~~

A release workflow may prepare an exact candidate runtime for correlation, but this reconciliation still does not mutate it.

## Product-quality relationship

This reconciliation is one of two product-quality closure tests. Together with a complete `FULL_USER_E2E=PASS` on the same supported product candidate, it means the product has no known in-scope feature/CLI/workflow defect or unresolved actionable usability improvement under these exhaustive contracts.

~~~text
CLI_FEATURE_SCENARIO_RECONCILIATION=PASS
FULL_USER_E2E=PASS
=> PRODUCT_QUALITY_CLOSURE=PASS
=> NO_KNOWN_IN_SCOPE_PRODUCT_DEFECTS=YES
=> NO_FURTHER_PRODUCT_CHANGE_REQUIRED_BY_CURRENT_QUALITY_GATES=YES
~~~

`PRODUCT_QUALITY_CLOSURE=PASS` is **not** `RELEASE_READY=YES`. Actual release qualification, CI, artifacts, provenance, governance, attestation, approvals, tagging, and publication remain governed by `RELEASE_VALIDATION.md` and `RELEASE_CHECKLIST.md`.

## 31. Minimal operator trigger

The human may say simply:

~~~text
GitHub에서 CLI_FEATURE_SCENARIO_RECONCILIATION 문서 찾아서 테스트 진행해
~~~

or:

~~~text
CLI, 기능, 시나리오의 연계성을 테스트 진행
~~~

Resolve `datarelay-labs/datarelay-link/docs/CLI_FEATURE_SCENARIO_RECONCILIATION.md` deterministically, then **read this entire current canonical contract end-to-end before starting any audit action**. Do not begin with an improvised checklist, wrapper, replay script, parser/source scan, unit/integration suite, or CI shortcut. Those may be supporting evidence only after the contract-prescribed persona boundary allows them.

Execution order is fixed:

~~~text
READ THE COMPLETE CURRENT CANONICAL CONTRACT
→ FEATURE INVENTORY
→ DIRECT USER DISCOVERY + RETAINED AI/MCP EVIDENCE (applicable independent lanes)
→ DIRECT + AI OPERATOR WORKFLOW RECONCILIATION (independent FCS persona lanes in parallel)
→ PER-SURFACE POST-HOC HIDDEN/PARSER/DOC ENUMERATION + ISOLATED SUITES (supporting evidence; maximum-safe parallel)
→ COMPLETE ALL INDEPENDENT CHECKS
→ FREEZE EVIDENCE AND COUNTERS
→ ONE FINAL GITHUB ISSUE UPDATE + READBACK
→ OFFBOARD THE RUN AND RELEASE ITS COORDINATION LOCK
→ IF ANY ACTIONABLE FINDING EXISTS: REMEDIATE THE FROZEN FINDING SET WITH THE AUTHORIZED IMPLEMENTER
→ START A BRAND-NEW COMPLETE RECONCILIATION WITH A NEW RUN_ID
→ REPEAT UNTIL THE LATEST COMPLETE RUN HAS ZERO NEW/UNRESOLVED IN-SCOPE DEFECTS AND ZERO ACTIONABLE USABILITY FINDINGS
~~~

Do not turn findings into pauses during an individual audit run. Record them and continue until that run is exhausted. Once the run is reported/read back and offboarded, findings are an immediate remediation trigger for an active release-quality workstream, not a reason to return control to the owner. The current owner-selected implementer implements the fixes, tests them, and starts the next authorized run without waiting for another owner prompt. A subset PASS, targeted regression PASS, CI PASS, or a single audit pass never terminates the closed loop.


For a **standalone CLI reconciliation request**, a clean result **in its selected profile** completes this trigger; FCS_CLI_ONLY never promotes to the full FCS release gate; it does not itself authorize state-changing FULL_USER_E2E. When the current owner intent / active Work Packet is **release-quality closure**, the scheduler must next resolve `docs/FULL_USER_E2E_SCENARIOS.md`, read that entire current contract before any E2E action, and execute its separate closed loop until clean. Only after both required release-quality gates converge on the same exact HEAD may candidate freeze / release qualification begin.

Do not perform product-state mutation, host discovery, installation, upgrade, uninstall, restart, pause/resume, synchronization, rollback/restore, platform qualification, CI waiting, or release-candidate preparation as part of this CLI trigger.

## Pending IE/AP surface reconciliation (owner 2026-12-11)

Planned only: existing Enrollment guided workflow gains optional proxy choice; Agent-only set/show/unset proxy plus status/diagnostics, unchanged update/remote-service grammar; existing Egress engine reused for scoped installation/update without public Internet Access CLI change. Reconcile actual help/catalog/menu/completion, installer and scenario mappings on implementation, not by adding unimplemented commands to the current oracle. See roadmap and Full User E2E planned extension.

## UEI feature-to-surface mapping (target)

Map each actual UEI capability and configuration to existing role-correct CLI/Wizard, Bundle, Discovery, Doctor and Full User/native test evidence. No separate account policy engine or per-call approval workflow. Reconcile generated catalog/schema/examples and bilingual public documentation against the exact candidate; preserve existing mappings and original scenario IDs. New execution semantics are not current installed capability until verified.
