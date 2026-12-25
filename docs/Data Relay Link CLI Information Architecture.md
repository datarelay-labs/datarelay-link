# Data Relay Link — Canonical CLI Information Architecture

> **Document role:** Derived CLI UX / navigation specification
> **Status:** v2.4 active
> **Primary CLI:** `drlink`
> **Authoritative CLI SSOT:** `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) preserves this CLI information architecture. Native Egress/Management/Agent/File/Process/FRP Access runtime work does not add menus, change authorization, or create public tools. First-batch native MCP is already implemented in a development candidate; actual installed acceptance remains pending.

## 1. Authority

This document is derived from the v2.4 CLI Master. If this document, older screenshots, tests, examples, or implementation disagree with the Master, the Master wins.

**Snapshot warning:** older external/project/chat copies with the same or similar title are not authoritative. Pre-v2.4 copies using the retired Clients/Services root model or retired direct-command families must not be used for current behavior.

The previous intermediate model based on `Clients / Objects / Published Services / Service Presets / ordered ALLOW-DENY rulebases / AI Principals` is superseded and is not the v2.4 public CLI contract.

The planned [Rust Native Universal MCP candidate](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30) retains the same MCP Server Settings, AI Identity and AI Access navigation. ChatGPT Web, Claude Web, Claude Code and Codex are the only target clients; use one common connection workflow rather than separate client-specific menu trees. Automation authentication remains separately scoped. This does not change the current CLI grammar or assert installed client support.

## 2. Core mental model

The v2.4 public model is:

```text
Managed Host / DRLink Agent

Network Object
Network Group

Service Object
Service Group

Permission Object
Permission Group

AI Identity

Remote Service

Remote Access      — BLACKLIST / WHITELIST
Internet Access    — WHITELIST only
AI Access          — WHITELIST only
```

Connectivity and authorization are separate:

```text
Managed Host + Service Object
→ Remote Service
→ actual connectivity / endpoint

Access Policy
→ authorization only
```

A Rule never creates a Remote Service.

## 3. CLI contexts

### DRLink Server

The Server manages:

```text
Managed Hosts
Enrollments
Network Objects / Groups
Service Objects / Groups
Remote Access
Internet Access
AI Identities
Permission Objects / Groups
AI Access
AI Access Log
Server ConfigurationBundle
system/revision/audit/backup/restore operations
```

### Agent Host

The Agent Host manages:

```text
Agent lifecycle
Remote Services owned by this Agent
Agent ConfigurationBundle
local diagnostics
```

A Remote Service belongs to the Agent Host that publishes it. It is changed there, or from the Server with `set managed-host <HOST> remote-service ...`: that sends a request, and the Agent applies it.

## 4. Common verbs

```text
show   read-only
set    create / edit / enable / disable
unset  remove / delete / policy reset
test   validate / simulate / explain; never mutate
system system and configuration operations
```

## 5. Canonical Server menu

```text
Data Relay Link — DRLink Server
├── 1. Managed Hosts
│   ├── List Managed Hosts
│   ├── Connect New Host
│   ├── Manage Host
│   ├── Enrollments
│   │   ├── List enrollments
│   │   ├── Create manual enrollment code
│   │   ├── Create enrollment codes in bulk
│   │   ├── Revoke active enrollment
│   │   └── Delete terminal enrollment record
│   ├── Managed Host Groups
│   │   ├── List Managed Host Groups
│   │   ├── Create Managed Host Group
│   │   ├── Show Managed Host Group
│   │   ├── Manage membership
│   │   ├── Edit Managed Host Group
│   │   └── Delete Managed Host Group
│   └── Managed Services
│
├── 2. Network Objects
│   ├── Network Objects
│   ├── Create Network Object
│   ├── Delete Network Object
│   ├── Network Groups
│   ├── Create Network Group
│   └── Delete Network Group
│
├── 3. Service Objects
│   ├── Service Objects
│   ├── Create Service Object
│   ├── Delete Service Object
│   ├── Service Groups
│   ├── Create Service Group
│   └── Delete Service Group
│
├── 4. Remote Access
│   ├── Rules
│   ├── Create Remote Access rule
│   ├── Delete Remote Access rule
│   ├── Enable Enforcement
│   ├── Disable Enforcement (ALLOW ALL)
│   └── Test / Explain
│
├── 5. Internet Access
│   ├── Rules
│   ├── Create Internet Access rule
│   ├── Delete Internet Access rule
│   ├── Enable Enforcement
│   ├── Disable Enforcement (DENY ALL)
│   └── Test / Explain
│
├── 6. AI Access
│   ├── MCP Server Settings
│   ├── AI Identities
│   ├── Connect or manage AI Identity
│   ├── Delete AI Identity
│   ├── Access Rules
│   ├── Create or edit Access Rule
│   ├── Delete Access Rule
│   ├── Permission Objects / Groups
│   │   ├── Permission Objects
│   │   ├── Create Permission Object
│   │   ├── Delete Permission Object
│   │   ├── Permission Groups
│   │   ├── Create Permission Group
│   │   └── Delete Permission Group
│   ├── Enable Enforcement
│   ├── Disable Enforcement (DENY ALL)
│   ├── Access Log
│   └── Test / Explain
│
├── 7. System
│   ├── Status
│   ├── Local execution approval
│   ├── Server Settings
│   │   ├── Show current Server settings
│   │   ├── Remote Service public hostname
│   │   ├── Bootstrap hostname
│   │   ├── Publication domain
│   │   ├── Enable web publishing
│   │   └── Disable web publishing
│   ├── Backup & Restore
│   │   ├── Create backup
│   │   └── Restore backup
│   ├── Updates
│   │   ├── Update Data Relay Link
│   │   ├── Check upstream relay-engine release
│   │   ├── Update Relay Engine (FRP)
│   │   ├── Check return to the earlier version
│   │   └── Return to the earlier version
│   ├── Diagnostics
│   │   ├── Run health checks
│   │   └── Create support bundle
│   ├── Audit Log
│   ├── Configuration
│   │   ├── Test Configuration
│   │   ├── Diff Configuration
│   │   ├── Apply Configuration
│   │   └── Export Configuration
│   ├── Version Information
│   ├── Uninstall Data Relay Link
│   ├── Revisions / Rollback
│   │   ├── List Revisions
│   │   ├── Show Revision
│   │   ├── Compare Revisions
│   │   └── Rollback to Revision
│   └── Certificates
│       ├── Certificate Status
│       ├── Check Prerequisites
│       ├── Issue Certificate
│       ├── Import Certificate
│       ├── Renew Certificate
│       ├── Remote Service Certificate Status
│       ├── Automatic Wildcard Certificate Status
│       ├── Set Up Automatic Wildcard Certificate
│       ├── Check DNS Provider Access
│       ├── Renew Wildcard Certificate Now
│       ├── Remove DNS Provider
│       ├── Issue Remote Service Certificate
│       ├── Renew Remote Service Certificate
│       ├── Import Remote Service Certificate
│       ├── Rollback Remote Service Certificate
│       ├── Withdraw Remote Service Certificate
│       └── Import Remote Service Origin Trust
│
├── 8. Help
└── 9. Exit
```

The root must identify the role as `DRLink Server`.

## 6. Canonical Agent Host menu

```text
Data Relay Link — Agent Host
├── 1. Remote Services
│   ├── List Remote Services
│   ├── Create Remote Service
│   └── Manage Remote Service
│
├── 2. Agent
│   ├── Show Agent
│   ├── Pause
│   ├── Resume
│   ├── Restart
│   ├── Autostart
│   │   ├── Show Autostart
│   │   ├── Enable Autostart
│   │   └── Disable Autostart
│   └── Synchronize Remote Services
│
├── 3. Configuration
│   ├── Test Configuration
│   ├── Diff Configuration
│   ├── Apply Configuration
│   └── Export Configuration
│
├── 4. System
│   ├── Status
│   ├── Connection Information
│   ├── Diagnostics
│   ├── Proxy
│   ├── Set proxy
│   ├── Remove proxy
│   ├── Local execution approval
│   ├── Support Bundle
│   ├── Version Information
│   ├── Updates
│   │   ├── Update Data Relay Link
│   │   └── Update Relay Engine
│   └── Uninstall Data Relay Link
│
├── 5. Help
└── 6. Exit
```

The root and `show status` must identify the role as `Agent Host`.
Diagnostics, support-bundle human output, menus, help, and errors use the same
`Agent Host` label. `show agent` is a required read-only Agent Host command.

### Customer proxy

Server: one optional question in the existing enrollment wizard. Agent Host only: `set proxy <URL>`,
`show proxy`, `unset proxy`, in the existing help, completion and lifecycle paths. A login is asked for
on the Agent Host and never shown. There is no Server-wide proxy menu.

## 7. Canonical terminology

| Term | Meaning |
|---|---|
| Managed Host | Real host managed by DRLink; also selectable as a Network Object where valid |
| DRLink Agent | Software installed on a Managed Host |
| Network Object | IP, CIDR, FQDN, or Managed Host selector |
| Network Group | Flat reusable collection of Network Objects |
| Service Object | TCP, UDP, or Fixed TCP service definition (public Wizard: SSH/HTTP/HTTPS/RDP/Custom TCP/Fixed TCP; UDP not offered in normal Wizard) |
| Service Group | Flat reusable collection of Service Objects |
| Permission Object | Reusable AI permission set |
| Permission Group | Reusable collection of Permission Objects |
| MCP Server Settings | Public endpoint/TLS, local Server execution, diagnostics |
| AI Identity | Authenticated security resource; not a setup menu label |
| Remote Service | Agent-owned connectivity object with a DRLink endpoint |
| Relay Host | Current Agent Host when forwarding to another destination |
| Remote Access | Authorization policy for Remote Services |
| Internet Access | Authorization policy for outbound access |
| AI Access | Authorization policy for verified AI Identities |

The following intermediate public nouns are not canonical v2.4 CLI nouns:

```text
Managed Endpoint
Published Service
Service Preset
AI Principal
ordered first-match rule
explicit per-rule ALLOW/DENY action
```

## 8. Human Guided Create/Edit

For named resources:

```text
set <RESOURCE> <NAME>
```

means:

```text
name absent  → Create Wizard
name exists  → Edit Wizard
```

On an Agent Host, `set remote-service <NAME>` follows the same rule: a new
name creates a Remote Service and an existing name opens its edit Wizard.
The destination must be `this-host` or a registered Network Object / supported
Managed Host name from the synchronized Server catalog. A literal IP or FQDN
must first be registered as a Server-owned Network Object and synchronized to
the Agent; the Agent never creates that object implicitly.

Wizard rules:

- invalid input stays on the current step;
- previous valid draft input is preserved;
- inline-created Objects remain draft until final Apply;
- Review shows the complete desired state;
- Edit Review shows Before / After;
- Cancel produces `No changes were applied.`;
- no inline draft may survive parent-Wizard cancellation.

Guided CLI workflows and ConfigurationBundle converge on the same Change Plan semantics.

## 9. Access Policy UX

Policy semantics are plane-specific:

```text
Remote Access
  Mode: BLACKLIST | WHITELIST
  No Policy: ALLOW
  Enforcement DISABLED: ALLOW ALL

Internet Access
  Mode: WHITELIST only
  No Policy / no match / disabled: DENY

AI Access
  Mode: WHITELIST only
  No Policy / no match / disabled: DENY
  Authentication alone never grants authorization
```

There is no rule ordering and no per-rule ALLOW/DENY action. Unsupported modes on Internet Access or AI Access fail closed.

Deleting the last Rule preserves Policy Mode. Policy Reset is separate:

```text
unset remote-access policy
unset internet-access policy
unset ai-access policy
```

Policy Reset returns Remote Access to `No Policy / No Rules / ALLOW`, but Internet Access and AI Access to `No Policy / No Rules / DENY`.

## 10. Remote Service UX

Remote Service is Agent-local.

```text
show remote-services
show remote-service <NAME>
set remote-service <NAME>
unset remote-service <NAME>
```

One Remote Service uses one Service Object.

Supported:

```text
TCP
Fixed TCP
```

Rejected for Remote Service:

```text
UDP
Service Group
multi-target destination
```

User-facing states:

```text
HEALTHY
DEGRADED
DISABLED
PAUSED
```

`PAUSED` means the Agent runtime was intentionally paused; it is distinct from a degraded service.

A valid but unreachable destination remains configured and becomes `DEGRADED`.

## 11. Fixed TCP UX

Fixed TCP is a Service Object subtype, not a separate policy/resource hierarchy.

```text
set service-object legacy-db type fixed-tcp port 1521
```

When a Remote Service uses it, DRLink allocates an endpoint from the separate Fixed TCP endpoint pool. The operator does not choose the external listen port.

## 12. MCP Server Settings UX

The canonical setup command is `set mcp-server` (MCP Server Settings): Configure MCP Server connectivity and execution. Authentication is managed by `set ai-identity`; authorization is managed by `set ai-access`.

### MCP Server Settings and AI Access workflow

The single normative workflow is [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Managed Hosts owns enrollment; `set mcp-server` owns the unified endpoint, TLS and local execution setup; `set ai-identity` owns verified connection and credential lifecycle; AI Access Rules own Source, Destination, Permission and direct-file paths; UEI extends execution-account selection to qualified Managed Hosts: configure one existing host default locally, reuse AI Access for authorization, and optionally select another explicitly allowed account. The Linux development source implements this local and Rule account interface; installed and exact-candidate qualification remain pending. System owns shared infrastructure and the host-local execution ceiling; reuse existing guided setup, not a separate policy system. After OAuth, guide the operator into one reviewed Access Rule flow; skipping it leaves DENY. Built-in permissions need no custom Objects/Groups. AI Access is fixed WHITELIST. Normal requests describe work, not OS accounts: MCP discovers effective accounts and defaults; AI selects an explicitly granted account only when needed. Preserve existing state, public command compatibility and fail-closed enforcement. Exact-candidate qualification and user E2E remain pending.


```text
set ai-identity <NAME>
```

Interactive AI uses OAuth Authorization Code verification.

Automation / Custom AI uses OAuth Client Credentials verification.

A display name alone is never trusted identity. AI Access authorization is separate from authentication.

## 13. Complete command UX

One resource is one complete command.

Example:

```text
set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled
```

Missing dependencies are not silently created. Use ConfigurationBundle for dependent multi-resource changes.

## 14. ConfigurationBundle UX

Server and Agent contexts are independently atomic.

```text
test configuration <FILE|->
system diff configuration <FILE|->
system apply configuration <FILE|->
system export configuration <FILE>
```

stdin input ends with a line containing only:

```text
:end
```

A single distributed all-or-nothing Bundle spanning Server plus Agents does not exist.

## 15. Help and discovery

`?`, `help`, menus, completion, errors, and documentation must use the canonical nouns above and be role-aware.

Wrong-context operations must explain the correct execution context rather than returning only `Unknown command`.

## 16. Canonical invariants

```text
CLI_DIRECT_GRAMMAR=ACTION_FIRST
SERVER_ROLE_SEPARATION=YES
AGENT_REMOTE_SERVICE_OWNERSHIP=YES
MANAGED_HOST_NETWORK_SELECTOR=YES
FIXED_TCP_SERVICE_SUBTYPE=YES
REMOTE_SERVICE_UDP=NO
POLICY_MODES=BLACKLIST|WHITELIST
RULE_ORDERING=NO
RULE_ACTION_FIELD=NO
REMOTE_NO_POLICY_EFFECTIVE=ALLOW
INTERNET_NO_POLICY_EFFECTIVE=DENY
AI_NO_POLICY_EFFECTIVE=DENY
WIZARD_ATOMICITY=YES
AI_ONE_SHOT_COMPLETE_RESOURCE=YES
BUNDLE_ATOMICITY=CURRENT_CLI_CONTEXT
```

## 17. Testing contract

Regression tests must protect:

- role-aware Server/Agent roots;
- canonical nouns and help/menu discovery: `mcp-server` / `MCP Server Settings`, `ai-identity`, and `ai-access` must agree with the CLI Master. No obsolete setup terms in current docs or discovery, no duplicate guided TLS/identity paths, and retired commands must point to the canonical workflow. Preserve authentication and authorization behavior.
- Guided Create/Edit and Cancel atomicity;
- plane-specific policy semantics: Remote BLACKLIST/WHITELIST; Internet/AI WHITELIST-only;
- policy disable/enable/reset;
- Managed Host Internet source and destination validation;
- Agent-local Remote Service ownership;
- Relay Host and DEGRADED behavior;
- Fixed TCP separate endpoint pool;
- UDP Remote Service rejection;
- AI Identity verification/binding;
- Server and Agent ConfigurationBundle parity;
- runtime activation rollback and truthful rollback-failure errors;
- wrong-context guidance;
- absence of legacy public nouns and ordered-rule semantics.
