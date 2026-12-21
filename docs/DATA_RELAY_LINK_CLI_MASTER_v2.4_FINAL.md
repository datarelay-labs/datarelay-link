# Data Relay Link v2.4 — CLI Master

**Status:** Canonical Source of Truth — Final Implementation Freeze
**Scope:** DRLink CLI, Server/Agent roles, Objects/Groups, Access Policy, Remote Service, Relay Host, Fixed TCP, AI Identity and Access, ConfigurationBundle, validation/error/rollback semantics, and end-to-end operator scenarios
**Version line:** v2.4
**Last updated:** 2026-09-18
**Revision:** FINAL — implementation-ready simulation PASS

---


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) changes internal runtime ownership only. No new command, public tool, policy model, endpoint or role is introduced by NRA-1A/2A/2B/4A/3A. Existing CLI and security contracts below remain normative; implementation and qualification are tracked separately.

## 0. Purpose and authority

This document is the single authoritative specification for Data Relay Link (DRLink)'s public CLI behavior.

If another implementation, help text, example, test, or document disagrees with this document, this document defines the intended CLI/UX behavior.

The goals are:

- a small and consistent mental model;
- the same semantics for human Wizard, one-shot CLI CLI, and ConfigurationBundle;
- safe copy/paste workflows;
- no partial configuration on validation failure;
- clear separation between DRLink Server configuration and Agent Host local configuration;
- predictable access-policy behavior;
- stable Remote Service endpoints;
- useful error messages that both humans and AI can act on.

Examples in this document are normative unless explicitly marked as illustrative.

---

# 1. Core mental model

The user should only need to understand the following primary concepts.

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
Internet Access    — WHITELIST only, deny-by-default
AI Access          — WHITELIST only, deny-by-default
```

The main relationships are:

```text
Managed Host + Service Object
→ Remote Service
→ actual connectivity / endpoint

Remote Access
Internet Access
AI Access
→ policy evaluation
→ decides whether an authenticated/identified request is allowed
```

A policy Rule does not create connectivity.

A Remote Service creates or represents connectivity.

---

# 2. CLI execution contexts

DRLink has two configuration contexts.

## 2.1 DRLink Server CLI

The Server CLI manages:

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
Server-side configuration/revision/audit operations
```

The Server may inspect Agent and Remote Service state and request an owning Agent to create, edit or delete a Remote Service; it does not perform Agent lifecycle operations.

---

## 2.2 Agent Host local CLI

The Agent Host CLI manages only the local Agent and Remote Services owned by that Agent Host.

It manages:

```text
Agent status
Agent lifecycle
Remote Services
Agent-local diagnostics
Agent-local ConfigurationBundle
```

Remote Service mutation happens on the Agent Host that owns the Remote Service, including authenticated, typed Server-operator requests.

An Agent operator may assign an optional public service hostname when creating
or editing a Remote Service. The hostname is a fully qualified DNS name owned
by that service; configure DNS and a matching backend certificate yourself.
The Server continues to allocate the public port and relay the TLS stream
without terminating or rewriting it. Apps that set parent-domain cookies or
redirect to a fixed origin may need their own base-URL configuration.

If the Remote Service destination is another host, the current Agent Host acts as the Relay Host.

---

## 2.3 Command notation used in this document

Commands are shown as commands entered inside the DRLink CLI:

```text
drlink> show status
drlink> set remote-access block-partner
```

For shell execution, prefix the same command with `drlink`:

```bash
drlink show status
drlink set remote-access block-partner
```

When AI is asked to generate a command without further context, it should default to the DRLink CLI form and clearly say that the command is intended for the `drlink>` prompt.

---

## 2.4 Planned Agent-local customer proxy (owner decision 2026-12-11)

Future contract, not currently implemented: existing Server Enrollment wizard (Zero-Touch/manual) adds optional customer HTTP CONNECT proxy URL, default none. Initial native downloader uses the selected proxy; preserve the eight-character short entry and default command, only add the explicit downloader proxy option for selected hosts. Authentication is entered locally, not embedded in command/URL. Per-Agent local setting applies to Bootstrap, install/update, management, FRP control and survives restart/synchronize. No Server/OS-wide settings, no other application or local target traffic changes. Add only Agent `set proxy <URL>`, `show proxy`, `unset proxy`; extend status/diagnostics without credentials; existing remote-service and update grammar unchanged. No separate AI/MCP mutation surface in this scope. Reuse existing Controlled Egress engine for installer requests with authenticated expiring install/update grant; OS package manager resolves dependencies. No new proxy engine or package management. See [CLI Reference](CLI_REFERENCE.md), [Zero-Touch](ZERO_TOUCH_REGRESSION_CONTROL.md) and roadmap IE/AP.

# 3. Common command verbs

The common command meanings are fixed.

```text
show
→ read-only
→ never mutates authoritative state

set
→ create
→ edit
→ enable / disable

unset
→ remove / delete / reset when explicitly targeting policy state

test
→ simulate / validate / explain
→ never mutates authoritative state

system
→ system operations, configuration import/export/diff/apply,
  diagnostics, revisions, backup/restore, update, uninstall
```

`show` and `test` must never allocate ports, create Objects, or change runtime state.

---

# 4. Managed Host and DRLink Agent

## 4.1 Managed Host

A Managed Host is a real server, PC, VM, Mac, or other host managed through DRLink.

Examples:

```text
ubuntu-prod
windows-admin
macstudio-lab
branch-gateway
```

A Managed Host is also a Network Object for policy-selection purposes.

Conceptually:

```text
Network Object
├── IP
├── CIDR
├── FQDN
└── Managed Host
```

A Managed Host can be selected directly anywhere that its Network Object form is valid.

`show network-objects` includes registered Managed Hosts as Network Objects with type `Managed Host`.

Example:

```text
NAME           TYPE
office-admin   IP
github         FQDN
ubuntu-prod    Managed Host
```

Managed Host lifecycle remains under Managed Host commands.

Therefore:

```text
set network-object
unset network-object
```

create/delete only ordinary IP/CIDR/FQDN Network Objects.

If a user attempts to delete a Managed Host through `unset network-object`:

```text
ERROR:
Network Object 'ubuntu-prod' is a Managed Host.

Use:
  unset managed-host ubuntu-prod

No changes were applied.
```

Read-only Network Object reference inspection remains valid for Managed Hosts because they may be used by Access Policy selectors.

---

## 4.2 DRLink Agent

The DRLink Agent is the software installed on a Managed Host.

```text
Managed Host
    └── DRLink Agent
```

Server inspection examples:

```text
show managed-hosts
show managed-services
show managed-host ubuntu-prod
show managed-host ubuntu-prod agent
show managed-host ubuntu-prod addresses
show managed-host ubuntu-prod remote-services
```

Managed Services and Remote Service inspection displays a client-ready public connection: SSH command with `<username>`, HTTP/HTTPS URL with the allocated public port or configured public-scheme FQDN, RDP command, or generic host:port. Pending FQDN URLs are proposed and not exposed; statuses remain authoritative. Standard origin-port hints are display-only for legacy unclassified TCP; they must not classify Service Objects or change publication behavior.

Agent lifecycle is local to the Agent Host.

---

# 5. Network Object

A normal user-created Network Object is one of:

```text
IP
CIDR
FQDN
```

Examples:

```text
office-admin
  IP
  203.0.113.10
```

```text
corp-network
  CIDR
  10.10.0.0/16
```

```text
github
  FQDN
  github.com
```

Human creation:

```text
set network-object github
```

Wizard:

```text
Create Network Object
=====================

Type:
1) IP
2) CIDR
3) FQDN

Select: 3

Value:
github.com

Review
------
Name  : github
Type  : FQDN
Value : github.com

1) Apply
2) Edit
3) Cancel
```

one-shot CLI creation:

```text
set network-object github type fqdn value github.com
```

Another example:

```text
set network-object office-admin type ip value 203.0.113.10
```

---

# 6. Network Group

A Network Group is an optional reusable group of Network Objects.

Example:

```text
approved-admins
├── office-admin
├── vpn-admin
└── partner-admin
```

Human creation:

```text
set network-group approved-admins
```

one-shot CLI example:

```text
set network-group approved-admins members office-admin,vpn-admin,partner-admin
```

A Network Group is not required when a single Network Object is sufficient.

A group is a flat collection for CLI purposes.

---

# 7. Internet Access Network selector validation

Internet Access distinguishes source and destination selectors.

Source may use:

```text
IP
CIDR
FQDN
Managed Host
Network Group containing any of the above
```

This allows a Managed Host to express the natural intent:

```text
ubuntu-prod
→ github.com
→ HTTPS
```

without creating a second IP wrapper for the same host.

Destination may use:

```text
IP
CIDR
FQDN
Network Group containing only IP/CIDR/FQDN Network Objects
```

A Managed Host is not valid as an Internet Access destination.

A Network Group selected as an Internet Access destination is rejected if any member is a Managed Host.

Example:

```text
ERROR:
Network Group 'mixed-destinations' contains Managed Host 'ubuntu-prod'.

Managed Hosts are valid Internet Access sources,
but source identity is address-backed because the egress proxy is agentless.
Internet Access is WHITELIST-only. If the observed proxy source cannot be
proven to be the selected Managed Host, the selector does not match and access
is denied. Persisted unsupported BLACKLIST state is denied regardless of matches.
Managed Hosts cannot be used as Internet Access destinations.

No changes were applied.
```

This validation applies before any authoritative state mutation.

---

# 8. Service Object

A Service Object represents a network service.

The supported Service Object types are:

```text
TCP
UDP
Fixed TCP
```

Typical built-in or reusable examples:

```text
ssh
  TCP/22

http
  TCP/80

https
  TCP/443

rdp
  TCP/3389

postgres
  TCP/5432
```

---

## 8.1 TCP / UDP Service Object

Human creation:

```text
set service-object postgres
```

Normal public Wizard (v2.4):

```text
Create Service Object
=====================

Service Object type
-------------------
1) SSH
2) HTTP
3) HTTPS
4) RDP
5) Custom TCP
6) Fixed TCP

Select: 5

Port:
5432

Review
------
Name : postgres
Type : TCP
Port : 5432

1) Apply
2) Edit
3) Cancel
```

Preset mapping:

```text
SSH        → TCP/22
HTTP       → TCP/80
HTTPS      → TCP/443
RDP        → TCP/3389
Custom TCP → TCP/<user port>   (normal Remote Service port pool)
Fixed TCP  → Fixed TCP/<destination port>  (public endpoint port is allocated separately from the Fixed TCP endpoint pool)
```

UDP is not offered in the normal public Service Object Wizard. v2.4 Remote Service
consumers are TCP / Fixed TCP only. UDP remains creatable via explicit AI/one-shot
commands where a non-Remote-Service consumer still needs it.

one-shot CLI:

```text
set service-object postgres type tcp port 5432
```

UDP example (explicit; not Wizard menu):

```text
set service-object dns-udp type udp port 53
```

Feature-specific protocol support is validated at the point where the Service Object is used.

When a Wizard expects a numeric menu choice and the operator pastes text that
clearly resembles a DRLink command, the Wizard must reject the input with guidance
to leave the Wizard (Back/Cancel) and run the command at the `drlink>` prompt.
It must not execute pasted commands inside the Wizard.

### Menu and Wizard navigation contract (U-013)

All guided surfaces — the `drlink` Server and Agent menus, the legacy Agent menu
(`frp-client`), Help, error guidance and every Wizard — use the same keys:

| Key | Meaning |
|---|---|
| `?` | Context help for the **current** menu or Wizard step. The operator stays where they are; no value is consumed and no state changes. |
| `0` | Go back to the previous menu. In a Wizard step or a text prompt, `0` cancels the current entry (`c` / `cancel` also work in Wizards); nothing is applied. |
| top-level menu `0` | There is no previous menu. The CLI says so ("this is the top menu, enter N to exit") and stays; it never exits silently. |
| empty line | Same as cancel in a text prompt; the documented default in a prompt that shows `[default]`. |

Every Wizard step — including the guided steps of `drlink create ...` and the Server and
Agent menus — shows help for that step on `?` ("Current step: <step name>") and stays on
it. A numbered step accepts only the listed numbers and answers anything else with
`ERROR: select 1-N (? for help, 0 to cancel)`; it never falls back to a default
silently. A yes/no step accepts only `y`, `yes`, `n` or `no` (an empty line uses the
default shown in `[ ]`). `0` cancels with `Cancelled. No changes were applied.`.
End of input (Ctrl-D) inside a Wizard says `End of input. Cancelled; no changes were
applied.`; at a menu it says `End of input. Leaving the menu.` once and exits with
status 0.

Error guidance names only keys that exist at that prompt: top menus name the Exit
number, submenus name `0` / previous menu, Wizard steps name `0` / Cancel. Guidance
never says "choose Back/Cancel" at a prompt that has no such item.

The sentence `This command is destructive.` is printed only for commands that
irreversibly remove or replace data (`risk: irreversible`, policy resets and
`system restore`). Every other state-changing command prints an `Impact:` line that
states exactly what it changes (for example a Network Object, an Access setting or a
service restart) and what it does not.

---

# 9. Fixed TCP Service Object

Fixed TCP is a Service Object subtype.

It is not configured as a separate policy model.

A Fixed TCP Service Object defines the destination TCP service port.

Example:

```text
Service Object
Name : legacy-db
Type : Fixed TCP
Port : 1521
```

Human creation:

```text
set service-object legacy-db
```

Wizard:

```text
Create Service Object
=====================

Service Object type
-------------------
1) SSH
2) HTTP
3) HTTPS
4) RDP
5) Custom TCP
6) Fixed TCP

Select: 6

Destination Port:
1521

Review
------
Name     : legacy-db
Type     : Fixed TCP
Protocol : TCP
Port     : 1521

1) Apply
2) Edit
3) Cancel
```

one-shot CLI:

```text
set service-object legacy-db type fixed-tcp port 1521
```

The user never selects the external listen port.

The external endpoint is allocated when a Remote Service uses this Fixed TCP Service Object.

A Remote Service using a Fixed TCP Service Object uses the Fixed TCP managed port pool.

The Fixed TCP pool is separate from the normal Remote Service endpoint-port pool.

Pool ranges are implementation-managed and do not need to be part of normal user configuration.

---

# 10. Service Group

A Service Group is an optional reusable group of Service Objects.

Examples:

```text
web-services
├── http
└── https
```

```text
admin-services
├── ssh
├── https
└── rdp
```

Human creation:

```text
set service-group web-services
```

one-shot CLI:

```text
set service-group web-services members http,https
```

Access Rules may use either a Service Object or a Service Group.

A Remote Service uses one Service Object, not a Service Group.

---

# 11. Permission Object

A Permission Object contains one or more DRLink permissions.

Available permission concepts include:

```text
host-info
process-read
file-read
command-exec
file-write
file-upload
file-download
```

Example:

```text
Permission Object: read-only

Permissions:
  host-info
  process-read
  file-read
```

Another:

```text
Permission Object: operator

Permissions:
  host-info
  process-read
  file-read
  command-exec
  file-write
  file-upload
  file-download
```

Human creation:

```text
set permission-object read-only
```

one-shot CLI:

```text
set permission-object read-only permissions host-info,process-read,file-read
```

---

# 12. Permission Group

A Permission Group is an optional group of Permission Objects.

Human creation:

```text
set permission-group operations
```

one-shot CLI example:

```text
set permission-group operations members read-only,operator
```

AI Access Rules may use either a Permission Object or Permission Group.

### Permission dependency inspection and protected deletion

Inspect `show ai-access` and `show ai-access <RULE>` to identify Rule permission selectors; inspect `show permission-groups` and `show permission-group <GROUP>` to identify Object membership. Permission Object/Group deletion validates references before asking for y/N confirmation. A blocked deletion lists its references and applies no changes.

Review each referencing Rule with `set ai-access <RULE>` to select a replacement Permission Object/Group, or explicitly remove it with `unset ai-access <RULE>`. Review containing group membership with `set permission-group <GROUP>` to remove an Object from the group. Disabling a Rule does not remove its reference. Explain the access impact and follow the required confirmations before changing dependencies; retry `unset permission-object <PERMISSION>` or `unset permission-group <GROUP>` only after every reference has been removed. Use these existing public inspection/edit commands; there is no Permission `references` subcommand.

---

# 13. MCP Server Settings

### MCP Server Settings and AI Access workflow

The single normative workflow is [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Managed Hosts owns enrollment; `set mcp-server` owns the unified endpoint, TLS and local execution setup; `set ai-identity` owns verified connection and credential lifecycle; AI Access Rules own Source, Destination, Permission and direct-file paths; UEI extends execution-account selection to qualified Managed Hosts: configure one existing host default locally, reuse AI Access for authorization, and optionally select another explicitly allowed account. The Linux development source implements this local and Rule account interface; installed and exact-candidate qualification remain pending. System owns shared infrastructure and the host-local execution ceiling; reuse existing guided setup, not a separate policy system. After OAuth, guide the operator into one reviewed Access Rule flow; skipping it leaves DENY. Built-in permissions need no custom Objects/Groups. AI Access is fixed WHITELIST. Normal requests describe work, not OS accounts: MCP discovers effective accounts and defaults; AI selects an explicitly granted account only when needed. Preserve existing state, public command compatibility and fail-closed enforcement. Exact-candidate qualification and user E2E remain pending.


AI Access uses an authenticated AI Identity as its source.

Examples:

```text
claude
chatgpt
custom-ai
```

An AI Identity is bound to a verified authentication identity.

The user does not create trust merely by assigning a display name.

---

## 13.1 MCP Server Settings and AI Identities

On the Server, configure endpoint/TLS and optional local Server execution once:

```text
set mcp-server

MCP Server Settings
1) Configure endpoint, TLS and Server execution
2) Diagnostics
0) Cancel
```

Native Server execution is optional for Managed Host-only AI access. If a This Server Rule needs it, the same local setup is offered inline before Rule creation. Existing profiles offer additive changes or separately reviewed replacement. A native policy test separates configured policy, complete execution grants and actual live operation verification.


The combined setup reuses valid TLS and reviews local execution eligibility after TLS readiness. The operator approves existing eligible accounts, including root only explicitly; preparation of the optional nonprivileged workspace does not grant AI access. The AI Access rule selects the authorized account subset and its default. See the canonical execution-account contract; target multi-account behavior is pending implementation and qualification.

Connect and authenticate each AI independently:

```text
set ai-identity
set ai-identity <NAME>
```

The guided menu is AI Access → Connect or manage AI Identity. Select ChatGPT, Claude, Other remote MCP client, or supported Automation in the current implementation. The approved next MCP onboarding target is ChatGPT Web, Claude Web, Claude Code and Codex; remove obsolete or duplicate client-specific choices at native-server cutover, preserving separately scoped Automation authentication. See the [Universal MCP roadmap](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). Review the actual pending request and complete the verified OAuth exchange. After verification, the optional Access Rule wizard preselects the verified Identity. No permission is granted by authentication.

Interactive AI:

```text
OAuth Authorization Code
→ verification
→ AI Identity binding
→ VERIFIED
```

Automation / Custom AI:

```text
OAuth Client Credentials
→ verification
→ AI Identity binding
→ VERIFIED
```

AI authentication and AI Access policy evaluation are separate steps.

For the v2.4.0 target, MCP Bridge is included. Stable qualification additionally requires real ChatGPT owner/UI validation on a plan/surface that officially supports full MCP at evidence-capture time of the interactive OAuth Authorization Code/consent path, successful tool discovery, one authorized operation, and one expected AI Access denial. SDK or machine-side protocol tests do not replace this user-authentication acceptance gate.

```text
Authentication
→ identify the AI

AI Access
→ decide what that authenticated identity may access
```

An unauthenticated AI request does not become allowed because policy enforcement is disabled.

---

# 14. Access Policy overview

There are three Access Policy areas:

```text
Remote Access
Internet Access
AI Access
```

Policy modes are plane-specific:

```text
Remote Access   BLACKLIST | WHITELIST
Internet Access WHITELIST only
AI Access       WHITELIST only

ENFORCEMENT
├── ENABLED
└── DISABLED
```

Remote Access preserves compatibility with explicit service publication. Internet Access and AI Access are privileged/restricted planes: they remain deny-by-default even when enforcement is disabled, and unsupported/invalid policy modes fail closed.

---

# 15. Initial state

Immediately after installation, before an Access Policy has been configured:

```text
Remote Access   No Policy → ALLOW
Internet Access No Policy → DENY
AI Access       No Policy → DENY (authentication is still required)
```

The CLI must communicate these plane-specific defaults clearly.

Example first screen:

```text
Data Relay Link

Access policies:
  Remote Access   — no policy; Remote Services use compatibility ALLOW
  Internet Access — no policy; DENY ALL
  AI Access       — no policy; DENY ALL after authentication

Policy modes:
  Remote Access   — Blacklist or Whitelist
  Internet Access — Whitelist only
  AI Access       — Whitelist only

Reusable objects:
  Network Objects / Groups
  Service Objects / Groups
  Permission Objects / Groups

Objects can also be created while creating a rule.

Type:
  menu
  help
```

---

# 16. BLACKLIST semantics

In BLACKLIST mode:

```text
Any enabled Rule matches
→ DENY

No enabled Rule matches
→ ALLOW
```

Rules define what to block.

Example:

```text
Remote Access
Mode: BLACKLIST

Rule: block-partner-ssh

Source      : partner-office
Destination : ubuntu-prod
Service     : ssh
Enabled     : YES
```

Effective result:

```text
Match    → DENY
No match → ALLOW
```

---

# 17. WHITELIST semantics

In WHITELIST mode:

```text
Any enabled Rule matches
→ ALLOW

No enabled Rule matches
→ DENY
```

Rules define what to allow.

Example:

```text
Internet Access
Mode: WHITELIST

Rule: github-https

Source      : office-network
Destination : github
Service     : https
Enabled     : YES
```

Effective result:

```text
Match    → ALLOW
No match → DENY
```

Several matching Rules do not create a conflict.

---

# 18. First Rule and Policy Mode

When a human creates the first Remote Access Rule in an unconfigured policy, the Wizard asks for BLACKLIST or WHITELIST. Internet Access and AI Access do not offer BLACKLIST; their first Rule establishes WHITELIST mode.

Example:

```text
set remote-access block-partner
```

```text
Remote Access Policy
====================

No access policy is configured yet.

Choose policy mode:

1) Blacklist
   Allow by default.
   Rules define what to block.

2) Whitelist
   Deny by default.
   Rules define what to allow.

Select:
```

The selected mode is saved with the policy.

---

# 19. one-shot CLI first Rule and Policy Mode

one-shot CLI commands are non-interactive.

If no Policy Mode exists yet, the first Remote Access or Internet Access one-shot Rule must include mode. Internet Access accepts whitelist only; Remote Access accepts blacklist or whitelist. AI Access has no mode parameter and initializes WHITELIST with its first valid Rule.

Example:

```text
set internet-access github-https mode whitelist source office-network destination github service https enabled
```

Example:

```text
set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled
```

Rules:

```text
No existing Policy Mode
→ mode is required for the first Remote/Internet Access one-shot Rule only

Policy Mode already exists
→ mode may be omitted

Existing BLACKLIST + command says mode whitelist
→ reject

Existing WHITELIST + command says mode blacklist
→ reject
```

Example error:

```text
ERROR:
Remote Access is already configured in BLACKLIST mode.

The requested command specifies WHITELIST.

Reset the Remote Access policy before configuring a different mode.

No changes were applied.
```

---

# 20. Rule fields

## 20.1 Remote Access Rule

```text
name
source
destination
service
enabled / disabled
```

Selectors:

```text
source
→ Network Object / Network Group

destination
→ Network Object / Network Group

service
→ Service Object / Service Group
```

Remote Access governs access to Remote Services.

Because Remote Service supports TCP and Fixed TCP only, a Remote Access Rule rejects:

```text
UDP Service Object
Service Group containing any UDP Service Object
```

Example:

```text
ERROR:
Service Group 'mixed-services' contains UDP Service Object 'dns-udp'.

Remote Access supports TCP and Fixed TCP Remote Services only.

No changes were applied.
```

---

## 20.2 Internet Access Rule

```text
name
source
destination
service
enabled / disabled
```

Internet Access source selectors may include Managed Hosts and Groups containing Managed Hosts. A Managed Host source is address-backed: the observed proxy peer IP must match an eligible active address for that Managed Host. Internet Access is WHITELIST-only, so an unprovable source identity does not match and is DENY. NAT-aware deployments should use a proxy-visible IP/CIDR selector when deterministic source policy is required.

Internet Access destination selectors reject a Managed Host and reject any Group containing a Managed Host.

---

## 20.3 AI Access Rule

```text
name
source      → AI Identity
destination → server:self / trusted Managed Host / supported group selector
permission  → Permission Object / Permission Group
execution   → allowed existing accounts + one default (account-bearing operations)
paths       → direct-file scopes
enabled / disabled
```

One reviewed wizard selects the default OS user, additional users and explicit root where appropriate. Read-only has no general shell. The normative workflow, runtime selection and migration are defined in [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract).

---

## 20.4 Optional Rule expiry

Only an enabled WHITELIST allow Rule of Remote Access, Internet Access or AI Access can carry an expiry.
It is an optional property of the existing Rule, set with the one-shot tail field
`expires 24h | expires <RFC3339 with offset> | expires never` and shown in the Wizard review and in
`show ... <RULE>` as the absolute time plus remaining time.

- New Rules are permanent and an edit that omits `expires` preserves the stored value.
- The value is stored in UTC. A relative duration is resolved once at the committed mutation and never on
  preview, replay, restart or restore.
- `expired` and `disabled` are distinct states. Expired Rules are retained; a reviewed later `expires` or
  `never` reactivates an enabled expired Rule. No timer deletes or disables anything.
- Evaluation reads the clock for every new authorization, including a queued AI job before it starts, and
  fails closed on an unreadable value. When the last Rule expires the WHITELIST still denies; Remote Access
  does not fall back to the no-policy ALLOW.
- Expiry is admission-only: connections, sessions and jobs already admitted are not terminated. The Wizard
  review and `help` say so.
- A live Internet Access or Fixed TCP session is re-authorized against the address it is actually connected to.
  Disabling, removing or changing the Rule ends it; a lapsed expiry does not.

# 21. Human Rule Wizard

Example:

```text
set remote-access block-partner-ssh
```

In BLACKLIST mode:

```text
Create Remote Access Rule
=========================

Mode:
  BLACKLIST

This rule blocks matching access.

Source:
partner-office

Destination:
ubuntu-prod

Service:
ssh

Enabled:
1) Yes
2) No

Review
======

Name        : block-partner-ssh
Source      : partner-office
Destination : ubuntu-prod
Service     : ssh
Enabled     : YES

Effect:
  Matching access will be BLOCKED.
  All other access remains ALLOWED.

1) Apply
2) Edit
3) Cancel
```

In WHITELIST mode:

```text
Effect:
  Matching access will be ALLOWED.
  All other access remains DENIED.
```

---

# 22. Inline Object creation in Wizards

A Rule Wizard may create missing Objects without forcing the user to exit the Wizard.

Example Source step:

```text
Source
------

1) office-admin
2) partner-office
3) + Create Network Object
4) + Create Network Group
```

Service step:

```text
Service
-------

1) ssh
2) https
3) postgres
4) + Create Service Object
5) + Create Service Group
```

AI Permission step:

```text
Permission
----------

1) read-only
2) operator
3) + Create Permission Object
4) + Create Permission Group
```

Created draft Objects return the user to the original Rule Wizard.

None of these draft Objects are authoritative until the final Apply succeeds.

---

# 23. Wizard atomicity

A Wizard represents one draft Change Plan.

```text
Wizard
→ Object creation/edit
→ Rule creation/edit
→ Review
→ validation
→ Apply
```

Before Apply, authoritative state is unchanged.

Cancel:

```text
No changes were applied.
```

If a user creates a draft Network Object and then cancels the Rule Wizard, the Network Object must not remain behind.

---

# 24. Create/Edit entry point

For named resources:

```text
set <RESOURCE> <NAME>
```

means:

```text
Name does not exist
→ Create Wizard

Name exists
→ Edit Wizard
```

Example:

```text
set remote-access block-partner-ssh
```

Existing Rule:

```text
Remote Access: block-partner-ssh

1) Change Source
2) Change Destination
3) Change Service
4) Enable / Disable
5) Review
6) Cancel
```

Review must show the delta.

```text
Before
------
Service : ssh

After
-----
Service : admin-services
```

---

# 25. Invalid input behavior

Invalid input does not restart the whole Wizard.

Example:

```text
ERROR: Invalid CIDR '10.10.999.0/24'.

Enter a valid CIDR.
```

The user remains on the same step.

Previous valid draft input is preserved.

No authoritative mutation occurs.

---

# 26. Rule enabled/disabled semantics

Rule-level disabled means:

```text
This Rule is excluded from policy evaluation.
```

It does not disable the entire policy.

Important WHITELIST example:

```text
WHITELIST
Enabled Rules: 1

Disable the last enabled Rule
→ Enabled Rules: 0
→ Effective: DENY ALL
```

Before Apply:

```text
WARNING:
This change leaves the WHITELIST with no enabled rules.

Effective access after Apply:
  DENY ALL
```

BLACKLIST equivalent:

```text
BLACKLIST
Enabled Rules: 0
→ Effective: ALLOW ALL
```

---

# 27. Last Rule deletion

Deleting the last Rule does not delete or reset Policy Mode.

```text
BLACKLIST + 0 Rules
→ Effective ALLOW ALL
```

```text
WHITELIST + 0 Rules
→ Effective DENY ALL
```

Rule deletion and Policy Reset are different operations.

---

# 28. Policy Enforcement disable/enable

Disable policy enforcement:

```text
set remote-access disabled
set internet-access disabled
set ai-access disabled
```

Effect is plane-specific:

```text
Remote Access
  Mode/Rules preserved
  Enforcement DISABLED
  Effective policy → ALLOW ALL

Internet Access / AI Access
  Mode/Rules preserved
  Enforcement DISABLED
  Effective policy → DENY ALL
```

Remote Access disable is an explicit access-broadening operation and requires a strong confirmation because every enabled Remote Service becomes reachable from any network source that can reach its public endpoint.

For Internet Access and AI Access, `disabled` means the plane is shut fail-closed. Re-enabling a WHITELIST with enabled Rules may broaden access and therefore receives normal security-impact confirmation. Authentication remains mandatory for AI Access regardless of enforcement state.

---

# 29. Policy Reset

Policy Reset returns one Access Policy area to its original unconfigured state.

Canonical CLI:

```text
unset remote-access policy
unset internet-access policy
unset ai-access policy
```

Effect:

```text
Mode  → removed
Rules → removed

Remote Access   → No Policy / ALLOW
Internet Access → No Policy / DENY ALL
AI Access       → No Policy / DENY ALL
```

Reset is destructive and requires explicit confirmation. Remote Access reset is additionally access-broadening and the warning must state that every enabled Remote Service becomes reachable from any network source that can reach its public endpoint. Internet Access and AI Access reset fail closed.

AI Access policy reset does not remove AI Identity authentication, but an authenticated identity has no authorized capabilities until an enabled WHITELIST Rule matches.

---

# 30. Policy Mode replacement

Remote Access is not directly converted from BLACKLIST to WHITELIST or vice versa. Internet Access and AI Access support WHITELIST only; BLACKLIST configuration is rejected and any persisted unsupported BLACKLIST state fails closed.

To replace the mode:

```text
1. Export or record the current configuration if needed
2. Reset the Access Policy
3. Create the first Rule in the desired new mode
4. Recreate the required Rules
```

This prevents silent reversal of every existing Rule's meaning.

---

# 31. Remote Service

A Remote Service is configured locally on the Agent Host.

It provides actual connectivity.

```text
Managed Host / Relay Host
+ Destination
+ Service Object
→ Remote Service
→ DRLink endpoint
```

Remote Access policy decides whether requests to that connectivity are allowed.

Creating or deleting an Access Rule does not create or delete the Remote Service.

---

# 32. Agent local Remote Service CLI

Agent local commands:

```text
show remote-services
show remote-service <NAME>

set remote-service <NAME>
unset remote-service <NAME>
```

Human creation:

```text
set remote-service ssh-access
```

Direct-host Wizard:

```text
Create Remote Service
=====================

Destination:
1) This Host (ubuntu-prod)
2) Select another destination

Select: 1

Service:
1) ssh
2) https
3) postgres

Select: 1

Enabled:
1) Yes
2) No

Review
------
Name        : ssh-access
Destination : ubuntu-prod
Relay Host  : -
Service     : ssh
Enabled     : YES

1) Apply
2) Edit
3) Cancel
```

Result:

```text
Remote Service activated.

Name        : ssh-access
Destination : ubuntu-prod
Service     : ssh
Status      : HEALTHY
Endpoint    : drlink.example:6101

Connection:
  ssh -p 6101 user@drlink.example
```

one-shot CLI in Agent context:

```text
set remote-service ssh-access destination this-host service ssh enabled

```

`SERVICE` is a Server-defined TCP or Fixed TCP Service Object. The Server owns endpoint allocation/reservation; the Agent does not choose the public endpoint port.

The Agent Host accepts `this-host` or a registered Network Object / supported Managed Host name as the destination. A literal IP or FQDN must first be registered as a Network Object on the Server, then synchronized to the Agent; the Agent never creates Server-owned objects. A new Remote Service name creates a service; an existing name opens its edit Wizard and Review shows Before / After.

---

## 32.1 Planned HSI-5..9 — CLI-first HTTP/HTTPS publication

This section is a **future contract**, not current command availability. Current installed help and the existing command sections remain authoritative until implementation and Surface Reconciliation on the same candidate. The goal is portless HTTP/HTTPS FQDNs without extra routine setup, while preserving the Remote Service, Object and policy mental model. No new top-level commands or menus. The detailed acceptance journeys are [UX-W01..W18](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7691811041).

### Operator journey and scope

Server: System → Server Settings → Publication Domain, once. System → Certificates → Remote Service scope, once (or renew/import later). Existing MCP/Management certificate intent and bootstrap authority stay separate. No automatic public DNS/firewall changes, no Agent certificate/key copying. A missing prerequisite is a visible readiness issue, not a reason to alter other services.

Agent: Remote Services → Create Remote Service → Destination → Service Object → Enabled → Review → Apply. Server: Managed Hosts → Manage Host → Remote Service, with the same common draft, review and optional edits; Server Apply queues the typed request, owning Agent applies it. Routine paths do not ask for publication mode, FQDN or TLS if defaults are valid. Before/After review includes the proposed scheme, endpoint, TLS mode, public exposure and relevant readiness; Edit chooses only one field, Back preserves the draft, Cancel has no side effects, no-op Apply writes no revision. Server review labels pending allocation as proposed, not assigned. LAN destinations reuse the existing registered Network Object / Managed Host resolution. Preserve the current role and inline Object authority rules; do not silently create a Server-owned object on the Agent.

### Explicit intent and compatibility

Development source checkpoint (2026-12-17): Agent show/detail and edit/cancel discover authenticated Server-created pending FQDN reservations before local synchronization. Display does not update cached state; edit/cancel uses the observed epoch/ID/generation. An unavailable or legacy catalog does not erase retained reservations. Explicit enrollment Web presets preserve application metadata for newly generated Service Objects; existing Port assignments/definitions are unchanged and retained FQDN names cannot revive old Port seeds. Windows source uses the same discovery/review contract; installed Windows qualification and the automatic Web default remain pending.

Additional development workflow: ordinary TCP (including unclassified legacy TCP) can be explicitly reviewed as an unexposed FQDN from the existing Wizard; when the object has no Web application metadata, the operator chooses HTTP or HTTPS for this publication only. No shared object reclassification, port/name inference, automatic activation, or default switch. Cancel leaves the Agent projection untouched. Server `show managed-services` and `show managed-host <HOST> remote-services` retain PENDING_INGRESS and append read-only configuration readiness (disabled, blocked prerequisite, or reviewed intent). A missing or stale exact-generation plan reports review unavailable; a reviewed intent is not live route or application health evidence.

The existing `system certificate remote-service preflight` also reports configured topology and port ownership: Direct control/management listen/public ports, configured service/Fixed TCP range collisions, and Registry/SQL/external-backend conflict classes for 80/443. NO_CONFIGURED_CONFLICT means only that the reviewed inventory has no conflicting configured claim; live listener proof remains NOT_TESTED. Invalid or changed authority yields REVIEW_UNAVAILABLE. Direct shared frontend and automatic FQDN defaults remain unqualified.

The existing persisted Service Object types are tcp/udp/fixed-tcp; HTTP/HTTPS are UI presets, not existing schema types. Source at 93224ea7 seeds random IDs for stock names, without durable preset provenance. A name or port, including tcp/443 or tcp/80, is not proof of web intent. Target: add optional application metadata to ordinary TCP Service Objects (tcp/http/https); fresh HTTP/HTTPS presets persist metadata, Custom TCP defaults tcp. Legacy objects without verified provenance remain unspecified; never rewrite existing publications or infer web intent from name/port. A legacy object used for a new web publication can be explicitly classified in the existing reviewed Service Object or Remote Service advanced field; no extra prompt for new verified presets. Existing object references retain policy type/port semantics. Existing Remote Services keep their effective origin/publication intent unless explicitly edited; changing a referenced object's application metadata cannot silently publish them as web services.

Proposed one-shot additions, scoped to existing command families (no aliases):
~~~text
set server publication-domain remote.isoc.ooo
set server web-relay-pool 18000 18099
unset server web-relay-pool
set service-object web8080 type tcp port 8080 application http
set remote-service portal destination this-host service web8080 enabled
set remote-service portal public-scheme https tls server
set remote-service portal publication fqdn hostname app.example.com
set remote-service portal publication port
set managed-host branch remote-service portal destination this-host service web8080 enabled
show managed-host <HOST> remote-services migration <NAME> [FQDN|auto]
system certificate remote-service status
system certificate remote-service preflight
system certificate remote-service import <CERT> <KEY> [CHAIN]
system certificate remote-service promote <SCOPE> <REVISION> <CANDIDATE-REVISION>
system certificate remote-service discard <SCOPE> <REVISION> <CANDIDATE-REVISION>
system certificate remote-service rollback <SCOPE> <REVISION>
system certificate remote-service revoke <SCOPE> <REVISION>
system certificate remote-service issue <FQDN> [auto-renew]
system certificate remote-service renew <FQDN> <REVISION> [auto-renew]
~~~
A Server operator can check a private Relay pool change before applying it:
`set server web-relay-pool 18000 18099 review` or
`unset server web-relay-pool review`. The review uses the same Registry,
SQLite and retained Port ownership checks as apply. It reports the current
and proposed pools without writing configuration, testing live listeners or
activating ingress. Omit `review` to apply through the existing command;
apply rechecks ownership and can reject a proposal that passed earlier.

Remote Service certificate status now provides the exact staged scope revision, bounded prior-certificate rollback candidate, and manual renewal readiness. Import is the manual renewal/rotation path. With retained Relay ownership, a same-scope import retains one nonselectable successor in the existing secret record; `status` reports both revisions. Reimport never implicitly promotes a queued candidate. Confirmed `promote` requires current and candidate revisions and fresh material validation. It selects material when Relay is verified retired; with an exact active native generation it persists a ten-minute live selection request tied to that generation and boot, not an activation grant. The existing Supervisor stages only an explicitly approved request, waits for every serving owner to consent, then performs the verified journal/lease transaction. `discard` requires both revisions and preserves selected material and renewal policy while withdrawing the request. Rollback uses the observed scope/revision and the one valid retained prior certificate; live rollback requests a fresh revision (never revives the previous signed Plan) and consumes the rollback slot only on selection. Retrying the same current live promotion or rollback returns the original request and does not extend its deadline. Discard or replacement import cannot remove a candidate still needed by a native transition journal; let the existing recovery resolve first. A different import requires discarding a still-current selected candidate first. Expired or changed requests require fresh operator confirmation; check status rather than interpreting request acceptance as successful activation. Revoke is a confirmed local withdrawal, not CA revocation: the scope retains a public tombstone to prevent silent wildcard fallback and removes its private material from the current staged record. It does not securely erase backups or active worker material. A replacement must have a different leaf fingerprint. Rotation/rollback/withdrawal changes the reviewed plan and fences prior leases; the prior frontend's exact retirement and new activation are separate runtime qualification gates. Confirmed exact-host ACME first issuance uses the existing quiescent public single443 path and restores the temporary frontend before staging. Renewal may instead use an exact, journal-bound ACTIVE native HTTP-01 vhost. Native host-specific challenge directories cannot serve application traffic or another hostname’s challenge files. A local HTTP proof, exact serving lease cohort and unchanged policy/CA are required before issuance. No ordinary frontend write or reload occurs in live issuance; the same durable issuance receipt fences admission and recovery cleans only that host without restoring old frontend bytes. New material and its opted-in renewal policy are staged before explicit supervised selection; interrupted issuance never replays a selection. The optional auto-renew argument explicitly authorizes the existing twelve-hour renewal timer for that exact ACME publication and directory; manual import/manual candidate promotion or renew without auto-renew removes scheduled authority; a selected ACME successor retains only its explicitly approved new policy, rollback and withdrawal also clear it. The timer considers certificates due within 30 days, limits each invocation to four orders and records bounded retry backoff without changing the certificate revision. A verified active native challenge-only generation may renew without forced retirement. Unqualified, changed, expired or incomplete serving generations defer; pending selections count separately from completed renewal, and expired requests require fresh confirmation. Manual live rotation/rollback and live ACME renewal source are integrated; actual installed continuity, public CA/network and timer qualification remain required. No wildcard/multi-SAN auto-renewal or automatic replay is allowed.

For a managed host with multiple Remote Services, start with
`show managed-host <HOST> remote-services migration-candidates [after NAME]`.
Each page shows at most 12 services, existing preparations, and reasons a
new request cannot be prepared. A candidate's review digest is the same
review used by the existing confirmed single-service prepare command.
Pages are separate observations, identified by their source revision; none
reserve a hostname or allow bulk cutover. Rerun the exact review if authority
changes before prepare.

The read-only managed-host migration review checks the exact existing Port reservation, registry proxy ownership, effective service/destination selector, canonical policy mapping, Server epoch and candidate hostname/certificate. The review also binds the existing legacy SNI/external frontend and reserved-host inventory via its frontend digest; a changed frontend requires re-review even if the proposed hostname is unchanged. An existing Port that conflicts with current infrastructure, the Fixed TCP pool, or an external frontend backend is not eligible for this replacement review. It retains the old endpoint and reports REVIEW_ONLY / NOT_ACTIVE with an explicit unqualified-cutover blocker. A candidate name in a review is not a reservation; collision or dependency drift requires a fresh review. No migration commit or default switch is enabled by this read-only command. In development source, use `set managed-host <HOST> remote-service <NAME> migration prepare migration-review <DIGEST> [hostname FQDN|auto] [origin-host ... origin-tls-name ... origin-trust ...]` after review and confirmation. The digest is the exact review digest; the hostname argument must reproduce that review. Preparation requires a healthy verified Port, eligible replacement, private Relay quiescence and no other retained migration. HTTPS termination requires named Server origin trust. `show managed-host <HOST> remote-services migration <NAME> prepared` reports the durable preparation (not activation). The existing signed native Lease lifecycle can review and provision the separate private transport without changing the original service ID, Port or Remote Access policy. `set managed-host <HOST> remote-service <NAME> migration cancel migration-review <PREPARATION-DIGEST>` withdraws only after verified private Relay quiescence and confirmation; the original Port remains. Final verified cutover and legacy retirement are not implemented by preparation, and installed parallel runtime/default/rollback qualification remain open. Development source now supports explicit `show managed-host <HOST> remote-services migration <NAME> cutover-review`, `set managed-host <HOST> remote-service <NAME> migration cutover migration-review <CUTOVER-REVIEW-DIGEST>`, and `show managed-host <HOST> remote-services migration <NAME> cutover-status`. After same-ID SQL conversion, cutover-status reports PREPARED, JOURNAL_CONFIRMED, COLD_CONFIRMED, REGISTRY_RETIRING, or RELEASED from the durable ledger. It separates the current publication mode/FQDN from the historical Port disposition: QUARANTINED or RELEASE_RECORDED. RELEASE_RECORDED does not mean the number is currently available; this status does not verify current traffic or authorize a change. A review binds the settled native Web plan, lease/claim, active resource, boot and frontend digest; it is not live proof. A confirmed request is valid for 600 seconds and does not itself fence connections. Only the existing live Supervisor may consume it after fresh exact scheduler, worker and route verification. LEGACY_FENCED denies new raw Port admission (including historical proxy aliases), not existing streams; it does not remove the Agent proxy, registry or reservation, change publication mode or revoke the FQDN. Once fenced, both managed-service list views replace the legacy connection hint with a dash and show LEGACY_FENCED. If that retained cutover record cannot be validated, they show PORT_STATUS_UNVERIFIED without the connection hint. Expiry or native lease loss never implicitly reopens the Port. `migration cancel-cutover migration-review <REQUEST-DIGEST>` cancels only an unexecuted request, including expired intent. Live rollback and independent legacy absence/release are not yet implemented; this is not a release-ready migration workflow. The authenticated Agent lifecycle now negotiates an internal, typed retirement-preparation instruction and durable INTENT_STORED receipt for the exact fenced owner/endpoint/lease. This receipt only confirms delivery, not a stopped proxy or an available Port; ordinary service commands and release eligibility are unchanged. A subsequent exact native-owner execution grant now permits the enrolled Linux Agent's existing per-proxy supervisor to retire only the legacy child. The Agent persists the suppression guard first and the Server retains the Port reservation even if execution or its acknowledgement is lost. Ordinary enable/re-publication and deletion are not the recovery workflow. The Agent absence report is not independent FRPS absence or Port availability. The single443 Server source now tracks native main FRPS registration and post-close events for an exact qualified generation, rejects legacy-name/Port re-registration and independently observes native socket drain while retaining the reservation. A recorded Server absence is historical evidence only. The detached finalization review projects same-ID FQDN conversion with a new publication generation and unchanged private Relay Port, but does not commit or alter the active configuration. The finalization review now includes exact projected effective policy scope digests while preserving original signed lease identities. The existing enrolled Agent management transport collects one exact current-plan/successor-plan/cohort/binding consent per serving owner; partial, stale or mismatched consent cannot authorize finalization. This is internal consent only (AUTHORIZED_NOT_ACTIVE), not a new CLI activation command. Detached native resource staging, exact finalization intent and journal validation, PREPARED/COMMITTED authority transformations and effective-policy-route validation are implemented internally. No new CLI activation or release action is enabled. An internal dedicated native apply path and atomic same-ID SQLite conversion/PREPARED lease cohort/numeric Port quarantine are implemented. Journal confirmation commits the effective cohort while the original registry endpoint remains protected; loss of the private lease is not Port release. No public apply or release action is enabled. Internal registry retirement/recovery and numeric release source is implemented with exact predecessor and FRPS proof, durable registry CAS and sticky legacy-name tombstones. No public or automatic installed release action is enabled. Agent v6 committed-plan adoption and v5 compatibility, exact signed release receipt and atomic local FQDN projection are implemented; old-name suppression survives numeric reuse. Selected installed lifecycle dispatch is wired to exact all-owner consent, staged native apply, predecessor reaping and independently proven registry release; unresolved quarantine prevents competing new generations. Isolated filesystem/SQLite and protocol tests use synthetic native observations, and stock FRPS callback tests use disposable native processes. Actual installed apply/release, rollback and installed qualification remain unfinished.

The Server operator can review rollback without initiating it:
`show managed-host <HOST> remote-services migration <NAME> rollback-review [PORT]`.
A fenced legacy Port keeps its original reservation; a settled FQDN requires
an explicit candidate Port that passes the existing ownership checks.
`show managed-host <HOST> remote-services migration <NAME> rollback-status`
shows only durable milestones, the current publication mode, and whether
the canonical row is enabled. Neither command reserves a Port, requests a
rollback, nor verifies live traffic.
A retained intent shows its expiry separately from any durable reservation:
an expired request without a reservation must be explicitly cancelled by the
existing owner workflow before requesting a new review. Expiry never removes a
durable hold. Repeating an identical current receipt does not create a new
intent or audit mutation.


**WP2-C rollback Publication consent (source only):** the internal v7 signed status/consent contract distinguishes reverse compensation from forward v6 Port finalization. The explicit Native Owner collects all exact current owner receipts for the selected review; Agents consume each candidate attempt once and keep their existing serving plan unchanged. Cold absence of serving owners is not a release or activation grant. No new public CLI verb, persistent state format, installed mutation or permission change. Actual native/SQLite commit, exact RunID admission, permanent Agent authority and restart recovery remain required before the transition can be reported active.

**WP2-C cold canonical Publication (source only):** exact internally selected RELEASED compensation with independently clean cold frontend may commit the same-ID next disabled Port generation in SQLite while retaining the original rollback hold, disabled Registry service, Agent adoption history and retired names. The new immutable preparation receipt is not a serving or registration grant. After restart/epoch change, a separate explicit recovery review requires the exact committed successor, expired previous grant/adoption, current cold frontend and new native absence; no expired authority replay or numeric release. Transition floor 11 is required (supersedes floor 10). No new public CLI verb, installed mutation, access policy change or production qualification. Live native/SQL commit and permanent Agent serving remain open.

**WP2-C live rollback lane authority (source only):** v7 native intent and exact PREPARED/COMMITTED lease transformations bind route subtraction, prior and successor resource/worker identity and the entire consent cohort. A retained lane keeps its signed wire scope and quarantined Ports while the effective scope excludes the retired publication; an empty lane is RETIRING, not a serving grant. Authenticated Agent status adopts only its exact previously attempted committed candidate. New lane receipts require transition floor 12 and reviewed restore, even without a publication marker. No public command or installed live apply is introduced. Actual resource/journal transaction, canonical live SQL commit and permanent serving/recovery still require dedicated native owner integration.

**WP2-C retained-lane transaction (internal source only):** exact selected LIVE rollback may stage/apply through a dedicated native owner only when every Web lane retains at least one route. The same-ID disabled Port SQL change, immutable fenced-history archive, complete PREPARED leases, durable native journal confirmation and COMMITTED leases must precede handoff. A lane without a shared durable publication receipt is invalid. Original numeric claim and proxy guards remain; no Port data admission or public/automatic dispatch. Empty-owner/last-route retirement and permanent Agent/native restart recovery remain open. Ordinary installed recovery/prestart with retained reverse journal fails closed before effects until dedicated recovery exists. The new transition floor is 13 (supersedes 12); older candidates must not consume retained authority.

**WP2-C reverse recovery (internal source only):** native prestart/running retirement preserves a boot-bound durable quarantine record before journal rewrite and exact cold retirement proof before journal clearance. Prepared lane deletion requires COLD_RETIRED plus the existing independent runtime/port release proof. A disabled committed LIVE successor is eligible only for a fresh read-only cold recovery observation after all old private lanes and bounded child grants have drained; no expired grant replay, Port admission, public mutation or automatic reverse dispatch. Same-boot uncommitted prestart with unknown worker identity and unknown private FRPS teardown remain quarantined. Explicit pre-SQL withdrawal, empty-owner/last-route retirement, permanent Agent/RunID authority remain pending. Transition floor 14 supersedes 13.

**WP2-C partial-cohort reverse retirement (internal source only):** LIVE reverse can remove the exact now-empty owner control SNI/anchor while keeping unrelated Web controls and routes, with v2 native intent and independent native proof. Empty lane ports remain quarantined until old worker/resource and exact local runtime teardown plus kernel absence; canonical release archives its complete receipt and retains negative SNI/recovery evidence. The compensation Port remains disabled. Last-route clean retirement, permanent signed Agent/RunID admission and restart recovery, explicit dispatch and installed qualification remain open. Restore floor 15 supersedes 14.

**WP2-C last-route and explicit selected dispatch (internal source only):** existing explicit rollback commit selects exact COLD/LIVE/LIVE_LAST_ROUTE review. Last-route transition durably fences its only Web lane before native clean retirement; clean-byte restart retains the selected predecessor. A disabled same-ID Port commit requires current independent cold/registry/plan and exact durable runtime teardown; historical consent does not grant new data admission. Private port release remains independently fenced; numeric compensation claim and history remain retained. No new public CLI operation or implicit serving authority. Restore floor 16 supersedes 15.

**WP2-C restore protection:** ordinary restore preflight and locked apply reject missing, different or unresolved Port migration history and retired Port resurrection (`PORT_TRANSITION_FLOOR`). Exact settled RELEASED history may be retained, including unrelated numeric Port reuse; DB-only restore cannot replace transition-bearing authority. This is not a live rollback command. Supported Server/Agent software update and staged rollback preflight require the current Port transition floor 19 on retained authority, rejecting older candidates without executing them. Negotiated epoch-bound v2 release receipts preserve the original retirement identity and bind the same-ID FQDN projection to the current authenticated lifecycle epoch after Restore. Unnegotiated Agents never receive a cross-epoch receipt. No retired-name guard is cleared. An internal read-only rollback review distinguishes retained fenced reservation from RELEASED FQDN requiring an explicit fresh candidate Port; conflict checks and digest binding are not allocator reservation or activation. Internal rollback preparation now binds one expiring intent to a fresh generation/epoch/nonce and distinct proxy ID, with enrolled authenticated Agent observation and native current frontend/FRPS candidate absence checks. Explicit internal native reservation now durably claims the exact numeric slot in SQLite and the allocator registry (PREPARED, RESERVED); fenced claims remain original, RELEASED uses a fresh reviewed number. Explicit reserve-only withdrawal (ABORTING) rechecks native absence, retains quarantine through partial registry/SQLite effects and preserves all historical guards. Normal serving FQDN plan is unchanged for the exact held claim; other conflicting claims remain invalid. Request expiry does not release the slot. All paths remain NOT_ACTIVE: no new candidate service projection, generation admission, Agent runtime change or public rollback mutation command is enabled. The RESERVED-generation stage stores exact disabled successor projections and a 120-second challenge; a negotiated signed Agent lifecycle returns ECDSA proof of the detached single-proxy native configuration. The ordinary supervisor cannot execute the draft. Staging grants no live projection or registration. Explicit internal selected-owner authorization can issue one generation-bound registration grant, at most 60 seconds, for the exact signed candidate and current tracked FRPS identity. The Agent retains a separate signed registration proof; only the tracked native NewProxy callback may admit the one-shot candidate registration. Remote Access remains denied and the normal supervisor cannot launch the detached candidate. After a grant, withdrawal requires expiry and fresh native absence; historical guards remain intact. The installed canonical Agent supervisor now consumes a fresh boot/invocation-bound SQLite launch record before one-shot child creation, revalidates the enrolled key and canonical verified TLS transport, and stops the detached child on loss, changed inputs or expiry. It does not enter the ordinary auto-restart or serving readiness path. A fresh enrolled signed local child RunID observation and independent selected native-owner FRPS journal/listener observation are correlated without data admission. Pinned native FRP loopback verifies actual TLS, registration, matching RunID and close. Explicit selected-owner generation registry effect now writes the reviewed disabled new proxy identity to the actual mirror/live allocator projection under a durable SQLite APPLYING/REGISTRY_COMMITTED/REVERSING ledger. The original publication and serving FQDN plan stay unchanged, all historical guards and data DENY remain, and exact reversal after grant drain and fresh native absence restores the predecessor before reserve-only withdrawal. Ordinary registry writers cannot cross effect sides. Explicit selected-owner continuation now retains only the already-consumed, correlated child through a separately authenticated, sequence-bound lease (at most 60 seconds per lease; never beyond reviewed stage expiry). The enrolled Agent confirms actual supervisor application by signing the same child identity and lease digest; renewal requires a fresh receipt and native journal/RunID/listener proof. No new registration or restart is authorized. Both registration and adoption deadlines must drain before reversal. This is NOT_ACTIVE pre-cutover continuation, not permanent serving authority. An explicit internal selected-owner Publication review now projects the same-ID disabled Port row, metadata and exact one-route subtraction in a rolled-back SQLite savepoint. It identifies retained and retire-only Web lanes without changing signed wire scope or releasing any private port. An explicit cold selected-owner stale-epoch withdrawal can reverse the disabled Registry effect and abort the retained claim under the exact current epoch, unchanged predecessor, empty private leases, all old grant deadlines drained and independent fresh native absence; it never renews or reissues the old authority. No public mutation is enabled. Installed systemd qualification, permanent serving adoption/restart, actual same-ID SQLite publication and native frontend/cohort switch remain pending. No public rollback mutation command is enabled.

**WP2-C private runtime recovery (internal source only):** material-issued unclaimed retired lanes may be reclaimed after exact negative native proof. New installed runtime claims optionally record same-host native boot evidence, allowing current cold retirement receipt creation after a verified reboot, unchanged epoch, empty runtime workspace and private-port absence. Legacy/unknown/same-boot claims remain quarantined; no credential replay, implicit activation, or numeric compensation claim release. Compatibility floor 17 protects retained new claim format and historical transition evidence.

**WP2-C interrupted pre-SQL withdrawal (internal source only):** existing explicit abort/recover dispatch can finish a COLD_RETIRED pre-SQL rollback with no remaining private leases, current native absence and prior Grant drain. Durable WITHDRAWING retains the exact signed/native/registry history while the selected owner resumes reversal/abort. Terminal WITHDRAWN history is retained in ordinary restore equality and exact historical readback. No forward effect, old-grant replay or permanent admission. Restore compatibility floor 18 supersedes 17.

**WP2-C committed Port restart review (internal source only):** ordinary post-commit recovery review remains read-only. The selected native owner can separately retain a fresh 120-second current-epoch restart challenge (existing internal recovery dispatcher with explicit `select_restart`), receive the existing enrolled Agent's signed detached configuration observation over authenticated lifecycle, and reconcile exact receipt retries. No new public command or registration/serving grant; disabled Port and historical fences remain unchanged. Old Grant replay, foreign owner, expired selection and changed in-flight native generation are rejected. Compatibility floor 19 supersedes 18.

Native candidate endpoint proof now rejects non-wildcard binds for the canonical public Port even when the process and number match. The retained address family and inode do not establish external reachability or permanent serving. Native isolated restart fixture verifies a fresh RunID at the same numeric Port; the installed restart registration dispatcher and permanent serving remain unimplemented. No new command/default or compatibility-floor change.

**WP2-C fresh restart registration (internal source only):** an explicit selected native owner may issue a distinct bounded registration Grant against the exact current signed restart review. The existing enrolled lifecycle and native one-shot supervisor support fresh proof, durable consume, scoped FRPS registration and signed child/RunID/endpoint correlation. The new proof is not a reusable registration or Remote Access policy grant; all public data admission and permanent serving remain fenced. Expiry never resets a consumed attempt; dedicated recovery is still required. Restore floor 20. No public CLI change or installed qualification.

**WP2-C bounded registration retry (internal source only):** the exact expired attempt may be retired only by the selected native owner after fresh absence and current committed cold-state verification. Retain immutable server and Agent attempt evidence; require fresh Challenge, signed acknowledgement and new Grant/proof. No old permit replay, automatic data activation or Port release. Restore floor 21; permanent Serving remains fenced.

**WP2-C current-child continuation (internal source only):** the exact correlated restart child can continue past registration Grant and Challenge expiry through distinct bounded current native owner leases and signed live child receipts. Existing supervisor preserves PID/RunID, enforces monotonic deadline, rejects replay and does not spawn another process. No automatic permanent serving, no data admission or public CLI change. Restore floor 22; installed end-to-end qualification pending.

**WP2-C selected continuation renewal/revocation (internal source only):** existing native owner reconciliation may renew only a previously selected acknowledged current live child; explicit exact-lease revocation withholds authority and retains the drain deadline. Authenticated in-flight predecessor responses cannot acknowledge a successor, but may convey that exact successor for the still-live consumed child. Restore floor 23. No new registration, data admission, canonical enablement or public CLI change; installed qualification pending.

**WP2-C detached Port serving selection (internal source only):** exact selected native owner may enable the same SQL publication only after current signed child correlation. Main FRPS candidate data callback must prove current peer, RunID, listener, journal and lease before the unchanged Remote Access evaluator. Historical aliases and ordinary Registry launch stay fenced. Explicit withdrawal or existing restrictive disable removes data authority and revokes the child without releasing its port; expiry/epoch mismatch schedules withdrawal. No automatic re-registration or re-enable after restart, no new public command, no installed qualification. Restore floor 24. Canonical health/status and persistent serving recovery remain pending.

**WP2-C detached Port status parity (internal source only):** an authenticated status heartbeat reports a withdrawn Port as DISABLED without releasing its reservation. A selected Port remains DEGRADED without native runtime verification. No new public command or admission change.

**WP2-C Port withdrawal history:** v2 durable receipts distinguish explicit operator disable, explicit lease revocation, and automatic safety suspension. Older v1 receipts remain readable but do not establish why access stopped. Automatic suspension rechecks the exact current lease reason in the existing owned transaction. Restore floor 25; no automatic re-registration, replay, or re-enable is authorized by the receipt. Persistent desired-state recovery remains open.

**WP2-C explicit stop after suspension:** an operator stop or revocation of the exact withdrawn attempt records a digest-bound stop without replacing the original withdrawal, reopening access, or releasing the Port. The stop is sticky for that attempt; a later safety observation cannot erase it. A v1 withdrawal alone supplies no intent. Restore floor 26. No automatic recovery admission is enabled.

**WP2-C suspended Port recovery review:** the current supervisor may report a single eligible, drained automatic suspension for explicit native-owner review. Legacy unknowns and any operator stop are ineligible. The optional digest-bound selection compares the retained suspension in the existing owned transaction and still requires current native absence, epoch, enrollment, exact registry and cold frontend evidence. This produces only an inactive fresh challenge; registration and activation are separate, and ordinary reconciliation never dispatches this recovery.

The exact suspension recovery review supports lost-reply reconciliation only when the current attempt is still the archived transition’s exact successor under fresh native checks. It does not rotate that attempt again. The isolated continuity contract covers wrong-digest and operator-stop refusals, the fresh inactive challenge, signed Agent acknowledgement, new registration grant and proof, and continued denial until separate serving verification.

**WP2-C current native serving observation:** an explicit installed-owner, read-only status request checks the current signed child, reserved Port, enrolled identity and native journal/listener, and binds the reported observation to the exact serving selection. The result does not assert successful traffic, authorize access, renew a lease or turn generic status HEALTHY.

Unqualified legacy system certificate verbs retain MCP behavior. Purpose selection belongs inside the existing Certificates menu; no separate certificate resource menu. Automatic issue/renew qualification is separate from the manual import path. The grammar must be reconciled with the actual public parser/catalog, Tab and help for Linux/macOS/Windows before implementation. The additive per-service origin override is `application tcp|http|https` (same token as the Service Object metadata; different resource scope). A new service inherits the selected Object's verified metadata, an explicit per-service override wins, and a saved effective intent is preserved on unrelated edits. An existing service changes publication only by an explicit reviewed publication/application edit. Complete new-service one-shot requires service and enabled/disabled; omitted destination defaults to this-host only on creation. Existing edits preserve omitted fields. Explicit new HTTP/HTTPS Service Object application metadata defaults type to tcp and an omitted port to 80/443 respectively; existing objects retain their port/type. No inference from names or port numbers. Optional explicit fields: application tcp/http/https (origin intent for ordinary TCP), publication fqdn/port, hostname auto/FQDN/none, public-scheme http/https, tls server/passthrough; advanced origin overrides are optional: `origin-host <HOST|none>`, `origin-tls-name <DNS-NAME|none>`, and `origin-trust <SERVER-TRUST-REF|none>`. Use the exact mapping in [ConfigurationBundle §11](CONFIGURATION_BUNDLE.md#11-remote-service-rules); the same tokens and validation apply to the reviewed Agent and managed Server paths. Development checkpoint: Service Object application metadata, publication-domain setting and scoped certificate import/status/preflight (staged only, not activation) are implemented. The Server internally supports a pending FQDN reservation with stored effective application, public scheme, TLS mode and desired state, without allocating a public port or exposing a route. The staged Agent management wire supports versioned reservation/edit/cancellation via authenticated capability negotiation, mandatory publication ID/generation and Server epoch, using the existing signed Remote Service operation classes on distinct paths. The legacy port endpoint is never a fallback. The Python Agent public CLI implements explicit publication fqdn create/edit (complete initial definition), last-observed pending projection in show remote-service(s), and interactive online cancellation. Example: set remote-service portal service https publication fqdn enabled. Unrelated pending edits preserve effective intent. A cached pending reservation never becomes legacy runtime intent on downgrade/offline; unsupported changes fail. Managed Server CLI also supports explicit pending FQDN reserve/edit and reviewed cancellation under the authoritative registry lock and publication CAS/epoch; this is a Server-owned unexposed reservation, not a port allocation or an Agent application request. Existing port operations retain their typed Agent queue. The Python Agent and managed Server Wizards share an explicit pending FQDN Review option for classified web Service Objects; existing pending reservations start at Review and Edit selects one field. Apply fences the reviewed publication ID/generation and Server epoch. Python and Windows pending FQDN CLI, reviewed Wizard and Bundle source now also require the signed pendingWebSelectorCAS capability for new reservations and edits: Service Object identity, generation, port, application and the resolved destination binding are compared inside the Server reservation transaction. Prior-binding compensation refuses a changed dependency. Legacy direct wire requests retain compatibility. Windows mixed Bundle source uses negotiated epoch-bound port CAS and exact port restoration. Legacy inline creation remains the existing port workflow. Integrated regression/native Windows qualification, remaining mixed transaction audit, the new-web default switch, reviewed migration and certificate activation/renewal remain open. Pending origin-host, origin-tls-name and origin-trust are implemented in Python and Windows CLI, Wizard and Bundle source; a named Server trust reference is validated at reservation, and the isolated candidate binds its content digest. Production ingress remains disabled. Invalid combinations return a specific error without mutation. Do not turn a new direct command into an interactive wizard.

| Selected intent | Default new endpoint | TLS default |
|---|---|---|
| HTTP origin | HTTP FQDN, TCP/80 | none |
| HTTPS origin | HTTPS FQDN, TCP/443 | Server termination only with a covering certificate; otherwise explicit passthrough or pending readiness |
| HTTP origin, public-scheme https | HTTPS FQDN, TCP/443 | Server termination; verified Server cert required |
| HTTPS origin, explicit passthrough | HTTPS FQDN, TCP/443 | unchanged origin TLS |
| SSH/RDP/Custom TCP/Fixed TCP | Existing allocated-port path | no web questions |
| Legacy unclassified TCP | Existing allocated-port path | no implicit classification |

For explicit port mode, use existing transport semantics; FQDN alias with port remains supported and no Server termination is implied. HTTP public with HTTPS origin is an explicit advanced re-encrypted-backend case only. No TLS passthrough to an HTTP origin. No plaintext or allocated-port fallback if FQDN is unready. Explicit hostname none retains clear-alias meaning: incompatible with FQDN mode unless the same reviewed change chooses port mode; auto means Server allocates, never an alias-clear. A new FQDN-only service must not expose an unintended raw port; migration keeps previous exposure only if explicitly reviewed. Preserve an existing auto-assigned hostname on rename/reconnect/reboot; allocation is serialized by Server, case/IDNA normalized, reserves once at Apply, never changes another service. Reject explicit conflict and reserved infrastructure names. Use deterministic bounded suffix on auto collision, with immutable service/owner identity as fallback. Do not convert Direct into single443 silently.

### Error and state contract

Status separates intended endpoint, DNS observed/not tested, certificate coverage and trust, frontend/listener readiness, owning Agent/tunnel verification, target verification and policy for the specified source. Only verified runtime can be HEALTHY under the existing status contract; queued managed request remains PENDING/APPLIED/FAILED independently of runtime. Missing DNS/suffix/certificate/listener should produce exact next action (Server setting, certificate status/renew, diagnostics), no unsupported topology claim. Existing valid unreachable services remain DEGRADED; impossible syntax or contradictory intent rejects atomically. An Agent with an older catalog may preserve existing state; new unsupported explicit fields fail clearly rather than being discarded. No secret in CLI status, help, logs, exported Bundle or enrollment command.

Zero-Touch/manual enrollment service selection follows the same publication intent/defaults at issuance and claim; a preexisting issued ticket must not change endpoint or gain exposure after upgrade. Preserve short entry command, Agent identity, authenticated lifecycle and existing policy decisions. Bulk management-only enrollment is unchanged. Include these enrollment cases in W01/W03/W10. Native Windows/macOS use the same public contract; no second publication implementation semantics.

# 33. Relay Host Remote Service

If the destination is not the current Agent Host, the current Agent Host acts as the Relay Host.

Environment:

```text
branch-gateway
  DRLink Agent installed

internal-db
  no DRLink Agent
```

Run on `branch-gateway`:

```text
set remote-service internal-db-postgres
```

Wizard:

```text
Destination:
internal-db

Service:
postgres

Enabled:
Yes

Review
------
Name        : internal-db-postgres
Destination : internal-db
Relay Host  : branch-gateway
Service     : postgres
Enabled     : YES
```

The Relay Host is implied by the Agent Host on which the command is executed.

There is no need for a separate Relay-host mutation command.

one-shot CLI on `branch-gateway`:

```text
set remote-service internal-db-postgres destination internal-db service postgres enabled
```

---

# 34. Remote Service destination validation

A Remote Service represents one actual target service.

The destination must resolve to a single target.

Allowed examples:

```text
This Host
Managed Host
single IP Network Object
FQDN Network Object
```

A CIDR or multi-member Network Group is rejected for Remote Service destination selection.

Example:

```text
ERROR:
Remote Service destination must resolve to a single target.

Network Group 'database-fleet' contains multiple targets.

No changes were applied.
```

---

# 35. Remote Service Service selection

A Remote Service uses exactly one Service Object.

A Service Group cannot be selected for a Remote Service.

Remote Service transport support is:

```text
TCP       → supported
Fixed TCP → supported
UDP       → not supported
```

UDP Service Objects may exist for other policy/use cases, but they cannot be selected by a Remote Service.

The Agent Host maintains a synchronized local catalog of canonical Server-side Service Objects and Network Objects used for validation and selection. A temporary Server disconnect does not by itself prevent Remote Service create/edit.

Agent↔Server management operations are authenticated with the enrolled Agent management identity. Operators continue to use `drlink set remote-service`, `drlink show remote-service`, and `drlink system synchronize`; signing is internal.

Example selectable services:

```text
Service
-------

1) ssh         TCP/22
2) https       TCP/443
3) postgres    TCP/5432
4) legacy-db   Fixed TCP/1521
```

A UDP Service Object is rejected:

```text
ERROR:
Service Object 'dns-udp' uses UDP.

Remote Service supports TCP and Fixed TCP services only.

No changes were applied.
```

If a required reference is not available in the Agent's synchronized catalog:

```text
ERROR:
Service Object 'oracle-listener' is not available in the local synchronized catalog.

No changes were applied.

Create/synchronize the required Service Object and retry.
```

The failure is caused by an unresolved dependency, not merely by the Agent being temporarily disconnected from the Server.

---

# 36. Remote Service status

Remote Service user-facing states:

```text
HEALTHY
DEGRADED
DISABLED
PAUSED
```

`PAUSED` means the Agent runtime was intentionally paused; it is distinct from a degraded service.

## HEALTHY

```text
Configuration valid
Agent connected
Destination reachable
Endpoint usable
```

## DEGRADED

```text
Configuration valid
Endpoint/port reservation preserved
But current runtime connectivity is unavailable
```

Typical reasons:

```text
Relay destination unreachable
Agent temporarily disconnected
DRLink Server temporarily unreachable
Target service temporarily unavailable
New endpoint pending Server-side allocation/activation
```

## DISABLED

```text
User intentionally disabled the Remote Service
Configuration preserved
Endpoint/port reservation preserved
Traffic not active
```

---

# 37. Valid-but-unreachable Relay destination

Reachability failure does not invalidate a correct Remote Service configuration.

Example:

```text
Remote Service created.

Name        : internal-db-postgres
Destination : internal-db
Relay Host  : branch-gateway
Service     : postgres
Status      : DEGRADED
Endpoint    : drlink.example:6102

Reason:
  Destination is currently unreachable from Relay Host.

Configuration was saved.
The service will become available automatically when connectivity is restored.
```

When connectivity returns:

```text
DEGRADED
→ HEALTHY
```

No reconfiguration and no endpoint reallocation are required.

Invalid configuration is different.

Examples that fail creation:

```text
Destination Object does not exist
Service Object does not exist
Service value invalid
Configuration structurally invalid
Unsupported combination
```

These produce:

```text
ERROR
No changes were applied.
```

---

# 37.1 Agent/Server disconnect during Remote Service create or edit

A temporary Agent-to-Server disconnect does not make an otherwise valid Remote Service configuration invalid.

The Agent may create or edit a Remote Service using locally available synchronized Object metadata.

For an existing Remote Service with an already assigned endpoint:

```text
Server temporarily unreachable
→ configuration edit allowed
→ existing endpoint reservation retained
→ status DEGRADED while required runtime synchronization is unavailable
→ reconnect
→ synchronize/activate
→ HEALTHY
```

For a new Remote Service that does not yet have a Server-assigned endpoint:

```text
configuration valid
→ save configuration
→ Status: DEGRADED
→ Endpoint: Pending allocation
```

Example:

```text
Remote Service created.

Name        : ssh-access
Destination : ubuntu-prod
Service     : ssh
Status      : DEGRADED
Endpoint    : Pending allocation

Reason:
  DRLink Server is currently unreachable.

Configuration was saved.
Endpoint allocation and activation will complete automatically after reconnect.
```

After reconnect:

```text
Server synchronization
→ endpoint/port allocation
→ runtime activation
→ HEALTHY
```

A previously allocated endpoint is never replaced merely because of temporary disconnection.

If a required Object or Service reference cannot be resolved from locally synchronized metadata, dependency validation fails and no change is saved.

---

# 38. Remote Service endpoint lifecycle

Remote Service endpoint identity is stable.

```text
CREATE while Server endpoint allocation is available
→ endpoint port allocated

CREATE while Server endpoint allocation is temporarily unavailable
→ configuration saved
→ DEGRADED
→ endpoint Pending allocation
→ allocate/activate automatically after reconnect

Agent restart
→ reservation retained

Temporary Agent disconnect
→ reservation retained
→ state may become DEGRADED

Agent reconnect
→ same endpoint restored

Remote Service disable
→ reservation retained

Remote Service enable
→ same endpoint used

Destination/service edit within the same endpoint-pool class
→ endpoint retained

unset remote-service <NAME>
→ Remote Service deleted
→ port returned

Managed Host/Agent permanently removed
→ owned Remote Services cleaned up
→ ports returned
```

Temporary runtime failure must not unexpectedly change the public endpoint.

If `unset remote-service <NAME>` is executed while the Agent cannot currently reach the Server:

```text
local desired configuration
→ Remote Service removed

Server-side endpoint release
→ synchronized when connectivity returns
```

Until synchronization completes, the Server may still show the previously known Remote Service as unavailable/DEGRADED. Its endpoint reservation is not reused for another service before the Server processes the deletion.

After reconnect:

```text
delete synchronization
→ endpoint reservation released
→ Server inventory updated
```

No additional user action is required.

---

# 39. Normal Remote Service pool and Fixed TCP pool

Normal Remote Services and Remote Services using Fixed TCP Service Objects use separate managed port pools.

The pools must not overlap.

A Fixed TCP pool exhaustion does not steal a port from an existing Remote Service.

When endpoint allocation is available during create/apply and the required pool is already exhausted:

```text
ERROR:
No Fixed TCP ports are available.

No changes were applied.
```

If a new Remote Service was validly created while the Server was temporarily unreachable, endpoint capacity could not be checked at that time. If the pool is exhausted when synchronization later occurs:

```text
Configuration : retained
Status        : DEGRADED
Endpoint      : Pending allocation
Reason        : No endpoint port is currently available
```

The service automatically retries allocation when capacity becomes available.

---

# 40. Editing across endpoint-pool classes

An existing Remote Service cannot be edited in-place across the normal Remote Service pool and Fixed TCP pool.

Example:

```text
ssh-access
Service : ssh
```

Attempt:

```text
Change Service → legacy-db (Fixed TCP)
```

Result:

```text
ERROR:
The Service type cannot be changed between standard TCP and Fixed TCP
for an existing Remote Service.

Delete and recreate the Remote Service.

No changes were applied.
```

The same restriction applies in the reverse direction.

This preserves endpoint-pool integrity and prevents hidden endpoint changes.

A Service Object edit must not bypass this protection.

If a Service Object is referenced by one or more Remote Services:

```text
TCP → Fixed TCP
Fixed TCP → TCP
TCP → UDP
```

is rejected because it changes endpoint-pool class or changes the Service into a transport unsupported by Remote Service.

Example:

```text
ERROR:
Service Object 'app-service' is referenced by Remote Services and cannot
change from TCP to Fixed TCP.

References:
  ubuntu-prod / app-access

No changes were applied.
```

Safe edits within the same Remote Service-compatible class are allowed.

Examples:

```text
TCP/22   → TCP/2222
Fixed TCP/1521 → Fixed TCP/1522
```

The public endpoint reservation remains stable and Review must show the affected Remote Services and target-service change.

---

# 41. Fixed TCP Remote Service example

Server creates the Service Object:

```text
set service-object legacy-db
```

```text
Type : Fixed TCP
Port : 1521
```

On the Agent/Relay Host:

```text
set remote-service legacy-db-access
```

```text
Destination : internal-db
Service     : legacy-db
```

Result:

```text
Remote Service activated.

Name        : legacy-db-access
Destination : internal-db
Relay Host  : branch-gateway
Service     : legacy-db
Status      : HEALTHY
Endpoint    : drlink.example:6201
```

The user is given the actual endpoint:

```text
drlink.example:6201
```

not merely the assigned port number.

Access-policy evaluation uses the Fixed TCP Service Object in exactly the same way as other Service Objects.

---

# 42. Remote Service duplicate validation

On one Agent Host, the same effective:

```text
Destination + Service Object
```

combination should not be created twice under different Remote Service names.

Example:

```text
ERROR:
A Remote Service already exists for:

  Destination : ubuntu-prod
  Service     : ssh

Existing Remote Service:
  ssh-access

No changes were applied.
```

This is ordinary validation and prevents duplicate public endpoints for an identical local binding.

---

# 43. Server management of Remote Services

Remote Service mutation remains Agent-local. The Server can inspect Remote Service state and queue a host-bound typed request for a compatible Agent to apply using its existing local operation.

Example:

```text
show managed-host ubuntu-prod remote-services
```

```text
Remote Services
===============

NAME         DESTINATION   SERVICE   ENDPOINT                 STATUS
ssh-access   ubuntu-prod   ssh       drlink.example:6101      HEALTHY
```

Relay example:

```text
show managed-host branch-gateway remote-services
```

```text
NAME                  DESTINATION   SERVICE    ENDPOINT                 STATUS
internal-db-postgres  internal-db   postgres   drlink.example:6102      DEGRADED
```

The read commands remain read-only. Server-side operator mutations use:

~~~text
set managed-host <HOST> remote-service <NAME>
set managed-host <HOST> remote-service <NAME> destination this-host service https enabled
set managed-host <HOST> remote-service <NAME> destination this-host service https hostname app.example.com enabled
set managed-host <HOST> remote-service <NAME> hostname none
set managed-host <HOST> remote-service <NAME> disabled
unset managed-host <HOST> remote-service <NAME>
~~~

The named form opens a reviewed wizard; deletion requires confirmation. Tab
after the host selector offers group and remote-service. Requests are durable
and host-bound, authenticated by the existing management channel, and
acknowledged with publication evidence. PENDING never means active. An old
receipt must not reapply an operation; a conflicting local definition fails
rather than being overwritten. The Agent remains the local configuration
authority, and the Server remains the endpoint and access-policy authority.
An optional `hostname <FQDN|none>` assigns or clears the per-service public
hostname through the same reviewed Agent request and publication receipt.
The same-pool endpoint is preserved. No policy grant is created by this
command. The Linux/macOS Python lifecycle worker and the Windows PowerShell
Agent apply the request through the same local `set`/`unset remote-service`
path under the client lock. Linux behavior is covered by automated tests;
native Windows/macOS execution and the real-network E2E are separate
verification items that have not been run for this change. The wizard offers
only TCP/Fixed TCP Service Objects and Groups, may create a missing Service
Object inline, and an Apply that changes nothing writes no revision.

---

# 44. Access-policy test/explain commands

Policy tests do not mutate state.

Remote Access:

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
```

Internet Access:

```text
test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>
```

AI Access:

```text
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION>
```

Typical output:

```text
Remote Access Test
==================

Mode        : BLACKLIST
Enforcement : ENABLED

Source      : office-admin
Destination : ubuntu-prod
Service     : ssh

Matched Rules:
  block-untrusted-ssh

Effective Result:
  DENY
```

When relevant, Remote Service runtime state may also be shown:

```text
Remote Service:
  ssh-access

Status:
  DEGRADED

Policy Result:
  ALLOW

Connectivity Result:
  UNAVAILABLE
```

This distinguishes policy authorization from runtime reachability.

When a public test selector is a Network Group, Service Group, or Permission Group,
the test expands every leaf member in stable sorted order and evaluates each concrete
combination with the same atomic/runtime evaluators used for single Objects. Top-level
Effective Result is ALLOW only when every expanded member/combination is ALLOW; mixed
outcomes aggregate to DENY and list Member Results so the mixed outcome is visible.
Single Object / Service / Permission Object / atomic permission tests keep the previous
scalar output shape.

---

# 45. Object and identity reference-safe deletion

A referenced Object is not deleted while Rules depend on it.

Example:

```text
unset network-object office-admin
```

```text
ERROR:
Network Object 'office-admin' is still referenced.

References:
  Remote Access: block-partner
  Internet Access: example-rule

No changes were applied.
```

The same reference-safe principle applies to:

```text
Network Objects / Groups
Service Objects / Groups
Permission Objects / Groups
AI Identities
Managed Hosts when referenced as Network Objects
```

References must be removed or changed first.

---

# 46. Managed Host removal

Server-side Managed Host removal:

```text
unset managed-host <HOST>
```

is reference-safe.

If policy references exist, removal is rejected.

When removal is allowed, DRLink cleans up server-side trust/inventory state and owned endpoint reservations associated with removed Agent-owned Remote Services.

The operation must show impact before destructive cleanup.

Policy Rule and referenced Network/Service/Permission Object or Group edits
calculate their security impact before mutation. The calculated access
widening or material narrowing requires y/N approval. Safe creation and
no-change paths need no additional confirmation; cancellation preserves state.

---

# 47. Agent local lifecycle

Pause, restart, synchronization and complete Remote Service edits are approved
by the explicit local command invocation, with no additional confirmation
prompt. They may interrupt connections; name-only Remote Service edits retain
their reviewed wizard. Autostart disable changes future startup only and does
not stop the current runtime. Autostart enable reverses that setting; resume
enables automatic startup and starts the Agent. Inspect `show status` after a
runtime change.

Agent Host local commands:

```text
show status
show agent

show remote-services
show remote-service <NAME>

set remote-service <NAME>
unset remote-service <NAME>

system info
system pause
system resume
system restart

system autostart enable
system autostart disable

system update product
system update engine

test configuration <FILE|->

system export configuration <FILE>
system diff configuration <FILE|->
system apply configuration <FILE|->

system diagnostics
system support-bundle
system version
system history
system clear
system uninstall
```

`system history` shows the current interactive CLI session's non-secret command history.
`system clear` clears the interactive terminal display. Neither changes product
configuration.

`system uninstall` of the active product role must exit the interactive REPL
cleanly after successful removal (no further backend invocation on the deleted
install). User-facing diagnostics and support output label the role as
`Agent Host` (not `Client`). Development builds present version identity as
`2.4.0-dev+g<shortsha>` while preserving the exact 40-character Source HEAD
separately. Bundle SHA256 reports a real digest when known, otherwise
`not applicable` (never ambiguous `unknown`). Doctor recommended actions must
be public, role-correct commands that parse (for Agent Host frpc drift:
`sudo drlink system synchronize`).

The Server does not remotely execute these lifecycle mutations through the Server CLI.

---

# 48. Wrong CLI context errors

If a Server command is entered on an Agent Host:

```text
set remote-access block-partner
```

Agent result:

```text
ERROR:
Remote Access policy is managed on the DRLink Server.

Run this command on the DRLink Server.

No changes were applied.
```

If an Agent-local Remote Service mutation is entered on the Server:

```text
set remote-service ssh-access
```

Server result:

```text
ERROR:
Remote Service is managed from the DRLink Agent Host.

Run this command on the Agent Host that will own the Remote Service.

No changes were applied.
```

A role error should not be reduced to an unexplained `Unknown command`.

---

# 49. Server CLI reference

## 49.1 Show

```text
show status

show managed-hosts
show managed-host <HOST>
show managed-host <HOST> agent
show managed-host <HOST> addresses
show managed-host <HOST> remote-services

show managed-host-groups
show managed-host-group <GROUP>

show enrollments
show enrollment <ENROLLMENT>

show network-objects
show network-object <OBJECT>
show network-object <OBJECT> references

show network-groups
show network-group <GROUP>
show network-group <GROUP> references

show service-objects
show service-object <SERVICE>
show service-object <SERVICE> references

show service-groups
show service-group <GROUP>
show service-group <GROUP> references

show remote-access
show remote-access <RULE>

show internet-access
show internet-access <RULE>

show ai-identities
show ai-identity <IDENTITY>

show permission-objects
show permission-object <PERMISSION>

show permission-groups
show permission-group <GROUP>

show ai-access
show ai-access <RULE>

show ai-access-log
show ai-access-log identity <IDENTITY>
show ai-access-log destination <DESTINATION>
show ai-access-log permission <PERMISSION>
```

---

## 49.2 Set

```text
set enrollment zero-touch
set enrollment manual
set enrollment bulk

set server public-hostname <FQDN>
set server bootstrap-hostname <FQDN>

set managed-host-group <GROUP>
set managed-host <HOST> group <GROUP>

set network-object <OBJECT>
set network-group <GROUP>

set service-object <SERVICE>
set service-group <GROUP>

set remote-access <RULE>
set remote-access enabled
set remote-access disabled

set internet-access <RULE>
set internet-access enabled
set internet-access disabled

set mcp-server
set ai-identity <IDENTITY>
set ai-identity <IDENTITY> approve <PENDING-ID>
set ai-identity <IDENTITY> deny <PENDING-ID>
set ai-identity <IDENTITY> rotate
set ai-identity <IDENTITY> revoke
set ai-identity <IDENTITY> authentication <static-bearer|oauth>
set ai-identity <IDENTITY> oauth-redirect <URI>

set permission-object <PERMISSION>
set permission-group <GROUP>

set ai-access
set ai-access <RULE>
set ai-access enabled
set ai-access disabled


set mcp-server hostname <FQDN>
set mcp-server mode <auto-acme|user-certificate>
set mcp-server contact-email <EMAIL>
set mcp-server acme-environment <production|staging>
set mcp-server acme-directory <URL>
```

Human invocation enters Guided Create/Edit unless a complete one-shot form is supplied. Bootstrap hostname inherits public hostname and retains the allocator HTTPS port unless explicitly configured; if both are unset, use the allocator HTTPS authority. Installer sources are automatic qualified Server-local artifacts. Server settings remain action-first under `set server ...` / `unset server ...`; the guided placement for ordinary Server settings is System → Server Settings. MCP Server Settings has its single guided entry under AI Access; explicit TLS intent is also under `set mcp-server <SETTING> <VALUE>`.

A **Managed Host Group** is an inventory grouping for registered Managed Hosts and is not a **Network Group**. Network Groups are policy selectors built from Network Objects. Managed Host Group membership changes do not retire a host, alter Remote Services, reallocate public ports, or mutate Network Group policy state.

---

## 49.3 Unset

```text
unset managed-host <HOST>
unset managed-host <HOST> group <GROUP>
unset managed-host-group <GROUP>
unset enrollment <ENROLLMENT>

unset server public-hostname
unset server bootstrap-hostname

unset network-object <OBJECT>
unset network-group <GROUP>

unset service-object <SERVICE>
unset service-group <GROUP>

unset remote-access <RULE>
unset remote-access policy

unset internet-access <RULE>
unset internet-access policy

unset ai-identity <IDENTITY>

unset permission-object <PERMISSION>
unset permission-group <GROUP>

unset ai-access <RULE>
unset ai-access policy

unset mcp-server
unset mcp-server purge
```

`unset mcp-server` clears TLS intent and removes the active public MCP route while retaining DRLink-owned certificate and ACME account material. Active MCP/OAuth connections may be interrupted; the explicit command approves this change without an additional confirmation prompt. Check `system certificate status` and `system diagnostics mcp` afterward. `unset mcp-server purge` removes that retained material only after interactive y/N confirmation; non-interactive use fails closed.

`unset enrollment <ENROLLMENT>`, `unset network-object`, `unset network-group`, `unset service-object`, `unset service-group`, `unset permission-object`, `unset permission-group`, and `unset ai-identity` are destructive lifecycle operations and require explicit `y/N` confirmation after existence/reference validation. Default is No and cancellation applies no change. These are normal `y_n` flows rather than TTY-only flows, so controlled automation may provide `y`/`yes` on stdin; there is no public hidden environment-variable or `--yes` bypass for these commands. Policy Rule deletion uses effect-aware `conditional_y_n`: confirmation is required when the calculated change broadens or materially narrows access, while full `unset <plane>-access policy` reset always requires explicit confirmation.

Bare `unset managed-host <HOST>` remains the reference-safe Managed Host retirement operation with explicit y/N confirmation. `unset managed-host <HOST> group <GROUP>` removes only inventory membership; the explicit command approves this metadata edit without an additional prompt. `unset managed-host-group <GROUP>` requires interactive y/N confirmation and does not expose a public `--yes` bypass.

---

The guided Server menu exposes Managed Host Groups and all Managed Services under Managed Hosts; Configuration Test/Diff/Apply/Export, Revisions/Rollback and Certificates under System. Agent lifecycle includes Autostart Show/Enable/Disable and Synchronize Remote Services. All leaves invoke canonical commands and preserve their existing approval contracts.

Internet Access policy readiness is distinct from live Proxy endpoint readiness. Unknown supervisor state is not an enabled or disabled Autostart result. Cancellation of a policy reset returns nonzero on every plane. The documented machine options for diagnostics, support-bundle output and Managed Host Group description are listed in the CLI Reference; enrollment remains guided.

## 49.4 Test

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>

test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>

test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION>

test configuration <FILE|->
```

---

## 49.5 System

```text
system status
system version
system history
system clear
system diagnostics
system audit

system revisions
system revision <REVISION>
system diff <REVISION_A> <REVISION_B>
system rollback <REVISION>

system backup
system backup validate <FILE>
system restore <FILE>

system export configuration <FILE>

system diff configuration <FILE|->
system apply configuration <FILE|->

system certificate issue
system certificate import <CERT> <KEY> [CHAIN]
system certificate renew
system certificate status
system certificate preflight


system update product
system update engine
system update check-engine
system support-bundle
system uninstall
```

`system history` displays only the current interactive CLI session's non-secret
command history; `system clear` clears the terminal screen. These navigation
commands are available on both Server and Agent Host and do not mutate product
state.

`system status` is the detailed Server read-only status and settings view. It includes current public/bootstrap hostnames and Linux/macOS/Windows Agent installer sources, with explicit automatic/default fallback text. `show status` remains the role-aware summary.


`system certificate status` is the single public MCP TLS/certificate status surface. Configure TLS intent with `set mcp-server ...`; there is no separate MCP TLS status read command.

---

# 50. Server main menu

```text
Data Relay Link — DRLink Server
├── 1. Managed Hosts
│   ├── List Managed Hosts
│   ├── Connect New Host
│   ├── Manage Host
│   └── Enrollments
│
├── 2. Network Objects
│   ├── Network Objects
│   └── Network Groups
│
├── 3. Service Objects
│   ├── Service Objects
│   └── Service Groups
│
├── 4. Remote Access
│   ├── Rules
│   └── Test / Explain
│
├── 5. Internet Access
│   ├── Rules
│   └── Test / Explain
│
├── 6. AI Access
│   ├── MCP Server Settings
│   ├── AI Identities
│   ├── Connect or manage AI Identity
│   ├── Access Rules
│   ├── Create or edit Access Rule
│   ├── Permission Objects / Groups
│   │   ├── Permission Objects
│   │   └── Permission Groups
│   ├── Enable Enforcement
│   ├── Disable Enforcement (DENY ALL)
│   ├── Access Log
│   └── Test / Explain
│
├── 7. System
│   ├── Server Settings
│   └── Certificates
├── 8. Help
└── 9. Exit
```

---

# 51. Agent Host local menu

```text
Data Relay Link — Agent Host
├── 1. Remote Services
│   ├── List Remote Services
│   ├── Create Remote Service
│   └── Manage Remote Service
│
├── 2. Agent
│   ├── Pause
│   ├── Resume
│   ├── Restart
│   └── Autostart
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

Server and Agent Host CLIs use the same public verbs, capitalization, System
organization, Help behavior, error contract, and discovery model. A supported
installation operates in exactly one public CLI role:

```text
Role: DRLink Server
```

or:

```text
Role: Agent Host
```

Dual-role / combined Server+Agent CLI mode is out of scope and unsupported in
v2.4. Do not present a hybrid hierarchy that mixes Server and Agent mutation
domains.

The initial screen and `show status` should identify the role clearly.
---

# 52. Direct CLI and ConfigurationBundle

The public configuration interfaces are the canonical CLI and ConfigurationBundle.

Two workflows exist.

```text
A. One Resource
→ one complete one-shot CLI command
→ copy / paste

B. Multiple dependent Resources
→ ConfigurationBundle
→ file or stdin
→ test / diff / apply
```

The guided CLI and ConfigurationBundle converge to the same Change Plan and final authoritative state. An external tool may prepare ordinary public CLI input or a Bundle, but DRLink does not provide a separate AI configuration control plane.

---

# 53. Complete one-shot command rule

Do not split one new Resource across incomplete mutation commands.

For a new Resource, required fields must be complete in one command.

Example:

```text
set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled
```

Example Internet Access:

```text
set internet-access github-https mode whitelist source office-network destination github service https enabled
```

Example AI Access after AI Identity and Permission Object already exist:

```text
set ai-access claude-prod source claude destination production-servers permission read-only enabled
set ai-access trusted-hosts source claude destination managed-hosts:trusted permission read-only paths '/var/log/**' enabled
set ai-access developers-read source claude destination managed-host-group:developers permission read-only paths '/var/log/**' enabled
```

If the Resource already exists, only explicitly supplied fields change.

Omitted fields retain their existing value.

Example:

```text
set remote-access block-partner disabled
```

changes only the Rule enabled state.

---

# 54. New Resource completeness

A new Resource must not be partially created.

Example incomplete Rule:

```text
set remote-access admin-ssh source office-admin destination ubuntu-prod service ssh
```

If enabled/disabled is required:

```text
ERROR:
Remote Access rule is incomplete.

Missing:
  enabled|disabled

No changes were applied.
```

When no Policy Mode exists, Remote Access requires `mode blacklist|whitelist` and Internet Access requires `mode whitelist`. AI Access initializes WHITELIST without a mode parameter.

---

# 55. Missing dependency handling

One-shot commands must not silently create missing dependencies.

Example:

```text
set remote-access block-admin mode blacklist source office-admin destination ubuntu-prod service ssh enabled
```

If `office-admin` does not exist:

```text
ERROR:
Required Network Object 'office-admin' does not exist.

No changes were applied.

Create the required Network Object first,
or use a ConfigurationBundle to create the dependencies and Rule together.
```

---

# 56. Public names, not hidden IDs

Operators use public names.

Example:

```text
destination ubuntu-prod
service ssh
permission read-only
```

Commands do not require database UUIDs.

Name duplication that would make a public selector ambiguous is rejected as normal validation.

Reserved command tokens such as `enabled`, `disabled`, and `policy` cannot be used where they would collide with command grammar.

---

# 57. ConfigurationBundle purpose

A ConfigurationBundle represents several dependent configuration changes as one Change Plan.

It is input to DRLink, not a second authoritative database.

```text
ConfigurationBundle
→ Parse
→ Validate
→ Resolve references
→ Build Change Plan
→ Calculate diff
→ Calculate security impact
→ Confirm if required
→ Atomic apply
→ Runtime activation
→ Verification
→ Authoritative DRLink state
```

---

# 58. ConfigurationBundle atomicity boundary

Atomicity is scoped to the current CLI context.

```text
Server ConfigurationBundle
→ atomic within Server authoritative configuration

Agent ConfigurationBundle
→ atomic within that Agent Host
```

A single atomic Bundle does not span the Server and one or more Agent Hosts.

Example request:

> Create SSH Remote Service on ubuntu-prod and allow office-admin to access it.

Split this request into:

```text
Agent Host operation / Agent ConfigurationBundle
→ create Remote Service

Server operation / Server ConfigurationBundle or one-shot command
→ create Remote Access policy/rule
```

Each context is independently validated and applied.

---

# 59. Server ConfigurationBundle scope

A Server ConfigurationBundle may manage Server-authoritative configuration, including:

```text
Network Objects
Network Groups
Service Objects
Service Groups
Permission Objects
Permission Groups
Remote Access policy/rules
Internet Access policy/rules
AI Access policy/rules
```

It may reference existing Managed Hosts and authenticated AI Identities.

Enrollment and authentication are lifecycle workflows and are not bypassed merely by declaring a name in a Bundle.

---

# 60. Agent ConfigurationBundle scope

An Agent ConfigurationBundle manages the current Agent Host's local configuration.

Primary configuration item:

```text
Remote Services
```

It does not mutate Server Access Policies.

Example intent:

```text
On branch-gateway:
  create internal-db-postgres
  destination internal-db
  service postgres
```

This can be represented and applied atomically within that Agent Host.

---

# 61. Canonical ConfigurationBundle YAML

The following is the canonical v2.4 ConfigurationBundle contract.

General rules:

```text
configurationBundle.context
→ server | agent

state omitted
→ present/update semantics

state: absent
→ explicit deletion

resource omitted
→ UNCHANGED

field omitted on an existing resource
→ UNCHANGED

list field explicitly supplied
→ exact desired list for that resource

same desired state
→ NO CHANGE
```

A Bundle is a patch/desired-change document, not a complete replacement of every DRLink resource.

`state: absent` expresses deletion/reset intent and cannot be combined with fields that describe the desired present-state contents of the same resource.

Invalid example:

```yaml
networkObjects:
  - name: old-network
    state: absent
    type: cidr
    value: 10.0.0.0/8
```

Result:

```text
ERROR:
Resource 'old-network' declares state: absent and present-state fields.

No changes were applied.
```

---

## 61.1 Complete Server Bundle shape

A Server Bundle may contain any subset of the following sections.

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: office-admin
      type: ip
      value: 203.0.113.10

    - name: corp-network
      type: cidr
      value: 10.10.0.0/16

    - name: github
      type: fqdn
      value: github.com

    - name: old-network-object
      state: absent

  networkGroups:
    - name: approved-admins
      members:
        - office-admin
        - vpn-admin

  serviceObjects:
    - name: ssh
      type: tcp
      port: 22

    - name: dns-udp
      type: udp
      port: 53

    - name: legacy-db
      type: fixed-tcp
      port: 1521

  serviceGroups:
    - name: web-services
      members:
        - http
        - https

  permissionObjects:
    - name: read-only
      permissions:
        - host-info
        - process-read
        - file-read

  permissionGroups:
    - name: operators
      members:
        - read-only
        - operator

  remoteAccess:
    mode: blacklist
    enforcement: enabled
    rules:
      - name: block-partner-ssh
        source: partner-office
        destination: ubuntu-prod
        service: ssh
        enabled: true

      - name: obsolete-rule
        state: absent

  internetAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: github-https
        source: ubuntu-prod
        destination: github
        service: https
        enabled: true

  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: claude-prod-read
        source: claude
        destination: production-servers
        permission: read-only
        enabled: true
```

Managed Hosts and authenticated AI Identities are referenced by public name but are not created by a Server ConfigurationBundle.

Enrollment and AI authentication remain their respective lifecycle workflows.

---

## 61.2 Server policy semantics in a Bundle

For an unconfigured policy, creating Rules requires `mode`.

Example:

```yaml
remoteAccess:
  mode: blacklist
  enforcement: enabled
  rules:
    - name: block-partner
      source: partner-office
      destination: ubuntu-prod
      service: ssh
      enabled: true
```

For an already configured policy:

```text
mode omitted
→ existing mode retained

enforcement omitted
→ existing enforcement retained

rules omitted
→ existing Rules retained

a Rule omitted from rules[]
→ that Rule is retained

a Rule with state: absent
→ that Rule is deleted
```

A conflicting mode is rejected.

Policy reset is explicit:

```yaml
configurationBundle:
  context: server

  remoteAccess:
    state: absent
```

This means:

```text
remove Remote Access Mode
remove all Remote Access Rules
return Remote Access to initial No Policy / ALLOW state
```

Equivalent forms apply to:

```text
internetAccess
aiAccess
```

Policy Reset never implicitly removes AI Identity authentication.

---

## 61.3 Group and permission list updates

When `members` or `permissions` is explicitly supplied, it is the exact desired list for that resource.

Example:

```yaml
networkGroups:
  - name: approved-admins
    members:
      - office-admin
      - vpn-admin
```

If `approved-admins` previously also contained `partner-admin`, applying this Bundle removes `partner-admin` from that Group.

If `members` is omitted on an existing Group, membership is unchanged.

`test configuration`, `system diff configuration`, and `system apply configuration` validate Group members against the same **post-Bundle dependency catalog** before mutation. A Network Group member must resolve to a Network Object that will exist after the Bundle, a Service Group member to a Service Object, and a Permission Group member to a Permission Object. A missing member, or a member explicitly deleted by the same Bundle, is rejected before Apply so Test/Diff cannot report VALID for a dependency set that Apply would later reject.

The same rule applies to:

```text
Network Group.members
Service Group.members
Permission Group.members
Permission Object.permissions
```

---

## 61.4 Internet Access Managed Host example

A Managed Host is valid as an Internet Access source. The selector is address-backed rather than cryptographic: actual proxy traffic matches only when the observed peer source IP is one of the Managed Host's eligible active addresses. Because Internet Access is WHITELIST-only, an unprovable source identity is an unmatched request and runtime denies fail-closed. Behind NAT, use an IP/CIDR selector for the proxy-visible source when deterministic policy is required.

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: github
      type: fqdn
      value: github.com

  serviceObjects:
    - name: https
      type: tcp
      port: 443

  internetAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: ubuntu-prod-github
        source: ubuntu-prod
        destination: github
        service: https
        enabled: true
```

A Managed Host is invalid as an Internet Access destination.

---

## 61.5 Complete Agent Bundle shape

An Agent Bundle manages only the current Agent Host's Remote Services.

```yaml
configurationBundle:
  context: agent

  remoteServices:
    - name: ssh-access
      destination: this-host
      service: ssh
      enabled: true

    - name: internal-db-postgres
      destination: internal-db
      service: postgres
      enabled: true

    - name: old-service
      state: absent
```

Rules:

```text
current Agent Host
→ implicit owner

destination != this-host
→ current Agent Host is the Relay Host

service
→ one TCP or Fixed TCP Service Object

UDP Service Object
→ rejected

state: absent
→ delete Remote Service and return its endpoint reservation

existing Remote Service field omitted
→ unchanged
```

A Server context Bundle cannot contain `remoteServices`.

An Agent context Bundle cannot contain Server Objects/Groups/Access Policies.

Context mismatch is rejected before mutation.

---

## 61.6 Agent Bundle while Server is temporarily unreachable

Agent Bundle validation and local configuration mutation may proceed using synchronized local Object metadata.

Existing endpoint reservations are preserved.

For a new Remote Service that needs a Server-assigned endpoint while the Server is unreachable:

```text
configuration saved
→ DEGRADED
→ Endpoint: Pending allocation
```

After reconnect:

```text
synchronize
→ allocate endpoint
→ activate
→ verify
→ HEALTHY
```

A missing/unresolvable dependency in the local synchronized catalog is still a validation error.

If locally cached metadata was valid when an offline edit was accepted but the Server authoritative catalog changed before reconnect, synchronization revalidates the references.

If a required dependency is no longer valid:

```text
Remote Service configuration
→ retained for operator visibility

Status
→ DEGRADED

Runtime activation
→ not performed
```

The reason must identify the missing or invalid dependency. DRLink does not silently retarget, delete, or recreate the Remote Service.

The operator can correct or remove the Remote Service after inspecting the reconciliation error.

---

# 62. Bundle update and delete semantics

Deletion uses `state: absent` on the specific resource or policy.

Examples:

Delete a Network Object:

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: old-partner
      state: absent
```

Delete one Rule while preserving the Policy Mode and other Rules:

```yaml
configurationBundle:
  context: server

  remoteAccess:
    rules:
      - name: old-rule
        state: absent
```

Reset the whole Policy:

```yaml
configurationBundle:
  context: server

  remoteAccess:
    state: absent
```

Delete an Agent Remote Service:

```yaml
configurationBundle:
  context: agent

  remoteServices:
    - name: old-service
      state: absent
```

All deletion remains subject to reference and impact validation.

If a referenced resource cannot be deleted:

```text
ERROR:
Network Object 'old-partner' is still referenced.

No changes were applied.
```

---

# 63. Bundle ordering

Bundle declaration order does not control dependency resolution.

For example, a Rule may appear before the Object it references in the YAML document.

DRLink performs:

```text
whole-document parse
→ whole-document reference resolution
→ whole-document validation
→ Change Plan
```

before mutation.

AI does not need to know internal application order.

---

# 64. Bundle file workflow

File workflow:

```text
test configuration drlink-config.yaml
system diff configuration drlink-config.yaml
system apply configuration drlink-config.yaml
```

`test`:

```text
Syntax
Schema
Required fields
References
Policy validity
Context validity
```

No state changes.

`diff`:

```text
CREATE
UPDATE
DELETE
NO CHANGE
Security impact
```

No state changes.

`apply`:

```text
Re-parse
Re-validate
Re-resolve
Re-diff against current authoritative state
Recalculate security impact
Confirm when required
Atomic apply
Runtime activation
Verification
```

---

# 65. stdin copy/paste workflow

Use `-` for stdin:

```text
test configuration -
system diff configuration -
system apply configuration -
```

The CLI must display the termination instruction before accepting input.

Canonical interactive UX:

```text
Paste ConfigurationBundle YAML below.
Finish with a line containing only:
:end
```

Example:

```text
drlink> test configuration -

Paste ConfigurationBundle YAML below.
Finish with a line containing only:
:end

configurationBundle:
  context: server
  ...
:end
```

`:end` is the CLI input terminator and is not part of YAML.

---

# 66. ConfigurationBundle input format

When pasting a ConfigurationBundle, provide raw Bundle YAML only.

It should not include prose inside the pasted block.

If the user accidentally pastes Markdown fences or explanatory prose into the DRLink configuration input, DRLink must fail safely.

Example:

```text
ERROR:
Configuration input is not valid ConfigurationBundle YAML.

Unexpected content before the Bundle.

No changes were applied.
```

DRLink must not silently apply a valid-looking subset of a malformed pasted response.

---

# 67. test / diff / apply independence

Each command validates its own input.

Example:

```text
test  → Bundle A
diff  → Bundle A
apply → Bundle B
```

`apply` must fully validate Bundle B.

A previous successful `test` or `diff` is not an approval token.

---

# 68. ConfigurationBundle idempotency

Reapplying the same desired state:

```text
NO CHANGE
Configuration already matches the requested state.
```

No unnecessary side effects:

```text
No revision increase solely for NO CHANGE
No Resource recreation
No endpoint-port reallocation
No runtime restart
No audit noise beyond an optional no-change invocation record
```

Fixed TCP endpoint ports remain unchanged.

Remote Service endpoint ports remain unchanged.

---

# 69. Export, review, and reapply

Server export:

```text
system export configuration drlink-config.yaml
```

Workflow:

```text
DRLink
→ export
→ operator reviews or edits public configuration
→ test
→ diff
→ review
→ apply
```

An omitted Resource is not deleted.

A delete must be explicit.

`system export configuration <FILE>` produces a valid ConfigurationBundle for the current CLI context:

```text
Server CLI
→ context: server

Agent CLI
→ context: agent
```

The exported document uses the same canonical schema accepted by `test`, `diff`, and `apply`.

Every exported Bundle also carries:

```yaml
configurationBundle:
  context: server
  sourceRevision: <revision at export time>
```

(`context: agent` uses the same `sourceRevision` field.)

`sourceRevision` is the optimistic-concurrency guard for reviewed/exported configuration. A mutating `apply` succeeds only while the authoritative DB revision still matches the Bundle's reviewed source revision. If another User/Operator/Administrator changes authoritative state first, Apply fails closed with `REVISION_CONFLICT`, makes no mutation, and the operator must re-export/review/rebase against current state. User-authored Bundles may omit `sourceRevision`; in that case the CLI binds the plan to the authoritative revision observed when that invocation prepares it, so a concurrent mutation during the review/confirmation window is still rejected.

Runtime-only values such as current health, temporary reachability failures, and allocated endpoint status are not treated as desired-configuration fields.

---

# 70. Secret handling

Configuration export must not expose real secrets.

Examples:

```text
OAuth tokens
Bearer tokens
Enrollment secrets
Private keys
Credentials
```

Secret values are excluded from exported configuration.

If a secret field is omitted from an imported Bundle:

```text
existing secret
→ unchanged
```

A display placeholder such as `REDACTED` must never be treated as a real new secret.

---

# 71. Runtime activation and atomic Apply

Successful authoritative mutation is not enough to report Apply success.

The required sequence is:

```text
Parse
→ Validate
→ Resolve
→ Change Plan
→ Security Impact
→ Confirmation
→ Candidate authoritative transaction
→ Runtime generation
→ Activation
→ Verification
→ SUCCESS
```

If critical runtime activation or verification fails, DRLink restores the previous authoritative and runtime state.

Example:

```text
ERROR:
Runtime activation failed.

Previous configuration was restored.
No configuration changes remain active.
```

A valid-but-unreachable Relay destination is not a critical activation failure; it creates a `DEGRADED` Remote Service as defined earlier.

A temporarily unreachable DRLink Server during an Agent-local Remote Service apply is also not a critical configuration failure when local validation succeeds. The configuration is retained as `DEGRADED`; a new endpoint may remain `Pending allocation` until synchronization resumes.

If automatic rollback itself cannot fully restore the previous state:

```text
ERROR:
Apply failed and automatic rollback was not fully successful.

The current runtime state may require operator attention.

Run:
  system diagnostics
```

DRLink must not falsely report `No changes were applied` when rollback was incomplete.

---

# 72. Concurrency

`apply` evaluates the current authoritative state at execution time.

If state changed after a previous `test` or `diff`:

```text
Apply
→ read current state
→ recalculate references
→ recalculate diff
→ recalculate security impact
→ show updated result/confirmation when required
→ apply
```

A stale earlier diff is never blindly applied.

Direct mutation workflows can bind an edit to the authoritative revision they reviewed:

```bash
sudo env DRLINK_EXPECTED_REVISION=42 drlink set network-object branch-dns value 198.51.100.20
```

Set the variable in the elevated command's environment as shown; an assignment before `sudo` can be discarded by its environment filtering. `DRLINK_EXPECTED_REVISION` must be a non-negative integer. The direct mutation checks it under the same write transaction before changing state. If the current revision no longer matches, the command fails closed with `REVISION_CONFLICT` and makes no change. The guard applies to the one direct mutation invocation; ConfigurationBundle continues to use `sourceRevision`.

---

# 72.1 Rollback and restore use the same safety pipeline

`system rollback` and `system restore` are configuration mutations and therefore use the same safety contract as normal Apply.

They must perform, as applicable:

```text
resolve target configuration
→ validate
→ calculate diff
→ calculate security impact
→ confirmation when required
→ authoritative transaction
→ runtime activation
→ verification
→ rollback-on-failure
```

A rollback or restore that broadens access must not bypass security-impact confirmation.

---

# 73. Security-impact confirmation

Changes that broaden access should be called out clearly.

Examples:

```text
Deleting the last BLACKLIST blocking Rule
Disabling policy enforcement
Resetting a restrictive policy
Removing a blocking condition
```

Example:

```text
WARNING:
This change broadens Remote Access.

Effective result after Apply:
  ALLOW ALL

Continue? [y/N]
```

A WHITELIST change that removes the last enabled allow Rule should also clearly warn that effective access becomes DENY ALL, even though this is a restriction rather than a broadening.

---

# 74. AI Access Log

Commands:

```text
show ai-access-log
show ai-access-log identity <IDENTITY>
show ai-access-log destination <DESTINATION>
show ai-access-log permission <PERMISSION>
```

Each useful log entry should expose at least:

```text
Timestamp
AI Identity
Destination
Permission
Result
```

Example:

```text
TIME                     IDENTITY   DESTINATION     PERMISSION   RESULT
2026-09-18T00:10:31+09   claude    ubuntu-prod    read-only    ALLOW
```

Where useful, matched policy/rule details may be shown to support troubleshooting.

---

# 75. Error contract

User-facing errors should answer four questions:

```text
1. What failed?
2. What was expected?
3. Were any changes applied?
4. What should the user do next?
```

Example:

```text
ERROR:
Destination 'ubuntu-prod-x' was not found.

Expected:
  Network Object
  Network Group

No changes were applied.

Use:
  show network-objects
  show network-groups
```

Raw backend tracebacks are not an acceptable primary user-facing error.

---

# 76. Name and reserved-token validation

Names are public selectors.

DRLink rejects:

```text
duplicate names that make selection ambiguous
reserved command tokens used where they conflict with grammar
```

Examples of reserved tokens in Access Policy command positions include:

```text
enabled
disabled
policy
```

This is ordinary input validation.

---

# 77. Scenario — first install and first run

User:

```text
drlink
```

Expected:

```text
Role: DRLink Server

No access policies are currently configured.
Remote Access compatibility default is ALLOW for explicitly published Remote Services.
Internet Access and AI Access are DENY by default.
```

User understands:

```text
Remote Access
Internet Access
AI Access

Blacklist = define blocks
Whitelist = define allows
```

No Rule is required merely to make the product initially usable.

---

# 78. Scenario — Zero-Touch and direct SSH Remote Service

Server:

```text
set enrollment zero-touch
```

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-11-25).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. No preinstalled DataRelay software, inline configuration, separate enrollment ID, fingerprint, artifact hash, or installer body in the customer command. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code. See `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for exact target templates, the automatic first-claim policy, the explicit initial-transport risk and actual acceptance status. This is a design target, not installed-product qualification.

Zero-Touch signed LAN targets must not be rewritten as `this-host`: use
the same canonical Network Object/destination across Server and Agent.
Service identity and reserved public endpoint must remain stable across
new enrollment and provenance-guarded upgrades. See
`docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for regression causes,
qualified/negative test oracles, and exact-HEAD installed acceptance.

SSH connection-example username is optional metadata for the hint only; it is
not required for Agent install/enrollment. Prefer a verified local account, or
show `<username>` rather than inventing an unverified account name.

Enrollment Code semantics are strictly one-time. A consumed code is rejected
before a fresh manual install enters service selection and cannot be reused
after uninstall/reinstall. Crash/lost-response recovery is not a second
enrollment: the Agent preserves the original pending transaction and its
`operation_id`, and the Server accepts an already-consumed code only for that
same operation ID with the same management identity and service set. Starting
a new install/apply operation requires a new Enrollment Code.

A Zero-Touch flow that declares an initial Remote Service must complete
allocation → runtime generation → activation before claiming the service is
connected. Preferred endpoint presentation uses the configured public hostname
and a stable reserved port for that Remote Service identity.

After registration:

```text
Managed Host connected successfully.

Host  : ubuntu-prod
Agent : Connected
```

On `ubuntu-prod` (when not already created by Zero-Touch initial service):

```text
set remote-service ssh-access
```

```text
Destination : This Host
Service     : ssh
Enabled     : Yes
```

Result:

```text
Remote Service activated.

Status   : HEALTHY
Endpoint : remote.example:6101

Connection:
  ssh -p 6101 <username>@remote.example
```

No Remote Access Policy exists yet:

```text
Effective Remote Access = ALLOW
```

Therefore the already activated Remote Service is usable.

---

# 79. Scenario — Remote Access BLACKLIST

Goal:

> Block partner-office from SSH to ubuntu-prod while leaving unmatched access allowed.

Server:

```text
set remote-access block-partner-ssh
```

First Rule:

```text
Choose policy mode:
→ Blacklist
```

Rule:

```text
Source      : partner-office
Destination : ubuntu-prod
Service     : ssh
Enabled     : Yes
```

Review:

```text
Effect:
Matching access will be BLOCKED.
All other access remains ALLOWED.
```

Test:

```text
test remote-access source partner-office destination ubuntu-prod service ssh
```

Result:

```text
DENY
```

Different source:

```text
test remote-access source office-admin destination ubuntu-prod service ssh
```

Result:

```text
ALLOW
```

---

# 80. Scenario — WHITELIST reconstruction

Existing Remote Access is BLACKLIST.

User wants a WHITELIST instead.

The mode is not directly flipped.

```text
system export configuration remote-before.yaml
unset remote-access policy
```

Then create the first Rule:

```text
set remote-access office-ssh
```

Select:

```text
Whitelist
```

Configure:

```text
Source      : office-admin
Destination : ubuntu-prod
Service     : ssh
Enabled     : Yes
```

Result:

```text
office-admin match → ALLOW
all unmatched      → DENY
```

---

# 81. Scenario — Policy troubleshooting without deleting Rules

A WHITELIST appears to be blocking a connection.

User temporarily disables enforcement:

```text
set remote-access disabled
```

Expected:

```text
Mode        : WHITELIST
Enforcement : DISABLED
Effective   : ALLOW ALL

Saved rules remain unchanged.
```

After testing:

```text
set remote-access enabled
```

The original WHITELIST and Rules return immediately.

---

# 82. Scenario — inline Object creation then Cancel

User:

```text
set remote-access block-temp
```

During Source selection:

```text
+ Create Network Object
```

Draft Object:

```text
temp-office
IP
203.0.113.50
```

User later selects:

```text
Cancel
```

Expected:

```text
No changes were applied.
```

Verification:

```text
show network-object temp-office
```

Expected:

```text
Not found
```

The draft Object did not leak into authoritative state.

---

# 83. Scenario — Relay Host configured before target is reachable

On `branch-gateway`:

```text
set remote-service internal-db-postgres
```

```text
Destination : internal-db
Service     : postgres
Enabled     : Yes
```

The configuration is structurally valid but `internal-db:5432` is currently unreachable.

Expected:

```text
Remote Service created.

Status   : DEGRADED
Endpoint : drlink.example:6102

Reason:
  Destination is currently unreachable from Relay Host.
```

Later the network/firewall becomes ready.

Expected automatic transition:

```text
DEGRADED
→ HEALTHY
```

Endpoint stays:

```text
drlink.example:6102
```

---

# 84. Scenario — Fixed TCP Remote Service

Server:

```text
set service-object legacy-db
```

Wizard:

```text
Type : Fixed TCP
Port : 1521
```

On `branch-gateway`:

```text
set remote-service legacy-db-access
```

```text
Destination : internal-db
Service     : legacy-db
Enabled     : Yes
```

Expected:

```text
Endpoint : drlink.example:6201
Status   : HEALTHY
```

The external port is allocated from the Fixed TCP pool.

The user never chooses `6201`.

Disable:

```text
set remote-service legacy-db-access
→ Disable
```

Expected:

```text
Status       : DISABLED
Reserved Port: 6201
```

Re-enable:

```text
→ same 6201
```

Delete:

```text
unset remote-service legacy-db-access
```

Expected:

```text
6201 returned to Fixed TCP pool
```

---

# 85. Scenario — cross-pool edit rejected

Existing:

```text
Remote Service : ssh-access
Service        : ssh
Endpoint       : drlink.example:6101
```

User edits Service to:

```text
legacy-db
Type: Fixed TCP
```

Expected:

```text
ERROR:
The Service type cannot be changed between standard TCP and Fixed TCP
for an existing Remote Service.

Delete and recreate the Remote Service.

No changes were applied.
```

---

# 85.1 Scenario — UDP Service Object rejected by Remote Service

Server contains:

```text
dns-udp
  UDP/53
```

On an Agent Host:

```text
set remote-service dns-access destination this-host service dns-udp enabled
```

Expected:

```text
ERROR:
Service Object 'dns-udp' uses UDP.

Remote Service supports TCP and Fixed TCP services only.

No changes were applied.
```

The UDP Service Object itself remains valid for supported non-Remote-Service uses.

---

# 86. Scenario — Internet WHITELIST: GitHub HTTPS only

Server Objects:

```text
office-network
  CIDR
  203.0.113.0/24

github
  FQDN
  github.com

https
  TCP/443
```

First Rule:

```text
set internet-access github-https
```

Select:

```text
Whitelist
```

Rule:

```text
Source      : office-network
Destination : github
Service     : https
Enabled     : Yes
```

Effective policy:

```text
match    → ALLOW
no match → DENY
```

The WHITELIST default handles all unmatched traffic.

---

# 87. Scenario — Internet Access Managed Host source

A Managed Host may be used directly as an Internet Access source. Because Internet Access is agentless, the runtime proves that selector only by matching the observed proxy peer IP to an eligible active Managed Host address. Source ambiguity is fail-closed DENY under the WHITELIST-only model; NAT-aware deployments should select the proxy-visible IP/CIDR when deterministic identity is required.

Example:

```text
set internet-access ubuntu-prod-github mode whitelist source ubuntu-prod destination github service https enabled
```

Expected:

```text
source ubuntu-prod
→ valid

destination github
→ valid
```

A Managed Host cannot be used as the Internet Access destination.

Example:

```text
set internet-access invalid-rule source office-network destination ubuntu-prod service https enabled
```

Expected:

```text
ERROR:
Managed Host 'ubuntu-prod' cannot be used as an Internet Access destination.

Use an IP, CIDR, or FQDN Network Object as the destination.

No changes were applied.
```

A destination Network Group is likewise rejected if it contains any Managed Host.

---

# 88. Scenario — MCP Server Settings and AI Access

Use `set mcp-server` for endpoint/TLS and local execution readiness, then `set ai-identity` for verified authentication; reuse ready TLS. Open `set ai-access claude-prod` with Source preselected. Choose existing target, Full management, default project owner, additional OS accounts and explicitly approved root as needed; review direct-file paths and effective target-local execution. No mode prompt (WHITELIST only), no mandatory custom Permission Object or second account wizard.

From a fresh AI chat, ask to modify the project, run tests and perform the authorized deployment without specifying account names. Discover execution context; use the default/project owner for development and explicitly allowed root for required system operations. Verify actual UID, ownership, Git and job receipts. Deny unapproved accounts, ambiguous defaults and unmatched requests. For a read-only rule, verify reads and diagnostics with no shell or writes. See the canonical AI Access workflow.

---

# 89. Scenario — AI Access enforcement temporarily disabled

User:

```text
set ai-access disabled
```

Expected:

```text
Policy Mode      : WHITELIST
Policy Enforcement: DISABLED
Effective Policy : DENY ALL
```

But:

```text
AI authentication
→ still required
```

Re-enable:

```text
set ai-access enabled
```

Saved Rules become effective again.

---

# 90. Scenario — one-shot CLI first Rule

Operator request:

> Create a DRLink command that allows only office-network to access github over HTTPS.

AI knows this is the first Internet Access Rule and generates:

```text
set internet-access github-https mode whitelist source office-network destination github service https enabled
```

DRLink:

```text
Parse
Validate all references
Validate complete first-policy mode
Review security impact
Atomic apply
```

No partial Resource is created.

---

# 91. Scenario — one-shot CLI missing Object

AI generates:

```text
set remote-access block-admin mode blacklist source office-admin destination ubuntu-prod service ssh enabled
```

`office-admin` does not exist.

Expected:

```text
ERROR:
Required Network Object 'office-admin' does not exist.

No changes were applied.

Create the required Network Object first,
or use a ConfigurationBundle to create the dependencies and Rule together.
```

The user can paste this error back to AI to regenerate a valid configuration.

---

# 92. Scenario — Server ConfigurationBundle multi-resource

Operator request:

> From office-network, allow only github.com over HTTPS.

AI returns:

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: office-network
      type: cidr
      value: 203.0.113.0/24

    - name: github
      type: fqdn
      value: github.com

  serviceObjects:
    - name: https
      type: tcp
      port: 443

  internetAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: github-https
        source: office-network
        destination: github
        service: https
        enabled: true
```

User:

```text
test configuration -
```

Paste YAML, then:

```text
:end
```

Expected:

```text
VALID

Planned changes:
  CREATE Network Object office-network
  CREATE Network Object github
  CREATE Service Object https
  CONFIGURE Internet Access WHITELIST
  CREATE Internet Access Rule github-https

No changes were applied.
```

Then:

```text
system diff configuration -
```

Then:

```text
system apply configuration -
```

Apply performs full validation again.

---

# 93. Scenario — Agent ConfigurationBundle

On `branch-gateway`, AI generates:

```yaml
configurationBundle:
  context: agent

  remoteServices:
    - name: internal-db-postgres
      destination: internal-db
      service: postgres
      enabled: true
```

The Agent validates:

```text
Destination reference
Service reference from Server
Local Agent role/context
Port availability
Runtime activation
```

If the destination is currently unreachable but all configuration is valid:

```text
Apply succeeds
Remote Service status = DEGRADED
Endpoint reservation retained
```

---

# 94. Scenario — cross-context request

Operator request:

> On ubuntu-prod create SSH Remote Service and allow only office-admin to use it.

This is not one distributed atomic Bundle.

Use two context-specific operations.

Agent Host (`ubuntu-prod`):

```text
set remote-service ssh-access destination this-host service ssh enabled
```

Server:

```text
set remote-access office-ssh mode whitelist source office-admin destination ubuntu-prod service ssh enabled
```

Each context applies independently.

---

# 95. Scenario — Bundle failure at final Resource

Bundle contains:

```text
valid Network Object
valid Service Object
invalid Rule reference
```

Expected:

```text
ERROR:
Reference validation failed.

No changes were applied.
```

Verification:

```text
The Network Object was not created.
The Service Object was not created.
```

---

# 96. Scenario — same Bundle reapply

Apply Bundle once:

```text
SUCCESS
```

Apply same desired state again:

```text
NO CHANGE
Configuration already matches the requested state.
```

Expected:

```text
No endpoint port changes
No Fixed TCP port changes
No unnecessary runtime restart
No Resource recreation
```

---

# 97. Scenario — test A, apply B

User tests Bundle A:

```text
test configuration -
```

Later accidentally pastes Bundle B into:

```text
system apply configuration -
```

Expected:

```text
Bundle B is independently parsed and validated.
Current-state diff is recalculated.
Security impact is recalculated.
Confirmation is based on Bundle B.
```

A previous successful test of Bundle A has no authority over Bundle B.

---

# 98. Scenario — Export, review, and reapply

User:

```text
system export configuration current.yaml
```

The export contains no real authentication secrets.

Operator request:

> Add a Remote Access blocking Rule for partner-office.

The operator reviews and edits only public configuration.

User:

```text
test configuration modified.yaml
system diff configuration modified.yaml
system apply configuration modified.yaml
```

Resources not present in the requested change remain unchanged unless explicitly marked for deletion.

---

# 99. Scenario — referenced Object deletion

User:

```text
unset service-object ssh
```

But `ssh` is referenced by Remote Access Rules and Remote Services.

Expected:

```text
ERROR:
Service Object 'ssh' is still referenced.

References:
  Remote Access: office-ssh
  Remote Service: ubuntu-prod / ssh-access

No changes were applied.
```

The user must remove/change references first.

---

# 100. Scenario — Policy last Rule behavior

BLACKLIST:

```text
1 Rule
→ delete it
→ BLACKLIST remains
→ 0 Rules
→ Effective ALLOW ALL
```

WHITELIST:

```text
1 Rule
→ delete it
→ WHITELIST remains
→ 0 Rules
→ Effective DENY ALL
```

To return to the original no-policy state:

```text
unset <access-policy> policy
```

---

# 101. Scenario — runtime activation failure and rollback

A Server Bundle passes schema and reference validation.

During activation:

```text
critical runtime bind/generation step fails
```

Expected:

```text
Apply fails.
Previous authoritative configuration restored.
Previous runtime restored.
```

Output:

```text
ERROR:
Runtime activation failed.

Previous configuration was restored.
No configuration changes remain active.
```

This differs from a Relay destination that is merely unreachable; that valid configuration becomes `DEGRADED`.

---

# 101.1 Scenario — create Remote Service while Server is unreachable

The Agent has synchronized metadata for:

```text
ssh
ubuntu-prod
```

The Server becomes temporarily unreachable.

On `ubuntu-prod`:

```text
set remote-service ssh-access destination this-host service ssh enabled
```

Expected:

```text
Remote Service created.

Status   : DEGRADED
Endpoint : Pending allocation

Reason:
  DRLink Server is currently unreachable.
```

No configuration rollback occurs merely because endpoint allocation is temporarily unavailable.

After Server connectivity returns:

```text
synchronize
→ allocate endpoint
→ activate
→ HEALTHY
```

The operator does not need to recreate the Remote Service.

---

# 102. Scenario — Agent disconnect/reconnect

Existing:

```text
Remote Service : ssh-access
Endpoint       : drlink.example:6101
Status         : HEALTHY
```

Agent loses connectivity.

Expected:

```text
Status         : DEGRADED
Endpoint       : drlink.example:6101
Port reservation retained
```

Agent reconnects.

Expected:

```text
Status         : HEALTHY
Endpoint       : drlink.example:6101
```

No operator action required.

---

# 103. Scenario — Server/Agent role mistake

On Agent Host:

```text
set internet-access github-https
```

Expected:

```text
ERROR:
Internet Access policy is managed on the DRLink Server.

Run this command on the DRLink Server.

No changes were applied.
```

On Server:

```text
set remote-service ssh-access
```

Expected:

```text
ERROR:
Remote Service is managed from the DRLink Agent Host.

Run this command on the Agent Host that will own the Remote Service.

No changes were applied.
```

---

# 104. Operational invariants

The following invariants must hold across Human Wizard, one-shot CLI, and ConfigurationBundle.

```text
Same intent
→ same policy semantics
→ same Change Plan
→ same final authoritative state
```

```text
Validation failure
→ no partial authoritative mutation
```

```text
Wizard Cancel
→ no draft Resources left behind
```

```text
No Policy
→ Remote Access: ALLOW
→ Internet Access and AI Access: DENY ALL
```

```text
BLACKLIST
→ match DENY
→ no match ALLOW
```

```text
WHITELIST
→ match ALLOW
→ no match DENY
```

```text
Policy Enforcement DISABLED
→ Remote Access: ALLOW ALL
→ Internet Access and AI Access: DENY ALL
→ saved Mode/Rules preserved
```

```text
Policy Reset
→ Mode removed
→ Rules removed
→ Remote Access: ALLOW
→ Internet Access and AI Access: DENY ALL
```

```text
Remote Service
→ connectivity lifecycle

Access Policy
→ authorization lifecycle
```

```text
DEGRADED
→ valid configuration with temporary runtime/reachability problem
```

```text
DISABLED
→ deliberate operator state
```

```text
Same Bundle reapply
→ NO CHANGE
```

```text
Secret omitted from import
→ existing secret unchanged
```

```text
Server Bundle
→ Server atomicity only

Agent Bundle
→ one Agent Host atomicity only
```

---

# 105. Implementation and test acceptance checklist

A v2.4 CLI implementation is conformant only if the following can all be demonstrated.

## First-use

- `drlink` clearly identifies Server vs Agent Host role.
- Initial Remote Access is understandable as ALLOW without requiring a Rule; Internet Access and AI Access start at DENY ALL until explicitly authorized by their WHITELIST Rules.
- Help/menu leads to Objects, Policies, Managed Hosts, and Agent functions correctly.

## Objects

- IP/CIDR/FQDN Network Objects create/edit/delete correctly.
- Managed Hosts work as Network Objects where allowed.
- `show network-objects` exposes Managed Hosts as type `Managed Host`, while Managed Host mutation remains under Managed Host lifecycle commands.
- Network Groups work without nested-group dependence.
- TCP/UDP/Fixed TCP Service Objects work at the Server Object layer.
- Remote Service accepts TCP and Fixed TCP only; UDP is rejected.
- Remote Access Rules reject UDP Service Objects and Service Groups containing UDP.
- Service Groups work.
- Permission Objects and Groups work.
- Reference-safe deletion prevents broken configuration.

## Policy

- First Remote Access Human Rule selects BLACKLIST/WHITELIST; Internet Access and AI Access are WHITELIST-only.
- First Remote/Internet Access one-shot Rule requires `mode`; AI Access must not request it.
- Multiple matches behave deterministically without rule ordering.
- Last Rule deletion preserves Mode.
- Rule disable and Policy disable have different, correctly explained effects.
- Policy reset returns Remote Access to ALLOW, but Internet Access and AI Access to DENY ALL.
- Direct Mode conversion is not performed.

## Remote Service

- Agent local `show/set/unset remote-service` works.
- Direct `This Host` flow works.
- Relay Host flow works without a separate Relay-specific configuration object.
- `HEALTHY / DEGRADED / DISABLED / PAUSED` transitions are correct.
- Offline create/edit can remain DEGRADED/Pending allocation and synchronize after reconnect.
- Offline Remote Service deletion eventually releases its Server-side endpoint reservation after reconnect.
- Endpoint/port survives restart/disconnect/disable.
- Delete returns the port.
- Fixed TCP uses a separate endpoint pool.
- Cross-pool Service edit is rejected.
- Server can inspect Remote Service state read-only.

## MCP Server Settings / AI Access

- Interactive and automation authentication can bind an AI Identity.
- Policy evaluation occurs only after identity authentication.
- AI Access is WHITELIST-only and deny-by-default; authentication alone never grants a capability.
- Policy disable is DENY ALL for AI operations; authentication remains separate.
- Default and additional execution accounts, explicit root, direct-file scope and local readiness are reviewed once; AI discovers effective context and does not require account instructions for normal tasks.
- AI Access Log supports identity/destination/permission filtering.

## AI CLI

- New one-shot Resources are complete and atomic.
- Existing one-shot edits preserve omitted fields.
- Missing dependencies are not auto-created.
- Errors are suitable for copy-back into AI.
- Public names are sufficient; hidden IDs are not required.

## ConfigurationBundle

- Server and Agent contexts are distinct.
- Agent CLI exposes `test configuration`, `system diff configuration`, `system apply configuration`, and `system export configuration`.
- No cross-context distributed atomic transaction is attempted.
- Server and Agent contexts both provide file and stdin ConfigurationBundle workflows.
- File and stdin workflows both work.
- `:end` terminates stdin paste mode.
- Bundle ordering does not control dependency resolution.
- Invalid final Resource leaves no earlier Resource behind.
- Same Bundle reapply produces `NO CHANGE`.
- `test`, `diff`, and `apply` independently validate input.
- Export omits secrets.
- Runtime activation failure restores previous state when rollback succeeds.
- Incomplete rollback is reported truthfully.

---

# 106. Quick-reference examples

## Block SSH from one source

Existing Remote Access mode is BLACKLIST:

```text
set remote-access block-partner-ssh source partner-office destination ubuntu-prod service ssh enabled
```

If this is the first Rule:

```text
set remote-access block-partner-ssh mode blacklist source partner-office destination ubuntu-prod service ssh enabled
```

---

## Allow only GitHub HTTPS

First Internet Access Rule:

```text
set internet-access github-https mode whitelist source office-network destination github service https enabled
```

---

## Create direct SSH Remote Service

On `ubuntu-prod`:

```text
set remote-service ssh-access destination this-host service ssh enabled
```

Optional unique HTTPS origin:

```text
set remote-service portal destination this-host service https hostname portal.example.net enabled
```

Enter `hostname none` to clear an assignment. The hostname-plus-allocated-port
endpoint remains available. In `single443` mode, shared-443 routing is disabled
by default and requires `remote_service_sni_enabled: true` plus a DNS control
hostname. When enabled, the project-owned frontend routes the assigned hostname
on shared TCP/443 by exact TLS SNI, preserving
end-to-end TLS to the Remote Service. DNS and the service certificate are
operator-managed. Unknown or absent SNI closes without HTTP fallback. In
`direct` mode the service uses its allocated public port. Applications that
set parent-domain cookies or redirect to a fixed origin still need their own
base-URL configuration.

---

## Create relayed PostgreSQL Remote Service

On `branch-gateway`:

```text
set remote-service internal-db-postgres destination internal-db service postgres enabled
```

---

## Create Fixed TCP service

On Server:

```text
set service-object legacy-db type fixed-tcp port 1521
```

On Relay Host:

```text
set remote-service legacy-db-access destination internal-db service legacy-db enabled
```

---

## Test Remote Access

```text
test remote-access source office-admin destination ubuntu-prod service ssh
```

---

## Temporarily disable Remote Access enforcement

```text
set remote-access disabled
```

Restore:

```text
set remote-access enabled
```

---

## Reset Remote Access policy completely

```text
unset remote-access policy
```

---

## one-shot CLI partial edit of existing Rule

```text
set remote-access block-partner-ssh disabled
```

Only the enabled state changes.

---

## Test ConfigurationBundle from stdin

```text
test configuration -
```

Paste raw YAML and finish with:

```text
:end
```

---

## Diff ConfigurationBundle

```text
system diff configuration -
```

---

## Apply ConfigurationBundle

```text
system apply configuration -
```

Apply always re-validates the pasted Bundle and current authoritative state.

---

# 107. Final design statement

DRLink CLI v2.4 is built around one consistent operating model:

```text
Objects define reusable selectors and services.

Remote Services provide real connectivity.

Access Policies decide whether that connectivity or AI permission is allowed.

BLACKLIST defines blocks.
WHITELIST defines allows.

Human operators use Guided Wizards.

AI uses complete one-shot CLI for one Resource.

AI uses ConfigurationBundle for multiple dependent Resources.

Server and Agent configuration remain separate atomic contexts.
Agent Remote Service create/edit remains valid during temporary Server disconnect when local dependency validation succeeds; runtime endpoint allocation/activation may remain DEGRADED until reconnect.

All paths converge on the same validation, security-impact, transaction,
runtime activation, verification, audit, and final state.
```

This is the canonical CLI and AI-configuration behavior for Data Relay Link v2.4.
