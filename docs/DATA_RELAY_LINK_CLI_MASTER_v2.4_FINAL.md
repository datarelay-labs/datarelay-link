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

A new web service is published by hostname (section on hostname publishing below). Any Remote Service on a public port
may also have an optional public service hostname: a fully qualified DNS name owned by that service. Configure DNS and a
matching backend certificate for it yourself. The Server keeps the public port and relays the TLS stream without
terminating or rewriting it. Apps that set parent-domain cookies or redirect to a fixed origin may need their own
base-URL configuration.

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

## 2.4 Agent-local customer proxy (owner decision 2026-12-11)

The Server Enrollment wizard asks for an optional customer HTTP CONNECT proxy URL, default none. Initial native downloader uses the selected proxy; preserve the eight-character short entry and default command, only add the explicit downloader proxy option for selected hosts. Authentication is entered locally, not embedded in command/URL. Per-Agent local setting applies to Bootstrap, install/update, management, FRP control and survives restart/synchronize. No Server/OS-wide settings, no other application or local target traffic changes. Add only Agent `set proxy <URL>`, `show proxy`, `unset proxy`; extend status/diagnostics without credentials; existing remote-service and update grammar unchanged. No separate AI/MCP mutation surface in this scope. Reuse existing Controlled Egress engine for installer requests with authenticated expiring install/update grant; OS package manager resolves dependencies. No new proxy engine or package management. See [CLI Reference](CLI_REFERENCE.md), [Zero-Touch](ZERO_TOUCH_REGRESSION_CONTROL.md) and roadmap IE/AP.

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

Managed Services and Remote Service inspection displays a client-ready public connection: SSH command with `<username>`, HTTP/HTTPS URL with the allocated public port or configured public-scheme FQDN, RDP command, or generic host:port. A URL shown as proposed is not confirmed from outside yet: with `UNVERIFIED` the Server already serves the hostname, with `PENDING_INGRESS` it does not. Statuses remain authoritative. Standard origin-port hints are display-only for legacy unclassified TCP; they must not classify Service Objects or change publication behavior.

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
| `0` | Go back to the previous menu. In a Wizard, `0` goes to the previous step when one exists; at the first step it cancels the Wizard. `c` / `cancel` always cancel. In a text prompt, `0` cancels the current entry; nothing is applied. |
| top-level menu `0` | There is no previous menu. The CLI says so ("this is the top menu, enter N to exit") and stays; it never exits silently. |
| empty line | The documented default in a prompt that shows `[default]`. Without a default a Wizard asks the question again; any other text prompt cancels. |

Every Wizard step — including the guided steps of `drlink set enrollment ...` and the Server and
Agent menus — shows help for that step on `?` ("Current step: <step name>") and stays on
it. A numbered step accepts only the listed numbers and answers anything else with
`ERROR: select 1-N (? for help, 0 to cancel)`; it never falls back to a default
silently. A yes/no step accepts only `y`, `yes`, `n` or `no` (an empty line uses the
default shown in `[ ]`). `0` goes back one step when possible; at the first step it cancels with `Cancelled. No changes were applied.`. `c` / `cancel` always cancel.
End of input (Ctrl-D) inside a Wizard says `End of input. Cancelled.` and `No changes were applied.`; at a menu it says `End of input. Leaving the menu.` once and exits with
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


The combined setup reuses valid TLS and reviews local execution eligibility after TLS readiness. The operator approves existing eligible accounts, including root only explicitly; preparation of the optional nonprivileged workspace does not grant AI access. The AI Access rule selects the authorized account subset and its default. See the canonical execution-account contract; a Managed Host has its own approval, recorded there.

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

An unauthenticated AI request is never allowed, whatever the state of the plane.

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

ACCESS
├── ON
└── STOPPED                (DENY ALL)

ENFORCEMENT
├── ENABLED
└── BYPASSED               (ALLOW ALL; Remote Access only)
```

Every plane denies by default: without a policy, and while it is stopped. Remote Access can be opened to everyone, but only by an explicit bypass, and unsupported/invalid policy modes fail closed.

---

# 15. Initial state

Immediately after installation, before an Access Policy has been configured:

```text
Remote Access   No Policy → DENY
Internet Access No Policy → DENY
AI Access       No Policy → DENY (authentication is still required)
```

The CLI must communicate these plane-specific defaults clearly.

Example first screen:

```text
Data Relay Link

Access policies:
  Remote Access   — no policy; DENY ALL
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
The reset removes its Rules: sudo drlink unset remote-access policy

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

A Managed Host as Remote Access source means this host only. The Rule is refused when the Server knows no address of the host, or when another Managed Host has the same address and is not a source of the Rule too. A Rule that becomes ambiguous after it was stored allows nothing from that address; `show status` and `test remote-access` say so. Only an IP/CIDR Network Object allows an address with everything behind it.

A selector for a Managed Host is its complete Host ID, or a name (Network Object name, label or OS hostname) or a beginning of the Host ID with at least 8 characters that stands for this host only. A selector that stands for several hosts is refused with their complete Host IDs.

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

Effect (Remote Access: who may connect to Remote Services):
  This rule blocks matching access.
  Other active rules still apply.
  Access that matches no active rule is allowed by default.

1) Apply
2) Edit
3) Cancel
```

In WHITELIST mode:

```text
Effect (Remote Access: who may connect to Remote Services):
  This rule allows matching access.
  Other active rules still apply.
  Access that matches no active rule is denied by default.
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

Source       [office]        Enter keeps it
Destination  [ubuntu-prod]   Enter keeps it
Service      [ssh]           Enter keeps it
Enabled      [Y/n]
Review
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

# 28. Stop a plane, or bypass its Rules

Stop a plane:

```text
set remote-access disabled
set internet-access disabled
set ai-access disabled
```

Ignore the Rules of Remote Access, and enforce them again:

```text
set remote-access enforcement bypass
set remote-access enforcement enforce
```

Effect:

```text
Stopped (every plane)
  Mode/Rules preserved
  Access STOPPED
  Effective policy → DENY ALL

Bypassed (Remote Access only)
  Mode/Rules preserved
  Access ON, Enforcement BYPASSED
  Effective policy → ALLOW ALL
```

Stopping Remote Access also ends its open connections. The bypass is an explicit access-broadening operation and requires a strong confirmation because every enabled Remote Service becomes reachable from any network source that can reach its public endpoint.

`disabled` means the plane is shut fail-closed. Re-enabling a WHITELIST with enabled Rules may broaden access and therefore receives normal security-impact confirmation. Authentication remains mandatory for AI Access regardless of enforcement state.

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

Remote Access   → No Policy / DENY ALL
Internet Access → No Policy / DENY ALL
AI Access       → No Policy / DENY ALL
```

Reset is destructive and requires explicit confirmation. Every plane denies everything after a reset, and the open connections of Remote Access end.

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
Endpoint    : drlink.example:6001

Connection:
  ssh -p 6001 user@drlink.example
```

one-shot CLI in Agent context:

```text
set remote-service ssh-access destination this-host service ssh enabled

```

`SERVICE` is a Server-defined TCP or Fixed TCP Service Object. The Server owns endpoint allocation/reservation; the Agent does not choose the public endpoint port.

The Agent Host accepts `this-host` or a registered Network Object / supported Managed Host name as the destination. A literal IP or FQDN must first be registered as a Network Object on the Server, then synchronized to the Agent; the Agent never creates Server-owned objects. A new Remote Service name creates a service; an existing name opens its edit Wizard and Review shows Before / After.

---

## 32.1 HTTP/HTTPS publication by hostname

### Server, once

```text
set server publication-domain remote.example.com
set server web-publishing enabled review
set server web-publishing enabled
system certificate remote-service wildcard set cloudflare
```

`set server publication-domain` prints the one DNS record that all names need and what DNS answers now:

```text
*.remote.example.com.  A  203.0.113.10
```

The administrator makes that record once. The product never changes an address record. `system diagnostics` checks
the record, the certificate and every published name again at any time.

Enabling needs the `single443` deployment, the nginx stream module with `ssl_preread` and systemd 239 or newer.
TCP/443 is shared with the existing services. TCP/80 is used for plain HTTP names, redirects and HTTP-01 when no
other program holds it; otherwise names are served by HTTPS only and the command says so. Existing Port services keep
their endpoints. `set server web-publishing disabled` ends the connections of published names and keeps their settings.

### Publish

```text
set service-object web8080 type tcp port 8080 application http
set remote-service portal service web8080 enabled
set remote-service portal hostname shop
set remote-service portal hostname app.example.org
set remote-service portal hostname auto
set managed-host branch remote-service portal service web8080 enabled
show managed-host branch remote-services
```

A **new** Remote Service whose Service Object says `application http` or `https` is published by hostname. This is the
same on Linux, macOS and Windows Agents, on the Server, in the Wizard and in a ConfigurationBundle.
`publication port` asks for a Port instead. Services that exist, Service Objects without an application, and other TCP
services keep their Port. A `hostname` on a new web service never turns it into a Port service. When the Server does
not answer, a new web service is refused instead of being given a Port that nobody asked for.

`public-scheme http|https`, `tls server|passthrough`, `origin-host`, `origin-tls-name` and `origin-trust` are optional.
An HTTPS target needs a CA stored with `system certificate remote-service import-origin-trust <NAME> <CA>`; its
certificate is verified against exactly that CA and name.

### The name

| `hostname` | Result |
|---|---|
| left out, or `auto` | `<Managed Host name>-<Remote Service name>.<publication-domain>` |
| `shop` (one label) | `shop.<publication-domain>` |
| `app.example.org` | exactly this name |

- Automatic names are lower case; other characters become a hyphen; a label has at most 63 characters. `linux114` and
  `web` give `linux114-web.remote.example.com`. A name in use gets `-2`, `-3` and so on.
- In use means: another Remote Service, a name that is being replaced, a name or service of this Server, an operator's
  own nginx virtual host, or a DNS record of its own that points to another server. A record for `www` elsewhere is
  never taken over automatically. An operator may still choose such a name and is told what to correct.
- The Server alone gives names, inside the transaction that stores them. Two requests at the same time get two names.
- A name that was given stays. Renaming the Managed Host or the Remote Service, or another service that ends, changes
  no existing URL.
- The Wizard shows the name before anything is applied, and `Edit` changes it. The service ID, the Rules, the Agent
  connection and the target do not depend on the name.

### What the status means

| Status | Meaning |
|---|---|
| `INGRESS_READY` | a check from outside, by the public name, has reached the service |
| `UNVERIFIED` | the Server admits visitors and the Agent is connected, but the name was not confirmed from outside |
| `PENDING_INGRESS` | the Server does not serve the name yet; it shows why |
| `DISABLED` | the owner has switched the service off |

The line `From outside` tells the result of that check. It follows DNS, connects, compares the certificate and asks for an
answer:

| From outside | Meaning |
|---|---|
| verified from DNS to the service | visitors can use it; only now the address is shown as `Endpoint` |
| DNS is not set / DNS points elsewhere / DNS does not answer | the DNS record is missing, wrong or cannot be read |
| not reachable | the public port does not lead to this Server |
| TLS fails | the certificate that visitors get is not the one for this name |
| not confirmed | the Rules do not allow this Server itself; one visit from an allowed address confirms the name |
| the service does not answer | the way is right; the target is not |

A name whose DNS is wrong affects no other name, Agent or Port.

### Change the name

`set remote-service <NAME> hostname <NAME|FQDN|auto>` keeps the old hostname in service, with all its connections, until
the new one is verified from outside. Then the old one is withdrawn. Setting the old name again takes the change back.
Until then the old name stays reserved. Nothing else is restarted.

### Move a service between a Port and a hostname

```text
set managed-host <HOST> remote-service <NAME> move start [hostname <NAME|FQDN|auto>]
set managed-host <HOST> remote-service <NAME> move start publication port
show managed-host <HOST> remote-services moves
set managed-host <HOST> remote-service <NAME> move finish
set managed-host <HOST> remote-service <NAME> move cancel
```

The old address works until the new one is verified, in both directions. The service keeps its identity, its destination
and the Remote Access Rules that apply to it.

To a hostname: after `start` both the Port and the hostname work. `finish` is refused until the hostname is verified
from outside; it then releases the Port once the Agent has removed it, and the hostname keeps its connections. `cancel`
withdraws the hostname and leaves the Port as it was, also after a `finish` that the Agent has not received yet.

To a Port: after `start` the Agent opens a Port of the pool; until it has done so only the hostname works. When the Agent
cannot do it, `moves` shows why and `start` asks again. `finish` is refused until the Port is verified: the Agent confirms
it, and this Server gets an answer of the service through it, or the policy has just let a visitor in where it does not
let this Server in. It then withdraws the hostname. `cancel` keeps the hostname, and the Agent removes the Port. An Agent
of an earlier 2.4 build has to be updated first.

### Certificates

One wildcard certificate for all names, obtained and renewed automatically:

```text
system certificate remote-service wildcard set cloudflare [staging]
system certificate remote-service wildcard status
system certificate remote-service wildcard check
system certificate remote-service wildcard renew
system certificate remote-service wildcard remove
```

`set` asks for a Cloudflare API token without echo, or reads one line from standard input. The token is never an
argument. It needs **Zone > Zone > Read** and **Zone > DNS > Edit**, for this one zone. The token is tried with one
temporary record before it is stored. The Server proves the domain with a TXT record at `_acme-challenge`, which it
removes again; it touches no other record. `staging` uses the test authority, whose certificates browsers do not trust.
The certificate is renewed 30 days before it ends. A failure keeps the present certificate, is shown by `status` with
its cause, and is tried again after 5 minutes, 15 minutes, 1 hour, 4 hours and then daily, or when the provider's limit
ends. `remove` forgets the token; the certificate stays in use until it ends.

Certificates for single names, and other certificate authorities:

```text
system certificate remote-service status
system certificate remote-service issue <FQDN> [auto-renew]
system certificate remote-service renew <FQDN> <REVISION> [auto-renew]
system certificate remote-service import <CERT> <KEY> [CHAIN]
system certificate remote-service rollback <SCOPE> <REVISION>
system certificate remote-service revoke <SCOPE> <REVISION>
```

- A certificate for exactly one name comes before a wildcard. When it is expired, withdrawn or damaged, the name is
  refused; a wildcard does not stand in for it.
- A wildcard covers one label: `*.remote.example.com` covers `a.remote.example.com`, not `a.b.remote.example.com`.
- A name that nobody published, a name of another Agent, and a Host that differs from the TLS name are refused.
- Import, renewal and rollback take effect at once and keep existing connections. `revoke` stops using a certificate
  here and removes its key; it does not revoke it at the CA.
- `issue` uses HTTP-01, so TCP/80 must reach this Server.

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
Endpoint    : drlink.example:6002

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
ssh-access   ubuntu-prod   ssh       drlink.example:6001      HEALTHY
```

Relay example:

```text
show managed-host branch-gateway remote-services
```

```text
NAME                  DESTINATION   SERVICE    ENDPOINT                 STATUS
internal-db-postgres  internal-db   postgres   drlink.example:6002      DEGRADED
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
only TCP/Fixed TCP Service Objects, may create a missing Service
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
enables automatic startup and starts the Agent. An interrupted `system pause`
leaves the Agent paused; run `system resume` to start it again. Inspect `show
status` after a runtime change.

Agent Host local commands:

```text
set proxy <URL|none>
show proxy
unset proxy
system execution configure|status|withdraw
system autostart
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

On the Windows Agent, `help show`, `help set`, `help unset`, and `help test`
print their command-specific guidance. Missing required operands return exit
code 2 with usage guidance.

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

All `show` commands, `system version`, `system revisions` and the certificate status commands take `--json` at the end.

The public reference also includes these command families (the command catalog is the complete grammar):

```text
show managed-services
set server publication-domain <FQDN>
unset server publication-domain
set server web-publishing enabled [review]
set server web-publishing disabled
set managed-host <HOST> remote-service <NAME> move start [hostname <NAME|FQDN|auto>]
set managed-host <HOST> remote-service <NAME> move start publication port
set managed-host <HOST> remote-service <NAME> move verify
set managed-host <HOST> remote-service <NAME> move finish|cancel|recover
show managed-host <HOST> remote-services moves
system restore <FILE> withdraw-execution
```

A command that asks takes `--yes`, except the ones that ask only in a terminal (CLI Reference, Automation).
A Rule takes `expires`, and an AI Access Rule also `job-timeout <SECONDS|inherit>`.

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

AI Access log entries keep the authorization `Result` separate from `Execution`. Command executions include their
completion state and exit code when known; file and information operations have no exit code.

---

## 49.2 Set

A command without its values opens a Wizard on a terminal; the complete one-line forms stay as they are. In every
Wizard `?` explains the question, `0` goes one step back (and leaves at the first one), and `cancel` ends it. A wrong
value is asked again and keeps the other answers. Nothing is stored before **Apply** in the Review, and **Edit** there
changes one value. What exists is chosen from a list; no internal ID is typed. Two parts take effect where they are
confirmed, because the rest needs them, and say so: preparing web publishing, and storing the CA of an application.

| Command | Wizard |
|---|---|
| `set enrollment zero-touch` | Platform, host name, description, customer proxy, validity, optional Remote Services, Review |
| `set managed-host`, `set managed-host <HOST>` | Add, change and delete services; Port to hostname and back; groups; details; retirement |
| `system certificate` | Certificates of the MCP Server, of all names (wildcard) and of single names; Origin Trust; checks |
| `set server` | Public hostname, bootstrap hostname, publication domain, web publishing |
| `system execution` | The account of this host that AI commands may use |
| `set ai-access`, `set ai-access <RULE>` | AI Identity, Access Target, Permissions, Run As, Review |
| `set <resource>`, `unset <resource>` | Choose an existing one from the list, or name a new one |

```text
set enrollment zero-touch
set enrollment manual
set enrollment bulk

set server
set server public-hostname <FQDN>
set server bootstrap-hostname <FQDN>

set managed-host-group <GROUP>
set managed-host
set managed-host <HOST>
set managed-host <HOST> group <GROUP>

set network-object <OBJECT>
set network-group <GROUP>

set service-object <SERVICE>
set service-group <GROUP>

set remote-access <RULE>
set remote-access enabled
set remote-access disabled
set remote-access enforcement bypass
set remote-access enforcement enforce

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

Human invocation enters Guided Create/Edit unless a complete one-shot form is supplied. Bootstrap hostname inherits public hostname and retains the enrollment HTTPS port unless explicitly configured; if both are unset, use the enrollment HTTPS authority. Installer sources are automatic qualified Server-local artifacts. Server settings remain action-first under `set server ...` / `unset server ...`; the guided placement for ordinary Server settings is System → Server Settings. MCP Server Settings has its single guided entry under AI Access; explicit TLS intent is also under `set mcp-server <SETTING> <VALUE>`.

A **Managed Host Group** is an inventory grouping for registered Managed Hosts and may be selected by AI Access Rules; membership is resolved for each access evaluation, so membership changes alter the Hosts reachable through those Rules. It is not a **Network Group**, which is a policy selector built from Network Objects. Membership changes do not retire a host, alter Remote Services, reallocate public ports, or mutate Network Group policy state.

---

## 49.3 Unset

```text
unset managed-host <HOST>
unset managed-host <HOST> group <GROUP>
unset managed-host <HOST> remote-service <NAME>
unset managed-host <HOST> remote-service-request <NAME>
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

`unset mcp-server` clears TLS intent and removes the active public MCP route while retaining DRLink-owned certificate and ACME account material. Active MCP/OAuth connections may be interrupted; the explicit command approves this change without an additional confirmation prompt. Check `system certificate status` and `system diagnostics mcp` afterward. `unset mcp-server purge` removes that retained material after y/N confirmation; `--yes` at the end answers it, and without an answer nothing is removed.

`unset enrollment <ENROLLMENT>`, `unset network-object`, `unset network-group`, `unset service-object`, `unset service-group`, `unset permission-object`, `unset permission-group`, and `unset ai-identity` are destructive lifecycle operations and require explicit `y/N` confirmation after existence/reference validation. Default is No and cancellation applies no change. These are normal `y_n` flows rather than TTY-only flows, so controlled automation may provide `y`/`yes` on stdin; `--yes` at the end of the command answers the same question. No environment variable does. Policy Rule deletion uses effect-aware `conditional_y_n`: confirmation is required when the calculated change broadens or materially narrows access, while full `unset <plane>-access policy` reset always requires explicit confirmation.

Bare `unset managed-host <HOST>` remains the reference-safe Managed Host retirement operation with explicit y/N confirmation. `unset managed-host <HOST> group <GROUP>` removes only inventory membership; the explicit command approves this metadata edit without an additional prompt. `unset managed-host-group <GROUP>` requires y/N confirmation, or `--yes` at the end.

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

system backup [FILE] [encrypted]
system backup validate <FILE>
system restore <FILE>

system export configuration <FILE>

system diff configuration <FILE|->
system apply configuration <FILE|->

system certificate
system certificate issue
system certificate import <CERT> <KEY> [CHAIN]
system certificate renew
system certificate status
system certificate preflight


system update product
system update engine
system update check-engine
system update check-rollback
system update rollback
system execution
system execution exception
system support-bundle
system uninstall
```

`system update check-rollback` shows whether the last product update can be undone,
and `system update rollback` undoes it after y/N confirmation. `system execution
[status|configure|withdraw]` reviews, approves or withdraws the local OS accounts
that AI commands may use; it is available on Server and Agent. It recommends the ordinary account that runs it, with its own home directory;
another existing user, or Advanced for several accounts, other directories or an administrator account, can be
chosen. Installing an Agent with an Enrollment Code at a terminal offers the same setup after the installation has ended; a Zero-Touch enrollment never asks and names the command. root is never recommended, and nothing
is approved without a terminal. An approval stays through restarts and updates.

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
│   ├── Create or edit Network Object
│   ├── Delete Network Object
│   ├── Network Groups
│   ├── Create or edit Network Group
│   └── Delete Network Group
│
├── 3. Service Objects
│   ├── Service Objects
│   ├── Create or edit Service Object
│   ├── Delete Service Object
│   ├── Service Groups
│   ├── Create or edit Service Group
│   └── Delete Service Group
│
├── 4. Remote Access
│   ├── Rules
│   ├── Create or edit Remote Access rule
│   ├── Delete Remote Access rule
│   ├── Apply access rules
│   ├── Block all remote connections
│   ├── Allow all connections (ignore access rules)
│   └── Test / Explain
│
├── 5. Internet Access
│   ├── Rules
│   ├── Create or edit Internet Access rule
│   ├── Delete Internet Access rule
│   ├── Start Internet Access
│   ├── Stop Internet Access (DENY ALL)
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
│   │   ├── Create or edit Permission Object
│   │   ├── Delete Permission Object
│   │   ├── Permission Groups
│   │   ├── Create or edit Permission Group
│   │   └── Delete Permission Group
│   ├── Start AI Access
│   ├── Stop AI Access (DENY ALL)
│   ├── Access Log
│   └── Test / Explain
│
├── 7. System
│   ├── Status
│   ├── Local execution approval
│   ├── Server Settings
│   ├── Backup & Restore
│   │   ├── Create backup
│   │   ├── Validate backup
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
│
├── 8. Help
└── 9. Exit
```

---

# 51. Agent Host local menu

```text
Data Relay Link — Agent Host
├── 1. Remote Services
│   ├── List Remote Services
│   ├── Create or change Remote Service
│   └── Delete Remote Service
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
│   ├── AI execution on this host
│   │   ├── Show the state
│   │   ├── Stop AI commands on this host
│   │   └── Lift the stop of this host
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
return Remote Access to initial No Policy / DENY ALL state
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
Export creates a new file and refuses to replace an existing file or symlink.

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

An answer belongs to the state that its question showed. When somebody else changes the same definition, or anything that
the question was about, before `y` is entered, nothing is changed and the command says so. One question shows every effect
of one command.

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

`set enrollment zero-touch` asks for the platform, the host name, a description, a customer proxy and how long the command is
valid, and then for the Remote Services: SSH, HTTP, HTTPS, RDP (Windows) or any TCP port, one or several at once. SSH,
RDP and TCP services get a Port of the Server. HTTP and HTTPS services get a hostname below the publication domain,
`<host>-<service>.<publication domain>`, or a name of your choice under Edit; a Port is an explicit choice for them.
When web publishing is off or no publication domain is set, the Wizard says so and offers to set it up, to use a Port,
or to keep the hostnames for later. The Review shows the address of each service, whether its name resolves to this
Server, whether a certificate covers it and what is still to do. The names are given when the host enrolls. A name that
is not served yet stays reserved, and `show managed-services` says why and what to run. A command issued by an earlier
version keeps working.

Choose **No Remote Service (management and AI only)** to enroll a host without
publishing a service. If the wizard configures publication settings and is
cancelled before issuing an enrollment, it reports those settings because they
already took effect. Remote Access source selection explains that a Managed
Host address selects every Host at that address; choose an IP/CIDR Network
Object explicitly for a range. Apply refuses changed definitions from the
Review. Use a complete Host ID for follow-up commands when a name is ambiguous.

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-11-25).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. No preinstalled DataRelay software, inline configuration, separate enrollment ID, or installer body in the customer command. The first download does not check the certificate of the Server (owner decision 2026-12-31); every later stage checks it. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code. See `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for exact target templates, the automatic first-claim policy, the explicit initial-transport risk and actual acceptance status. This is a design target, not installed-product qualification.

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
Endpoint : remote.example:6001

Connection:
  ssh -p 6001 <username>@remote.example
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
Effect (Remote Access: who may connect to Remote Services):
This rule blocks matching access.
Other active rules still apply.
Access that matches no active rule is allowed by default.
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

User temporarily bypasses the Rules:

```text
set remote-access enforcement bypass
```

Expected:

```text
Mode        : WHITELIST
Access      : ON
Enforcement : BYPASSED (ALLOW ALL; saved Rules are ignored)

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
Endpoint : drlink.example:6002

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
drlink.example:6002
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
Endpoint       : drlink.example:6001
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

Use `set mcp-server` for endpoint/TLS and local execution readiness, then `set ai-identity` for verified authentication; reuse ready TLS. Then `set ai-access`. No mode prompt (WHITELIST only), no mandatory custom Permission Object and no second account wizard:

1. **AI Identity.** Only a connected and verified one can get access. Without one the Wizard connects it first and then
   goes on; a sign-in that is cancelled or fails creates no Rule.
2. **Access Target.** This DRLink Server (MCP Server); All Trusted Managed Hosts, present and future, without this
   Server; an Individual Managed Host; or a Managed Host Group, which can be made here with its hosts. A Rule of a group
   covers its members at the time of each call: membership changes access, and the Rule stays as it is.
3. **Permissions.** Read Only (host information, processes, files); Run Commands (also run commands); Run Commands &
   Manage Files (also write, upload, download and delete); or Custom, with single permissions or a stored Permission
   Object or Group.
4. **Run As.** For a group or all hosts it is the default account approved for each host. For one host it is that
   default or one approved account; for this Server one of its own approved accounts. It is asked only where there is a
   choice. An administrator account is used only when a Rule for that one host names it.
   Where no account is approved for a chosen host yet, the Wizard offers to approve one in passing.
5. **How long it is valid.** Permanent, 1 hour, 24 hours, 7 days or another time. Every new Rule says so; a changed Rule
   shows its present setting, and Enter keeps it. The Review shows the end that Apply stores.
6. **Review** with a suggested Rule name, then Apply. Paths, further accounts and the job limit are under Edit.

File access is limited to the directories that were approved on this Server for the account that runs on each host. The Rule stores `/**` for
that, and at each operation the Server and the host compare the path with the approval of that account on that host: two
hosts of one Rule open different directories, a changed approval takes effect without a change of the Rule, and a host
without an approval opens nothing. Paths written in the Rule can only narrow this. They do not confine a command, which
has all rights of its account.

`show ai-access`, `show ai-access <RULE>`, `show ai-identity <NAME>`, `show managed-host <HOST>` and
`system diagnostics mcp` show for each host of a Rule the account that would run, one state, and the place and command
of the next step. `Not in effect` above the table means that the Rule itself opens nothing: the AI Identity is not
authenticated, the Rule is disabled or has expired, or AI Access enforcement is off.

| State | Meaning |
|---|---|
| `READY` | Everything reported is in place. Only a real operation proves that one works; the last one is shown below the table. |
| `NOT APPROVED`, `APPROVAL WITHDRAWN` | No account is approved for the host. Approve one here: `set managed-host <HOST>`, AI execution accounts. |
| `REFUSED BY THE HOST` | The host cannot carry out the approval, for example because an account or a directory is gone; the reason is named. |
| `BLOCKED ON THE HOST` | An administrator of the host stopped AI execution there. Only that host lifts it: `system execution configure`. |
| `ACCOUNT CHANGED` | The approved account is no longer the one that was approved; the reason is named. |
| `ACCOUNT NOT APPROVED`, `RULE NAMES NO ACCOUNT` | The Rule and the approval have no account in common. |
| `DEFAULT ACCOUNT IS AN ADMINISTRATOR` | A Rule for several hosts, or for reading, does not use an administrator. |
| `NO COMMON DIRECTORY`, `START DIRECTORY NOT ALLOWED` | The paths of the Rule do not fit the approved directories. |
| `HOST OFFLINE`, `WAITING FOR THE AGENT`, `AGENT UPDATE REQUIRED` | The host or its Agent cannot run it now. |
| `WINDOWS NEEDS ITS OWN RULE`, `NOT SUPPORTED ON MACOS` | Windows runs operations as the Agent's own account; macOS runs none. |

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
Endpoint       : drlink.example:6001
Status         : HEALTHY
```

Agent loses connectivity.

Expected:

```text
Status         : DEGRADED
Endpoint       : drlink.example:6001
Port reservation retained
```

Agent reconnects.

Expected:

```text
Status         : HEALTHY
Endpoint       : drlink.example:6001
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
→ DENY ALL on every plane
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
Plane stopped
→ DENY ALL on every plane
→ saved Mode/Rules preserved

Remote Access Rules bypassed
→ ALLOW ALL
→ saved Mode/Rules preserved
```

```text
Policy Reset
→ Mode removed
→ Rules removed
→ DENY ALL on every plane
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
- Every plane starts at DENY ALL. The first guided publication asks who may connect: the sources of an Access Rule, or everyone. Internet Access and AI Access start to allow only by their WHITELIST Rules.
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
- The Server shows the Remote Services of its Agents, and changes one by a request that the Agent applies (`set managed-host <HOST> remote-service`).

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

Enter `hostname none` clears the hostname from a Port service. A Port service is reached by its hostname plus its allocated port, and its backend terminates TLS. By contrast, a hostname-published HTTPS Service is reached by its FQDN on TCP/443 and uses the configured web-publishing TLS mode (Server termination by default); its HTTPS origin must pass the configured origin-trust check. DNS and backend certificates are operator-managed. Names on TCP/443 are
served by web publishing (section 32.1). Applications that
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

## Temporarily bypass the Remote Access Rules

```text
set remote-access enforcement bypass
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
