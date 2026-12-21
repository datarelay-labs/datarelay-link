# Data Relay Link v2.4.0 — Internal Control Plane Architecture

> **Document role:** Current internal implementation/schema reference
> **Status:** Current architecture; public contract is defined by the Product Master and CLI Master
> **Product:** Data Relay Link
> **Public SSOT:** `PRODUCT_MASTER.md` + `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`
> **Important:** Internal table/helper names such as `managed_endpoints`, `published_services`, `service_presets`, and `ai_principals` are storage/compatibility names only. They are not public v2.4 product nouns.


## Unified Execution Identity (UEI target)

**2026-12-16 owner decision; UEI-1 architecture selection and detailed contract, implementation not started.** [P0 roadmap](DATA_RELAY_ROADMAP.md#p0-unified-execution-identity-uei--owner-decision-2026-12-16), [user contract](AI_ACCESS_MCP.md#41-canonical-execution-account-contract). Preserve the existing Python policy/state authority and native worker boundary; neither an additional IAM subsystem nor a blanket language migration is admitted.

### Existing source and privilege-boundary evidence

| Component | Reuse / required integration |
|---|---|
| `drlink_v24.resolve_ai_execution_grant` and AI Access | Complete identity/target/capability/account/path grant from one SQL snapshot; extend the target eligibility contract, not a second rule engine. |
| `drlink_mcp_full_control.Account`, configured account resolution, `launch_options`, environment and native child capture | Existing POSIX account drop with real UID/GID/supplementary groups, selected HOME and sanitized environment; extract the shared contract, eliminate implicit Agent identity execution. |
| `native/drlink-mcp-server/src/file_worker.rs`, runtime file/process I/O and direct process read | Reuse NRA-4A worker; no listener, account switch, policy engine or command runner inside the file worker. Same-account Python compatibility only if qualified and equally fenced. |
| `drlink_ai_agent` and `drlink_agent_jobs.JobSupervisor` | Preserve signed claim/complete and durable job identity/attempt/cursor/timeout state; replace direct inherited-identity execution paths and bind original account to all actions and recovery. |
| `drlink_mcp_bridge.sweep_managed_jobs` / native Server grant monitor | Reuse existing reauthorization and cancellation; add independently enforced target-local expiry and native descendant containment, not reliance on a connected Server or client polling. |
| Windows native executor / Job Object; macOS POSIX runtime | Retain existing platform boundaries; no Windows or macOS capability claim before actual native evidence. |

Existing integrated checkpoint `3c720e80` and reviewed PR heads: #337 `13325be5`, #348 `57d6d0b6`, #349 `3a8e0bb6`, #355 `85fa8fa0`. The latter two have newer local worktree commits. Local NRA `2e7207f7` preserves broker and deferred-request cleanup ownership; local MCP `83d966b8` includes profile-consistency-gated account discovery, bounded allowlisted running-profile parsing, optional default-directory migration and pinned-preview upgrade refusal. Read their deltas and preserve these semantics in the existing integration lane; do not duplicate or merge their active worktrees without coordination. All four PRs remain open; skipped/cancelled/failed checks are not PASS. Current `client/drlink-ai-agent.service` lacks a User setting and direct Agent subprocess paths inherit the service account; `server/drlink-mcp-bridge.service` explicitly uses root. The existing Rust file worker assumes the parent already selected and authorized the OS account.

| Boundary option | Code/OS comparison and disposition |
|---|---|
| Existing privileged management owner + account-scoped native launcher | **Selected for UEI integration.** Retain the existing management owner and single authorization/JobSupervisor authority. Command, file and process execution occurs only after OS account selection in a child/native worker. Management state, keys and terminal receipts stay owner-controlled. Native fixtures prove the current account drop, private IPC and OS containment primitives; the full integrated boundary remains to be implemented. |
| Unprivileged Agent + new minimal privileged helper | Not selected for this integration. The current private IPC is 0700/0600 and requires same effective UID (SO_PEERCRED); a nonprivileged caller is rejected even when a disposable fixture socket is reachable. A cross-UID helper would require a new independently authenticated privilege protocol and ownership/recovery boundary, not merely a service-user switch. No actual cross-UID helper exists in the inspected code. Do not claim it was implemented or benchmarked. Revisit only with concrete evidence that the existing restricted management boundary cannot satisfy the security contract. |

The selected structure is not a claim that a privileged network-facing management process is immune to compromise. Keep authenticated bounded transport and dispatch at the existing management boundary, never evaluate arbitrary user shell/file actions in its process, and do not open a general privileged IPC endpoint. Minimize child-inherited descriptors and environment. A workload with actual OS administrative or escalation rights can administer the host and Link; no isolation from such authority is promised. The owner-approved account is not the Agent service user.

**Actual Linux design evidence:** account fixture `sj_c46a4d8121c4bc4733def0fdbee0cb23` passed at `3c720e80` (selected UID/GID, groups, HOME, file ownership, Git init, protected dummy file denial, sanitized environment, cross-UID launch denial). Account has supplementary sudo/adm and other privileged-admin groups; no actual escalation or GitHub authentication was tested. IPC fixture `sj_a558e15f5c7b824791fedaeab37d3c53` at `cdc1c926`: same-UID existing runtime call passes, nonowner cannot reach private socket, nonowner rejected by existing peer credential check even with deliberately reachable *temporary* socket. Existing JobSupervisor shell-wrapper fails to create exit receipt as the selected unprivileged account in owner-private state directory. Therefore preserve owner-held durable metadata and have the existing supervisor record authenticated native outcome, not child-written exit files or chown. Native fixture `sj_ff1036e1b6f79ee8a43396544a06efbd`: existing process-group kill leaves a separately sessioned fixture child alive; systemd transient unit with selected account and control-group kill stops both parent and detached child on fixed local expiry (4.12 s observed). The attempted live RuntimeMaxSec update was rejected by systemd 255 (`Cannot set property RuntimeMaxUSec, or unknown property`, `sj_992ca0622ce3df18cf00d012b03676c7`). Do not design renewable leases around that unsupported mutation. Owner-watchdog and BindsTo fixture `sj_02a48520447eb4390e5224862d340fc7`: main-process notify watchdog expiry stopped dependent selected-account job (6.3 s observed). These are isolated native primitives, not installed UEI, actual-user or performance evidence. All temporary units were stopped; no installed services or accounts were changed.

### Common execution contract and transition

The Server resolves the authenticated AI Identity and one complete matching AI Access Rule; the target independently resolves the locally approved existing default or explicit allowed account and checks live identity, capabilities, direct-file limits and grant freshness. One account binding and operation/attempt identity governs Command, File, Process, Async Job and Restart Recovery. Internal signed claims bind target enrollment, principal, rule revision/fingerprint, account generation (including OS identity and applicable groups), operation/operand, bounded local expiry and attempt; neither a model-supplied identity field nor an old Agent fallback grants authority. Do not expose these internal fields in ordinary user workflows. Policy edits, account deletion/recreation, group/default changes and unsupported peers fence new work. On grant expiry or revocation, deny future access, stop tracked descendants using a native OS boundary, and preserve terminal receipts. Restart must prove the exact process/account/containment generation or quarantine, never replay. Explicitly authorized administrators retain real OS administrative power; Link cannot promise isolation from an account that the OS allows to administer Link itself. Direct-file scopes are not a general shell sandbox.

Review one existing default at host setup. Extra accounts and administrator execution are opt-in. Existing AI Access rules reference the approved target default or restrict choices; ordinary calls omit run_as. Discovery returns identity-filtered account names and readiness; Job poll/input/stop cannot change the original account. No new IAM, vault, IdP, per-call approval, profile policy engine or separate permanent per-user worker. Linux native containment must be demonstrated against detached descendants, macOS/Windows must prove equivalent lifecycle on actual supported OS; unsupported paths deny. Preserve existing connectivity independently of execution. Versioned persisted state and mixed-version negotiation must enforce a non-widening execution floor on both sides, including upgrades, rollback and restore; old root/SYSTEM settings are not authority to grant a new default. No automatic replay or insecure downgrade. Exact public schema/catalog changes and complete generated-manifest validation follow design freeze; no speculative live tool advertisement.

### Implementation contract for UEI-2/3

- **Canonical configuration:** preserve existing explicit `execution: {default: NAME, accounts: [...]}` binding; add a distinct explicit host-default mode to the existing rule representation, not a second permission engine. Host-default rules select only the locally approved nonadministrative default, never an alternate or privileged account. A target-specific explicitly reviewed binding can select approved alternatives/admin accounts; both rule and target must authorize actual OS identity. A group host-default reference resolves separately for each eligible host; names never become a cross-host identity. Existing Server-self explicit defaults remain valid only under verified local eligibility. Absence, malformed data and unsupported negotiation deny account-bearing operations. No legacy inherited-service-identity grant, including old admin permissions. A host default change is one reviewed setup operation, invalidates old grants, and never auto-approves a new administrator. Read-only keeps the existing nonprivileged-reader and no-shell contract. Host-info metadata is separately authorized and must not imply execution readiness.
- **Execution identity and admission:** reuse `resolve_ai_execution_grant`, existing complete-rule references and signed Management API claim/complete; bind immutable enrollment, principal, rule revision, selected account identity and local approval generation, operation/operand and attempt to the same grant. Claim only with current compatible target readiness and exact snapshot; revalidate at native launch and on every continuation. The original attempt is never replayed. No public argument can supply internal grants, UID/GID/SID, identity, owner, expiry or a local profile. Direct-file operations validate scope and perform actual I/O under selected OS authority, not privileged parent I/O. The selected account's approved HOME/cwd, groups, native profile and existing Git config apply; do not import management credentials or descriptors. Explicit administrator eligibility is separate from ordinary defaults, including OS-native privileged identities that are not literally named root/SYSTEM.
- **Account lifecycle:** re-resolve current account and group/rights snapshot on admission, renewal and recovery. Persist approved generation and available OS/provider identity evidence; invalidate on observed deletion, replacement, UID/GID/SID/name, HOME, relevant group or account-source changes. For local POSIX accounts, use protected approval generation and conservative account-source change detection, not name/UID alone. When identity continuity cannot be established, deny until reapproved. Identical delete/recreate events invisible to the underlying OS/provider cannot be guaranteed detectable: document this limitation rather than invent an OS identity generation. Do not store passwords or copy credentials.
- **One lifecycle owner:** evolve existing `JobSupervisor` into shared execution lifecycle for Server-self and Managed Host; existing FullControlRuntime/API becomes compatibility adapter, not another authoritative job registry. Short synchronous commands/file/process workers use the same authorization and launch boundary and bounded I/O; existing native Rust worker remains one-shot account-scoped I/O, never a privileged RPC server. Job records and actual exit receipts are private to the existing management owner. Persist launch intent before native admission; bind exact native containment generation and process identity, reject stale receipts/PID reuse, retain output and timeout semantics. No child-written privileged metadata. Job polling/input/stop/recovery reuses the immutable original account and current entitlement.
- **Linux native lifecycle:** require nondelegated systemd/cgroup containment created before command start, fixed maximum job duration, control-group termination and verified terminal native result. Reuse existing management owner and its supervisor; locally enforce a renewable short authority lease using monotonic/boot-bound expiry and validated signed renewal with strictly advancing attempt/sequence. A native owner watchdog plus dependency-bound job units must stop workloads on supervisor failure/hang; watchdog heartbeat is tied to completed bounded checks of active grant/account/expiry state, not an independent unconditional timer. No post-launch cgroup move race, no editable job-control socket from execution account, no mutable RuntimeMaxSec renewal. On lost owner, terminate and reconcile known terminal/unknown state rather than replay. On transport reconnect, only still-current unexpired grants renew; expired or revoked work never restarts. UEI-3 must prove real offline expiry, renewal, watchdog failure and exact restart reconciliation; fixture timings are not a product SLA. OS-authorized administrators may bypass OS-level containment; this is outside guarantees against an ordinary nonprivileged workload.
- **Platform and migration:** Linux first, use existing native macOS/Windows executor/Job Object boundaries only where the OS can establish the approved account without credential collection and prove descendant/recovery semantics. Otherwise execution is unavailable for that platform/operation, with network connectivity preserved. Persist a non-widening compatibility floor; enforce at both Server dispatch and Agent execution before any old payload can run. Reject unsupported rollback/restore (including an old binary that cannot honor the floor) instead of claiming a legacy executable can enforce a new rule. Preserve management state, enrollment and unrelated connectivity. Never mutate actual account rights as part of upgrade.

The exact source/public-surface worklist and evidence are recorded in [UEI document reconciliation](UEI_DOCUMENT_RECONCILIATION.md). No new feature is advertised until implementation and native qualification. The selected boundary is the final design direction for this integration; implementation-discovered constraints require updating this contract rather than weakening it.


## Native Runtime boundary (expanded NRA; 2026-12-14)

The existing schema/authority below remains current. At development candidate `c1414072`, native Egress relay/accept/HTTP I/O and Rust MCP front end/control transport are wired, and POSIX I/O lifecycle helpers are integrated. [NRA-1A/2A/2B/4A/3A](DATA_RELAY_ROADMAP.md) extend native runtime ownership to bounded connection setup, Management API transport and Held Claim waiting, Agent communication, account-bound File/Process Worker and FRP Access transport. Implement once in the current integration lane, then audit/freeze/test; no new policy engine or state authority.

Python owns current identity/signature/MAC/nonce validation and commit, job claim/attempt/complete, policy/AI Access, audit and SQLite. Transport may wait asynchronously and use bounded versioned authenticated IPC; it cannot execute/claim without fresh authoritative acceptance or release capacity early on disconnect. No duplicate nonce store, implicit retry of mutations, stale grants, unauthorized native DB mutation or weaker transaction durability. Improve redundant nonce JSON I/O, lock/tail and transaction structure within this same authority. Preserve TLS, endpoints, OS identity/paths and protocol compatibility; conditional Grant Relay and Windows rewrite remain subject to the roadmap's boundaries. Qualify the whole expanded batch together under NRA-6.

## 1. Purpose and authority

This document describes current internal control-plane structure and implementation constraints. It must not redefine the public model.

Current public terminology and policy behavior are defined by:

1. `PRODUCT_MASTER.md`.
2. `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`.
3. `Data Relay Link CLI Information Architecture.md`.

Actual runtime behavior on an exact Git HEAD remains implementation evidence. Differences from the intended public contract are defects or explicitly pending designs, not alternate supported models.

Current internal storage mapping (do not rename persisted tables without a qualified migration):

```text
managed_endpoints  -> Managed Host Network Object projection
published_services -> Remote Service backing state
service_presets    -> Service Object wizard convenience only; not a public resource
ai_principals      -> AI Identity backing state
```

Current public nouns used for any current-behavior description in this file:

```text
Managed Host
Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group
AI Identity
Remote Service
plane-specific Access Policy (Remote BLACKLIST/WHITELIST; Internet/AI WHITELIST-only)
```

Internal storage names above are not public nouns. Historical public designs are available in Git history, not in the current architecture.

Current operator-visible behavior follows the Product Master and CLI Master.

## 2. Current architecture invariants

```text
CONTROL_PLANE_SSOT=SQLite
SQLITE_PATH=/var/lib/drlink/drlink.db
EXTERNAL_DATABASE_REQUIRED=NO
REMOTE_ACCESS_MODE=BLACKLIST_OR_WHITELIST
INTERNET_ACCESS_MODE=WHITELIST_ONLY
AI_ACCESS_MODE=WHITELIST_ONLY
PUBLIC_RULE_ORDER=NO
PER_RULE_ACTION=NO
REMOTE_ACCESS_NO_POLICY=ALLOW
INTERNET_ACCESS_NO_POLICY=DENY
AI_ACCESS_NO_POLICY=DENY
POLICY_CHANGES_APPLY_TO_NEW_CONNECTIONS=YES
ESTABLISHED_CONNECTIONS_IMPLICITLY_TERMINATED=NO
MCP_INCLUDED_IN_V2_4_0_TARGET=YES
MCP_PER_ENDPOINT_SERVER_REQUIRED=NO
CONFIGURATION_BUNDLE_SEPARATE_ENGINE=NO
CHANGE_PLAN_SHARED_BY_CLI_AND_BUNDLE=YES
ZERO_TOUCH_MAX_PER_ISSUE=10
ZERO_TOUCH_MAX_ACTIVE_UNUSED=10
ZERO_TOUCH_SINGLE_USE=YES
ZERO_TOUCH_DEFAULT_TTL=1h
ZERO_TOUCH_MAX_TTL=24h
FRP_UPSTREAM=fatedier/frp
FRP_FORK=NO
```

Canonical sentence for network policy timing:

> **Policy changes apply immediately to new connections.**

For AI operations, each new MCP tool invocation is authorized against the current policy revision. An unrelated policy edit does not implicitly kill a command that was already running; loss of a tracked native Server job's effective grant follows the native execution cancellation contract.

## 3. Product planes

Data Relay Link has three access planes sharing one local control plane:

```text
                         Data Relay Link
                               │
                      SQLite Control Plane
                               │
          ┌────────────────────┼────────────────────┐
          │                    │                    │
          ▼                    ▼                    ▼
   Remote Access        Internet Access          AI Access
   outside → inside     inside → outside         AI → inside
          │                    │                    │
   Remote Service       proxy / fixed TCP       MCP Bridge
          │                    │                    │
   Managed Host         policy compiler         Managed Host
      or ROUTED target    / runtime artifact       / target host
```

Policy authorization and physical reachability are separate. A policy Rule match does not create a service, route, connector, or listening socket by itself.

## 4. SQLite control-plane SSOT

Authoritative state lives in:

```text
/var/lib/drlink/drlink.db
```

SQLite is embedded and local. No PostgreSQL, MySQL, Redis, or external database daemon is required.

The database owns durable identity, relationships, policy, revision metadata, and audit metadata. Runtime components do not treat generated JSON or legacy flat files as authoritative state.

### Typed references and delayed use

Delayed operations that cross an authorization/use boundary carry immutable typed IDs and the admitted `row_version` of each dependency. `drlink_references.capture_references()` records these snapshots, `references_of()` provides the shared incoming-dependency inventory for deletion checks, and `revalidate_at_use()` checks the snapshot inside the same SQLite write transaction as the state transition or effect. A missing, unknown, malformed, or changed reference fails closed. Deletion paths retain their resource-specific reference listings and repeat the shared integrity check at the write boundary.

Queued MCP Bridge operations re-evaluate the current AI Access policy and then revalidate captured policy, identity, endpoint, Rule, and referenced Object/Group/Permission versions immediately before claim. Managed Host Groups are backed by the signed client registry rather than SQLite rows; their membership is checked by the same current-policy evaluation at claim, not represented as a fabricated SQLite row version. A policy edit does not terminate an already-running command. Pre-snapshot Bridge jobs with the old `{operand}` authorization context remain compatible: they receive current-policy authorization at claim but have no historical row-version snapshot to compare. Low-level direct queue callers that omit authorization context retain their existing internal queue contract; the MCP Bridge never uses that path. New Bridge dispatches always include the typed snapshot.

Recommended SQLite settings:

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA trusted_schema = OFF;
```

`PRAGMA application_id` and `user_version` may be used as defensive metadata, but the authoritative migration ledger is `schema_migrations`.

## 5. Derived runtime artifacts

Runtime consumers should receive compiled, validated artifacts rather than repeatedly interpreting mutable control-plane tables.

Conceptual layout:

```text
/var/lib/drlink/drlink.db
        │
        ▼
  Policy Compiler
        │
        ├── remote-access artifact
        ├── internet-access artifact
        └── ai-access artifact
        │
        ▼
 atomic activation / runtime reload
```

Possible path:

```text
/var/lib/drlink/runtime/
```

Artifact filenames and serialization are implementation details. The invariant is:

```text
DB = authoritative state
runtime artifact = derived state
```

A runtime generation records its source control-plane revision. A generation mismatch is a degraded/fail-closed condition, not a healthy state.

## 6. Core schema families

Tables below are the current control-plane families in `lib/drlink_control_db.py` and `lib/drlink_v24.py`. Public nouns come from the Product Master. Snake-case names are storage only.

```text
Core
  schema_migrations
  system_meta
  config_revisions
  revision_snapshots
  audit_events
  runtime_generations

Network Objects / Network Groups
  objects
  object_values
  object_groups
  object_group_members

Service Objects / Service Groups
  service_objects
  service_groups
  service_group_members

Permission Objects / Permission Groups
  permission_objects
  permission_object_members
  permission_groups
  permission_group_members

Access Policy
  access_policies          plane mode + enforcement
  policy_rules             match records; action stored as 'match'
  rule_sources
  rule_destinations
  rule_services
  rule_service_refs
  ai_policy_rules
  ai_policy_path_scopes

Managed Host projection
  clients
  managed_endpoints
  endpoint_addresses
  client_groups
  client_group_members
  client_tags

Remote Service projection
  published_services
  remote_service_meta
  agent_remote_services
  port_reservations

AI Identity
  ai_principals

Enrollment / Lifecycle
  enrollments
  enrollment_plans
```

`policy_rules.position` is an internal insertion column. It is not a public rule order. `policy_rules.action` is stored as `match` and is not a public ALLOW/DENY action. Older AI rule tables such as `ai_access_rules` remain in the schema history; current AI Access rules are `ai_policy_rules`.

`clients`, `client_groups`, and `client_group_members` are internal operational tables. They are not public policy selectors.

`service_presets` remains a storage table for wizard convenience. It is not a public resource.

Exact DDL belongs to implementation. Identity, foreign-key, revision, and fail-closed semantics in the current sections of this document follow the Product Master.

## 7. Identity model

All durable entities use immutable internal IDs. Display names are not foreign keys.

For mutable entities, include optimistic-concurrency metadata such as:

```text
id
name
row_version
created_revision
updated_revision
created_at
updated_at
```

Renaming a Network Object, Network Group, Rule, or other display entity must not break references.

Interactive workflows read the current `row_version` and must reject a commit if another writer changed that entity in the meantime.

Example failure text emitted by the current concurrency check:

```text
Object changed while you were editing it.
No changes were applied.
Review current state and retry.
```

## 7.1 Current public resources

Current public resources are defined by the Product Master. This file does not add another public model.

```text
Managed Host / DRLink Agent
Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group
AI Identity
Remote Service
Remote Access      — BLACKLIST / WHITELIST
Internet Access    — WHITELIST only
AI Access          — WHITELIST only
```

Network Groups, Service Groups, and Permission Groups are flat. A Managed Host may be selected as a Network Object where the policy context allows it. Managed Host lifecycle stays on Managed Host commands, not `set network-object` / `unset network-object`.

Internet Access source may be IP, CIDR, FQDN, Managed Host, or a Network Group of those. A Managed Host source is address-backed: runtime identity is proven only when the observed proxy peer source IP matches an eligible active address for that Managed Host. Internet Access is WHITELIST-only; an unprovable source identity is an unmatched request and therefore DENY. Internet Access destination must not be a Managed Host, directly or through a Network Group.

Access Policy has no public rule ordering and no per-rule ALLOW/DENY action. Remote Access derives decisions from BLACKLIST/WHITELIST mode plus enforcement; Internet Access and AI Access are WHITELIST-only and otherwise fail closed.

## 8. Network Objects

Network Objects represent policy selectors; the same eligible Object may be used in different policy fields. Do not create independent Source and Destination object models.

## 9. Network Object types

Static IP, CIDR and FQDN Objects use the current public schema; Managed Host Network Objects are derived from authenticated inventory and have their own lifecycle. Static objects use `origin=static`; Managed Host projections use `origin=managed`.

## 10. Groups

Network, Service and Permission Groups are flat typed collections. References are immutable, invalid members are not silently pruned, and referenced resources are protected from deletion. Managed Host Groups are separate inventory membership, not policy groups.

## 11. Context validation

Use the selectors and mode-specific restrictions defined in section 7.1 and the CLI Master. Help, completion, and guided selection expose only context-valid choices.

## 12. Managed Host

Public noun: **Managed Host**. The software on that host is the **DRLink Agent**. Storage remains `managed_endpoints` and `clients`.

A connected/enrolled DRLink Agent is represented by a Managed Host and by that host's Network Object projection.

Example:

```text
Managed Host: dp1
DRLink Agent: enrolled
Status: Connected
```

Managed Hosts appear in Network Object discovery but are not manually created with `set network-object` and are not manually deleted with `unset network-object`.

Attempting to remove one through Network Object commands must fail and direct the operator to the Managed Host lifecycle operation.

## 13. Orphaned Managed Hosts

If a Managed Host is removed while policy still references its Network Object identity, Data Relay Link must not silently reinterpret the reference or bind it to a new machine with the same label.

A referenced Managed Host identity may remain orphaned:

```text
Status: Orphaned
Reason: Client removed
```

`Client removed` is the stored `orphan_reason` value. A newly enrolled Managed Host receives its own immutable identity. Label reuse never implies identity reuse.

## 14. Endpoint address inventory

A server-observed source address can be a NAT/public address and is not sufficient to determine internal Network membership.

The DRLink Agent therefore reports an inventory of local addresses through enrollment, heartbeat, or management synchronization.

Conceptual table:

```text
endpoint_addresses
  endpoint_object_id
  address
  address_family
  interface_name
  scope
  active
  first_seen
  last_seen
```

Policy membership uses eligible active routable addresses. Loopback, link-local, multicast, and other inappropriate special addresses are excluded from internal membership calculations.

## 15. Internal client groups and public Network Group

`client_groups` and `client_group_members` are internal operational/schema history. They are not a public policy selector and they are not a public CLI resource.

The public reusable policy collection is a Network Group: a flat collection of Network Objects.

AI Access destination is a Network Object or Network Group. A Managed Host participates only through its Network Object projection where that destination context allows it.

## 16. Remote Service

Public noun: **Remote Service**. Storage remains `published_services`, with `remote_service_meta` for pool class, status, and Service Object linkage.

Inbound relay definitions are called **Remote Services** to distinguish them from Service Objects, which are protocol/port criteria.

A Remote Service records at least:

```text
id
client_id
name
service_type
target_mode
target_host
target_port
public_port
enabled
row_version
created_at
updated_at
```

An HTTPS Remote Service may also have an operator-assigned `public_hostname`.
It is a unique, fully-qualified DNS name and is published alongside the
existing allocated `public_port`; this does not change port allocation or TLS
termination. DNS and the service's certificate remain operator-managed, and
the backend continues to receive the original TLS stream. Hostname-only
publication avoids browser cookie collisions between services on different
ports of one hostname when applications accept their assigned host. Applications
New or changed aliases reject `localhost`, `.localhost`, `.local`, `.test`,
`.invalid`, and `.onion`. Private `.internal` names are accepted when operator
DNS resolves them and the service certificate covers the name. Unchanged stored
aliases are preserved during synchronization; upgrade preflight warns about
legacy localhost and `.local` rows without modifying them. Applications that
set parent-domain cookies or redirect to a fixed origin still need their
own base-URL configuration. In `single443` mode, shared-443 routing is disabled by default and requires
`remote_service_sni_enabled: true` in the server config. It requires a DNS
control hostname. When enabled, the frontend routes the assigned hostname on
shared TCP/443 by exact TLS SNI to that
service's allocated FRP port. The backend still terminates TLS and receives the
original SNI and HTTP Host; certificates remain service-owned. Because TLS is
opaque to the frontend on service routes, each service application must reject
an HTTP Host that does not match its TLS authority when its own security model
requires strict binding. The control hostnames terminate on the existing
private/public TLS frontend and their HTTP Host must match TLS SNI. Unknown or
absent SNI has no upstream and closes. The configured Control/MCP hostname
must match a certificate SAN or CN exactly; wildcard certificates are not
supported for that hostname. This constraint applies to the Control/MCP
certificate validation path. Service routes use TLS passthrough: the frontend
does not terminate or validate the service certificate; the backend owns that
certificate and its validation policy. Service certificates remain
backend-managed and are passed through unchanged. The shared stream idle timeout applies equally
to the Control TLS upstream and Remote Service passthrough upstreams; active
traffic resets the configured interval for both. The
existing hostname-plus-allocated-port endpoint continues to work. In `direct`
mode, only the hostname-plus-port endpoint is available.

Client address forwarding is deliberately separate from Remote Service TLS
passthrough. The generated HTTP reverse-proxy locations set `X-Forwarded-For`
and `X-Real-IP` from nginx's peer address; the MCP Bridge trusts forwarded
addresses only from its loopback proxy peer. Shared-443 Remote Service traffic
is opaque TLS, so nginx cannot add HTTP forwarding headers without terminating
TLS and changing the existing certificate and trust boundary. PROXY protocol is
not enabled on the stream listener or FRP service listeners by default; adding
it requires compatible receivers at every hop and an explicit protocol
negotiation/configuration change. This preserves existing FRP and backend
compatibility. Consequently, a passthrough backend sees its FRP-side peer, not
the original browser address, unless the application has a separate trusted
client-address mechanism.

Shared-443 stream connections, including Control connections, close after
3,600 seconds without traffic by default. This one-hour idle timeout supports long-lived HTTPS and
WebSocket sessions while bounding abandoned connections; active traffic resets
the idle interval. Operators may set
`remote_service_idle_timeout_seconds` in server `config.json` to an integer
from 60 through 86,400 seconds. Invalid types and out-of-range values fail
closed during frontend configuration generation. The setting applies only to
the shared-443 stream routes; it does not change port-based listeners.

Service identity and public-port reservation semantics remain stable across ordinary edits unless explicitly released.

### Planned HSI-5..9: shared web ingress security boundary

Server-owned HTTPS Origin trust material can now be staged under the existing Remote Service TLS state tree using the Certificates menu or `system certificate remote-service import-origin-trust <NAME> <CA>`. Only CA certificates are accepted; named canonical bundles have a content digest, atomic replacement and no runtime activation. Status exposes metadata only. Pending publication intent and the isolated ingress candidate now bind named trust references; the candidate validates the selected CA bundle digest. Production activation and renewal remain separate.

Pending reservation and ingress reconciliation use the same reserved hostname inventory: configured control/entry aliases, configured/pending/active MCP TLS authorities, operator-managed external vhosts and existing port publications. Invalid authority metadata fails closed; automatic names skip reserved authorities rather than reserving a name that cannot be activated.

Static review of main 93224ea7: lib/frp_frontend.py renders an exact SNI map to 127.0.0.1:allocated_port and uses stream proxy_pass, with no original peer forwarding. server/frp-access-plugin.py reads FRP NewUserConn content.remote_addr as its existing policy source; test-hsi-service-hostnames.py explicitly expects no PROXY protocol. Therefore an original-client authorization equivalence guarantee cannot be inferred from the current SNI/hostname tests or a backend reachability result. This is a source-grounded architectural gap, not an observed production policy bypass or a live vulnerability qualification.

Before enabling the default FQDN publication, use an isolated native Server/Agent to prove that the actual remote-client policy identity, selected service, current generation, expiry and audit remain equivalent for HTTP Host, HTTPS termination and passthrough. Compare FRP vhost ingress with the existing frontend. Prefer existing trusted admission/policy authority with verified transport-bound source identity; if a source-preserving adapter is necessary, its receiver and scope must be proven end to end. Never trust arbitrary forwarded headers or a blanket loopback allow rule; do not treat proxy-to-FRP address as the original user, introduce a second independent policy engine, or weaken existing authorization. Ensure unknown host/SNI, mismatched SNI/Host, reserved management/bootstrap/MCP/ACME/external vhost names and direct access to internal listener cannot select another route. The TLS passthrough backend cannot inspect HTTP headers at ingress: application Host binding remains a documented backend responsibility. Existing installed behavior is unchanged by this design.

**Native ingress qualification evidence (2026-12-14; design HEAD `ec5a01ba9098fb971cc9ccaef905aaeba3984c6c`).** Official pinned FRP 0.71.0 direct HTTPS vhost invokes NewUserConn with original source and enforces the existing product SQLite policy in a disposable native fixture. Native HTTP vhost did not invoke NewUserConn in the two-request allow/deny comparison and is not policy-equivalent. A further isolated Nginx + FRP TCP + actual DRLink policy comparison demonstrated HTTP Host routing and HTTPS SNI passthrough with socket-source binding: existing path denied the intended allowed source (loopback source substituted); local source-preserving path allowed the configured peer, denied another peer, rejected unknown Host/SNI before backend selection, and ignored a spoofed HTTP X-Forwarded-For for authorization. HTTPS verified the origin certificate. Evidence receipts (dev-drlink, disposable loopback fixtures): HTTPS `hsi-local-source-bind-https-d3_t7a2d/frp-callback-result.json` SHA256 `712bd8bf35e9b635a85458f59252a06b4c1da32318748b30fb8f621ca190a222`; HTTP `hsi-local-source-bind-http-8t8nty59/frp-callback-result.json` SHA256 `d93f1dd91a2c1b5c191871d93b21667868c2c2d2535bc6451d33e71d084b42ae`.

This is a local transport feasibility result, **not a deployed fix**. Nonlocal source binding requires additional native kernel routing/privilege and return-path qualification (see [NGINX stream proxy_bind](https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html)); neither live host routing nor service capabilities were changed. FRP's [Proxy Protocol feature](https://gofrp.org/en/docs/features/common/realip/) forwards source metadata toward the local service; that alone is not proof that the Server policy callback receives it. The common candidate retains the existing TCP relay and policy evaluator, with HTTP and HTTPS frontend admission preserving the actual socket peer. It must remain unselected for nonlocal production traffic until a dedicated native lab proves return routing, IPv4/IPv6, per-request source isolation (no cross-source upstream reuse), default deny, and control/MCP/ACME coexistence without weakening access or changing host privileges outside the approved boundary. If that transport is not viable, select a verified transport-bound admission mechanism using the same policy authority; do not add a loopback exception or trust caller-supplied headers.

**Development source checkpoint (2026-12-15):** the existing frontend module now has read-only pending-web route reconciliation, bound to Server epoch, revision, canonical policy proxy, effective selector identity/generation, reserved host authorities and selected staged certificate leaf/chain fingerprint. The existing Remote Service certificate preflight reports the reviewed intent and blockers without reporting an active route. An isolated qualification renderer generates loopback-only high-port HTTP Host, TLS SNI passthrough and Server TLS termination candidates, with exact reviewed relay bindings, socket-source binding at each proxy hop, explicit verified HTTPS origin trust/name, strict Host/SNI selection, and no implicit fallback. Candidate files and certificate copies are scoped to an owner-only temporary native fixture root; no installed frontend writer calls this path. This is reusable candidate source, not an activation or policy-equivalence result. Pending rows remain disabled in the canonical policy map. The bundled FRP 0.71.0 source confirms that TCPProxy.Run binds every TCP listener to ServerConfig.ProxyBindAddr, and shared token VerifyLogin does not bind the claimed User/Metas to a distinct Managed Host. Changing the installed FRPS bind address would affect existing public TCP services; accepting proxy name or metadata alone would not prove ownership. The isolated native relay fixture generator therefore uses independent loopback FRPS/frpc configurations per reviewed publication, one exact allowPorts entry, a fresh fixture-only token and temporary verified control TLS. This per-route process arrangement is a qualification mechanism, not a production scaling decision. The existing NewUserConn evaluator remains the only policy authority; an optional test-root-only handler scope additionally restricts NewProxy to the exact TCP name/port with no grouping and NewUserConn to the reviewed publication, owner, epoch, version and effective target. The ordinary installed handler is unchanged and its legacy proxy map explicitly excludes FQDN intent from enabled access. Registration of a pending proxy is not policy activation. A positive policy-equivalence test must use a separately authorized native fixture publication, not enable a pending production row. A production internal-only FRP transport binding, authenticated Agent delivery, isolation, activation/revocation and shared-listener integration must still be implemented and qualified before any candidate can become a service endpoint.

**Production authentication dependency (pinned FRP source audit):** stock FRP OIDC is not sufficient merely by enabling it. In the pinned `pkg/auth/oidc.go`, `OidcAuthConsumer.VerifyLogin` adds the token subject to a consumer-wide set, and `verifyPostLoginToken` checks membership in that set rather than matching the exact control session's subject. In `server/service.go` RegisterWorkConn selects a control by RunID, invokes NewWorkConn, then calls that consumer verifier. The login hook precedes the built-in verifier; NewProxy carries the stored User/Metas/RunID but not a transport-authenticated certificate identity. Consequently neither the common token, caller-claimed metadata, generic OIDC success, nor TLS client trust alone establishes the required per-session Managed Host ownership. A separate authenticated relay lane must prove the subject-to-control binding at Login, Ping, NewWorkConn and exact proxy registration, including reconnect, revoked identity, session replacement and cross-owner rejection. Existing enrolled management ECDSA authentication is an appropriate authority for any future scoped grant issuance, not proof that stock FRP automatically binds subsequent traffic. Do not reuse AI OAuth tokens or introduce a new live identity/credential issuer without a reviewed design and native proof. The production enablement path remains intentionally absent; continue independent work while this prerequisite is unresolved. Nonlocal routing and Direct/single443 coexistence remain open; no kernel, firewall, capability, production listener or default publication change has been made. The local candidate renderer is not a new production proxy engine or a second policy authority.

**Owner-scoped relay source checkpoint (2026-12-15):** preserve unmodified stock FRP. The implementation now reviews a single private FRPS lane per authenticated owner/session (multiple reviewed routes per lane), rechecks the exact enrolled management identity under registry-before-SQLite lock order, rejects shared owner keys, and binds the Server epoch, route generation, selector digest and exact private ports. Separate native configs require mutual TLS and session-specific token paths, both heartbeats and work-connection authentication, and an exact loopback allowPorts set. A one-shot Login fence refuses every reconnect/replacement in the same lane; post-Login binding requires the exact private native FRP client inventory, not a callback's claimed RunID. The existing access plugin now supports a separate internal constructor path that requires trusted transport, current-authority and native-inventory adapters together; it routes NewUserConn through the existing SQLite policy with an additional epoch, publication and selector check. Pending FQDN remains denied. The installed handler does not invoke this constructor path. The scope and callback validators are not an authentication issuer, active policy authority or process supervisor. Linux source now includes a point INET_DIAG TCP tuple query with kernel UID/inode/cookie verification against the exact supervised FRPS executable and process generation; it checks only that child's descriptors and rechecks the cookie. A private loopback FRP native inventory reader verifies the peer before sending its session-specific Basic credential and accepts only a bounded direct response. The listener/config renderer reserves an additional private inventory port; the credential is never included in the review scope. Native correctness and callback cost remain unqualified. The actual private public-control transport, process supervisor, session-exclusive material provisioning, lease/port lifetime and teardown, and nonlocal source proof remain prerequisites for activation. No dashboard or listener is enabled by this source checkpoint. Per-owner process cost and native compatibility are deferred to qualification; do not treat this as a qualified scaling architecture.

**Relay lifecycle source checkpoint:** a Server-owned explicit private port pool (no default or Agent-selected range) is reviewed against infrastructure, public services, reservations, registry and external vhosts. Existing enrolled ECDSA management authentication and durable nonce consumption precede allocation. A single SQLite operational lease reserves control/callback/inventory and per-route ports for one owner; it does not create a public port reservation or configuration revision. Expiry, owner re-enrollment, epoch or reviewed intent change deny the current-authority callback. Recovery marks persisted leases RETIRING, never resumes saved sessions. Release requires an exact retiring lease, trusted supervisor teardown evidence and free dual-stack binds; uncertainty keeps ports reserved. Legacy authoritative port writes and allocator port selection/reuse also reject these reservations using the same SQLite ledger, including while retiring. The internal signed entry point is not yet registered in the installed API. No credentials or listeners are created by this implementation. Actual port-pool configuration, configuration-change guards for infrastructure/egress ranges and supervisor recovery are still to be wired before activation.

**Session material source checkpoint:** a separate signed management operation binds the lease ID, exact owner, Server epoch, scope digest and P-256 Agent-generated CSR proof of possession. The Agent private key never leaves the Agent. The Server creates two exclusive short-lived session trust roots, one client leaf and one Server leaf with the reviewed control TLS identity, and independent random token and private inventory credentials. The durable operational lease retains only certificate/CSR fingerprints and issue time, never keys or tokens. Once issued, ambiguous delivery requires retirement rather than reissue. Python Agent acquisition requires verified HTTPS even in lab mode, refuses redirects, bounds and authenticates the response, verifies the original request nonce and checks local key, owner, lease, scope, expiry and trust-root separation. POSIX staging uses an explicit owner-only ephemeral workspace, an exclusive temporary directory and private files; cleanup is owned by the supervisor. No system trust installation. The signed routes are deliberately not registered in the installed management dispatcher: private Server staging, authenticated owner-specific control endpoint/route config delivery, supervised start/stop/recovery, and native Windows CSR/ACL implementation remain to be connected. No credentials or files have been issued on an installed host, and no runtime qualification is claimed.

**Supervisor source checkpoint:** one durable runtime claim follows material issuance; stale or repeated claims are rejected and cold recovery quarantines them. Server and Agent configuration rendering are separate. The Linux supervisor stages the exact issued Server certificate, creates a bounded private callback server using the existing Access handler, starts only its stock FRPS child, and verifies the child's native inventory before reporting private readiness. Per-request transport, current lease authority and inventory adapters use the existing peer verifier and canonical SQLite policy. Stop closes authority first, terminates only the directly owned child, closes callbacks and removes its material. Port release is separate and requires ingress absence proof; cold recovery cannot infer process absence. This constructor is restricted to an isolated native root until qualification and public control routing are integrated; the installed service does not invoke it. Signed delivery now supports a Server-owned endpoint and exact owner-only route projection within the existing response MAC. Python Agent acquisition requires this projection, validates it and renders native configuration rather than accepting raw TOML. An isolated POSIX Agent supervisor acquires once, stages private material, launches only its exact stock frpc child, and stops on expiry, process failure or loss of authenticated authority observation; no automatic lease retry. Child creation is not authenticated Login evidence. The isolated lifecycle dispatcher now joins signed reserve/material/status/revoke operations to the Server supervisor. It requires a trusted transport adapter, confirms the private control listener belongs to the exact FRPS process, and releases material only after private readiness and current authority; failed delivery retires the lease. The isolated control endpoint is the exact loopback lease port, not a public fallback. Agent status/revoke requests use the existing verified management transport; revoke stops its local child, and Server retirement preserves port quarantine. An explicit private pool is now represented by web_relay_port_start/end (both integer, no default); the existing allocator and Fixed TCP Egress exclude the pool, and the canonical Server config writer serializes review and replacement under registry then SQLite write locks and rejects overlap with leased ports, existing registry/SQLite public ports and external vhosts. The direct SQLite service writer excludes the configured pool as well as existing leases; the allocator reads the current configuration even when its cached configuration is older. Installed lease allocation requires an exact configured pool; fixture-only explicit pools remain supported. Public control endpoint mapping, installed API/service integration, native Windows support and automated recovery scheduling remain open. Upgrade/restore writers and full concurrent configuration transition proof still require audit before activation.

**Shared control mapping source checkpoint:** for an explicit single443 topology with a canonical existing DNS control host and a configured private pool, the Server derives one distinct TLS SNI name from the retained lease ID. The Agent dials the unchanged control host/port, uses that lease-specific TLS identity, and sends standard TLS ClientHello (stock FRP custom first byte explicitly disabled). No separate public DNS record is necessary. Material issuance can bind the exact endpoint review to the certificate and durable receipt; current authority rechecks the review against the live lease, configured pool and reserved/public hostname inventory. The existing frontend renderer accepts a separate exact reviewed control SNI-to-loopback-FRPS map, rejecting duplicate owner/name/port, conflicts with service/control/MCP/ACME authorities and unknown SNI; no raw public relay ports are opened. A supervisor snapshot includes only currently owned children with verified control socket and current authority. The canonical frontend renderer and syntax validator are now shared by the certificate path and isolated Relay transition. The transition compares the exact previous config hash and review digest, re-reviews supervised children before replacement and after reload, and requires native running-generation/retired-worker verification via trusted lifecycle adapters. On failure it restores exact prior bytes only when the file has not been independently replaced, reloads and requires prior-generation verification; uncertainty retains quarantine. Ordinary certificate/ACME refresh refuses an owned Relay marker. The isolated supervisor can call this transaction. The isolated native generation adapter now binds an owned nginx master to an executable inode, process-start identity, exact configuration path and network namespace, uses pidfd for SIGHUP, and requires prior workers to exit before an independent native route verifier confirms the new generation. Long-lived WSS/stream connections can prevent drain; timeout is not a success and no forced termination is introduced. A fsync-backed, bounded recovery journal precedes configuration mutation and retains exact prior/candidate bytes and review metadata. Cold recovery quarantines leases first, preserves exact empty prior bytes when possible, and refuses ambiguous or independently changed configurations. A retained mapping without a journal requires an exact durable review digest before removal. The isolated native route proof now checks the exact TLS 1.3 Server leaf and rejection without a Client certificate, retired SNI rejection (or the exact known management default leaf when all private mappings are removed), and independently verified allocator HTTPS health. No FRP Login or credential is sent; a separate WSS/MCP/original-source management contract observer is still required. Recovery can remove a nonempty prior mapping by rendering an empty private control map from current canonical authority after durable quarantine, with exact journal or retained-review fencing and a new recovery journal. The isolated shared-control dispatcher now signs the reviewed control endpoint in the reservation, binds its exact review digest to CSR issuance, and withholds material until the owned frontend generation is verified. A failed transition blocks subsequent acquisition; revoke retires authority before route removal and child teardown. The Agent derives SNI from the signed receipt and rejects endpoint changes. Management proof source includes pinned WSS Upgrade, OAuth resource metadata and allocator health with a distinct local source address and spoofed forwarding headers; the backend observation adapter must establish the real trusted source for each one-use probe. An explicit isolated source-preserving renderer now uses a dedicated pre-provisioned worker-only Unix socket directory: the first stream hop adds a PROXY envelope, the HTTPS management listener restores the peer via the Unix boundary, and the private FRPS branch removes the envelope before raw TLS forwarding. No public TCP listener accepts PROXY headers; existing header/source trust rules are unchanged. It rejects legacy service SNI and external-vhost coexistence in this mode and never enables this path for the installed root. The original-source probe now requires an assigned non-loopback private IPv4 source because the existing backend rule deliberately discards loopback forwarding hops. A bounded one-use in-process source observer is wired into the optional isolated allocator health handler; it calls the canonical request_source_ip function, consumes observations once, rejects duplicate observations, and adds no public endpoint or policy exception. The native MCP metadata path now records an explicitly armed one-use observation via the existing private same-UID control IPC, only in a separately selected isolated root with owner-only socket directory. Rust client_source must agree with Python trusted_oauth_source, metadata responses remain unchanged, and shared delivery requires both actual allocator and MCP observer instances. The generation verifier checks the dedicated effective worker UID and both exact kernel Unix listening socket inodes in each supervised worker's descriptor table before and after route proof. These source paths remain unqualified on native hosts; Direct/shared coexistence, IPv6, public-service source-preserving ingress, installed activation and release integration remain open; no installed frontend writer or dispatcher activates the mapping. Direct mode, external vhost coexistence, original source identity for existing management traffic, frontend reload/rollback and stale mapping retirement still require a compatible integrated design and native qualification. Do not silently switch mode, add a listener, or claim that a rendered map is a live mapping receipt.

**Public source-correlation source checkpoint:** the isolated shared-session supervisor now requires an owned per-route ingress socket and a one-use correlation to the exact private FRPS downstream socket. It takes the original IPv4/IPv6 address from the accepted TCP peer (canonicalizes IPv4-mapped IPv6), reserves the exclusive loopback downstream source port before connecting, and verifies the native callback's exact route, port, owned socket and child kernel identity. The existing Remote Access evaluator receives that original address, never the broker's loopback address or HTTP headers. No application data is copied before canonical admission; the existing bounded bidirectional transport is reused. Retirement shuts down owned sockets and release waits for correlation cleanup, without closing descriptors under an active native pump. Missing, duplicate or stale correlation denies; pending FQDN remains denied. The isolated candidate renderer can now select deterministic per-publication Unix endpoints: TLS passthrough uses a worker-generated PROXY v1 frame, and HTTP or server-side TLS termination to HTTP origin uses the worker-replaced X-Real-IP on a private connection without upstream pooling. The broker verifies exact nginx process generation, SO_PEERCRED, dedicated socket directory and publication path before parsing any source frame, strips only the PROXY frame, peeks the HTTP header without consuming payload, and reuses the existing one-use callback correlation and admission gate. The generation receipt is invalidated during reload and must match current worker identities. This does not yet supply production shared frontend rendering, native listener provisioning/scheduling, HTTPS-origin re-encryption, Direct coexistence or nonlocal native proof; the candidate remains isolated and pending FQDN stays denied. No listener is provisioned or activated by this source change.

**Native ingress listener identity checkpoint:** the isolated web candidate materializer accepts a pre-provisioned worker-only Unix directory within its fixture root and can render separate IPv4/IPv6 loopback HTTP and SNI listeners. The IPv6 option is available only with the native source transport and uses an explicit IPv6-only loopback default; it does not open wildcard listeners. Loopback sources still fail the public source policy adapter; positive nonlocal IPv6 traffic is not yet qualified. The frontend peer must register the exact reviewed publication set, relay port, owner, proxy name, generation, selector digest and Server epoch; a retained listener object, filesystem socket identity and kernel listening socket inode must agree. A removed/replaced path, duplicate kernel listener or stale route plan is denied before accepting or using an ingress source receipt. This is source-level fencing only, not ownership provisioning, actual generation route proof, HTTPS-origin re-encryption, or installed activation. No live socket or permission changes were performed.

**Reviewed HTTPS-origin transport checkpoint:** For the isolated source-bound native path, nginx forwards plaintext HTTP only through the authenticated per-publication Unix socket. The broker obtains the source from that exact worker connection, connects the exact stock FRPS socket, and waits for canonical Remote Access ALLOW before initiating TLS. The reviewed Server-managed CA reference and digest are re-read (no caller path, system trust fallback or plaintext downgrade), DNS SAN/hostname is verified, TLS 1.2+ is required and HTTP/1.1 ALPN is offered. The broker uses the standard Python TLS-aware asyncio transport on the already connected sockets, not the existing raw-FD Rust relay; the latter remains the path for raw HTTP and TLS passthrough. This is a narrow TLS compatibility decision, not a new Rust port or policy authority. Bounded handshake, stream buffers, backpressure, idle/revocation checks and generation fencing apply; TLS failure aborts both ends. Explicit named CA trust is required for this native candidate; the older isolated legacy nginx candidate remains unchanged. HTTP requests are framed by nginx, no connection pool or TLS half-close fallback. Regression source covers valid TLS, wrong hostname, denial before application bytes and native rendering. Native TLS relay tests, throughput/half-close/WebSocket qualification, shared generation scheduling and installed activation are not yet verified. No public contract, persistent schema, live certificate or permission change.

**Shared ingress scheduling checkpoint:** The isolated SharedRelayFrontendOwner adopts only the exact current generation and complete reviewed publication/lease/listener set. A single readiness dispatcher uses the existing bounded ingress worker pool (default 128 admitted connections, configurable internal bound 1–256; no public setting). Accepted connections retain the Unix peer receipt and existing FRPS source binding; overload closes without fallback. The scheduler is fenced on lease retirement, generation transition, invalid peer/listener ownership, or generation failure. Retirement shuts down owned connections, then the dispatcher closes only its listener objects. Release requires worker drain, closed descriptors, absent socket paths and independent route absence. No blind unlink, automatic restart, or inferred activation. An unchanged verified generation recheck retains its receipt unless verification fails; changed workers must earn a new receipt. Regression source covers capacity, rejection, retirement and socket-path absence. This is an isolated lifecycle seam for pre-provisioned listeners, not the integrated public renderer or native route proof. Actual listener provisioning, public route composition, durable generation recovery and native acceptance remain open; no operational settings or permissions have changed.

**Canonical shared rendering checkpoint:** Both isolated Web candidate and shared Nginx frontend use one HTTP/SNI/TLS-termination route fragment renderer. The internal shared candidate combines the existing management/control SNI map, stock FRPS private control mapping, per-publication Unix passthrough and HTTP proxy sockets, and separate Unix TLS termination. Only an isolated single443 plan, dedicated pre-provisioned worker, exact selected owner/epoch and binding set, non-conflicting HTTP/relay ports/hostnames and matching staged certificate/trust material are eligible. Unknown HTTP hosts and unknown termination SNI are rejected. Existing control configuration and installed refresh callers remain unchanged; no new public configuration field. Optional IPv6 is loopback only. Syntax-only listener rewriting preserves common listener identity, default-server and PROXY/SSL flags while mapping all Unix/TCP endpoints to distinct loopback TCP ports. This is candidate rendering, not a generation transaction: the durable web review receipt/journal, exact route observations, material/socket lifetime and rollback/recovery must be integrated before any reload or delivery. Regression source covers composed HTTP routes and control coexistence, port collisions and syntax rewriting; no native runtime validation yet.

**Shared web generation durability checkpoint:** Extend the existing isolated frontend transaction with a non-secret Web review (exact plan digest, Server epoch, owner/lease/publication/proxy/selector generation, relay port, protocol and certificate/trust identity) and separate config marker. Version 2 of the same atomic journal retains both config byte hashes and Web review/retirement evidence, while version 1 control-only records remain readable. A successful Web candidate retains its journal for its lifetime. Ordinary refresh/ACME/control transition cannot erase it. On rollback/recovery, restore only non-Web prior/canonical bytes and preserve retired Web identities until separate negative route proof succeeds, including interruption after the clean configuration is written. No stale Web generation is replayed. The generation receipt and ingress peer now require exact Web review rather than control-only verification. **Native application is deliberately gated:** actual Web route/source observation (positive and negative) is not yet implemented; the existing control-only verifier rejects Web and retired-Web reviews, and native Web transitions reject before reload. Mock regression source covers journal retention, overwrite guard and repeated recovery; not runtime evidence. No public API, installed activation or privilege changes.

**Native Web route observation checkpoint:** A one-shot isolated pre-admission observer uses an assigned nonloopback private IPv4 source and exact candidate Unix listener set. It checks the selected socket, nginx worker PID/start/UID and generation digest, actual source frame and preserved ClientHello bytes or nonce-bound HTTP request, including rejection of forged forwarded headers. TLS termination also checks the reviewed staged certificate fingerprint and fixture chain/hostname; this is not public browser trust. Probe connections close at the listener and never connect to FRPS/Origin, generate ALLOW, or substitute for application E2E. The generation verifier combines this observer with the existing management/control proof and owned nginx TLS listener checks. Cold retirement verifies the HTTP port is closed, retired SNI is absent or presents only the exact pre-existing management leaf, and all per-route/termination Unix paths and kernel sockets are absent. IPv6, exclusive listener/material provisioning and owner handoff to the scheduler are still open. The native transaction pre-reload gate remains enforced; no runtime proof has been executed or installed activation introduced. Regression source covers source and payload mismatch and forged HTTP forwarding.

**Shared Web resource staging checkpoint:** The isolated owner derives the complete route/binding set from current supervised leases and reuses the existing reviewed certificate/CA material copy logic. It explicitly owns newly created per-publication Unix listeners and private generation material, records filesystem identities, validates kernel listener identity and material digests, and derives candidate hash with the same marked renderer used by the transaction. The pre-admission probe is prepared but not executed. Only newly created socket inodes are assigned to the already provisioned worker; no existing account, directory permissions, production config or listener is modified. Staging prevents ordinary generation replacement, new material delivery and port release until teardown. Probe-to-scheduler transfer requires the verified exact peer. Retirement closes only owned descriptors, refuses live or replaced paths, and keeps material until a verified non-Web generation and journal clearance. Incomplete staging has explicit discard; uncertainty retains ownership. This is source-only staging: transaction apply/rollback integration, crash-durable resource identity (including nginx termination socket), same-generation recheck and IPv6 remain open. Native application gate remains enforced. Regression source covers refusal to remove a live or replaced socket; not executed.

**Durable Web staging ownership checkpoint:** In the same isolated lifecycle lock, a bounded owner-only resource record is persisted before material directory creation, every file creation and Unix bind, then updated with exact inode/digest receipts and directory fsync. A sealed stage binds its plan, prior and candidate config hashes. Existing refresh/ACME/control transaction, new delivery and lease release reject retained ownership. A v2 generation journal, if present with the record, must match its sealed prior/candidate and plan identity. Cold recovery first quarantines leases, then reaps only an unpublished stage with exact prior bytes, no generation journal, no live Unix paths and matching recorded inodes/digests. Missing objects are tolerated after interrupted cleanup; an existing unreceipted object, replacement, unknown config or applied-generation journal retains quarantine. No auto-resume or blind cleanup. Native apply remains gated until applied-generation resource recovery and Nginx termination socket/worker retirement are integrated. Regression source covers live/unknown paths, changed prior bytes and safe unpublished cleanup; no runtime tests executed.

**Bound Web generation apply/retirement checkpoint:** Journal v3 embeds the immutable sealed resource snapshot, initial candidate identity and explicit APPLYING/RETIRING phase. Recovery rewrites config identities without rewriting resource ownership. Native apply is only available to the existing isolated owner with exact staged resources, prepared one-shot probe, matching canonical candidate hash, absent prior termination socket and matching current control/plan reviews. After reload and exact Worker/source proof, record the Nginx termination socket inode and transfer the reviewed listeners to the scheduler. Same-generation recheck uses the unchanged worker/config/source receipt and exact listener identities, not a second competing accept loop. Rollback/retirement fences acceptance; confirms prior/canonical non-Web generation and previous Worker retirement before deleting receipted paths/material; requires negative HTTP/SNI and Unix absence before releasing the ownership record/journal. A crash between these two record clearances is recoverable via the embedded immutable snapshot; a present unreceipted termination socket or replaced path retains quarantine. No stale generation replay. Live retirement requires scheduler drain outside the supervisor lock and durable lease retirement; no installed public caller or policy ALLOW is introduced. This is isolated lifecycle source, not runtime qualification: full bounded probe timing, IPv6, unknown-host negative coverage, cold crash fixture and integrated actual Nginx/FRPS tests remain required. Regression source covers immutable v3 snapshot across retirement and record clearance; NOT_RUN.

**Dual-stack Web qualification checkpoint:** The isolated owner may explicitly select a pre-assigned IPv6 ULA source in addition to its existing IPv4 fixture source. The reviewed candidate and durable generation hash bind the IPv6 listener option; the probe must observe every reviewed HTTP, passthrough and termination route from each selected family, with the exact bound source and worker-owned Unix ingress receipt. IPv6 connects to the fixture's existing ::1 listeners, not a newly configured external interface; absent source assignment fails the socket bind. Random unknown SNI must close/reset without a TLS response, and unknown HTTP Host must return 421 without any queued Web ingress accept. Web probe frame/payload/socket waits share the generation deadline; retired Web checks cover both address families, HTTP port refusal and retired SNI rejection or exact existing management fallback (IPv6 refusal is allowed if the retired listener is removed). Existing control proof and Direct admission remain unchanged; full overall deadline for existing management/control helpers, public non-loopback destination topology, Direct coexistence and actual dual-stack native qualification remain outstanding. No host network, installed listener or policy changes. Regression source covers IPv6 source and deadline, not executed.

**Explicit fixture interface checkpoint:** An isolated Web stage may supply canonical RFC1918 IPv4 and/or ULA IPv6 destinations. The reviewed candidate hash and durable Web review bind those exact addresses; older reviews without the optional field remain compatible. Keep existing IPv4 Control wildcard and loopback paths, add only explicit Web HTTP addresses and explicit IPv6 shared SNI listeners. No new public wildcard or installed setting. Verify local interface assignment via read-only inventory before positive or retired probes; every selected family tests its loopback and explicitly assigned destination with exact source and destination tuple. Unknown SNI/Host and valid terminated SNI paired with an incorrect Host require negative observation and no queued ingress. Existing reserved port ranges remain enforced. This is isolated source only: no address assignment or active config changes, no separate Direct/control coexistence qualification or real network/E2E evidence. Regression source covers renderer address selection, validation, exact destination and deadline; NOT_RUN.

**Direct fixture ownership checkpoint:** The isolated supervisor can adopt an already bound exclusive per-route TCP listener only for a current reviewed raw HTTPS passthrough route, using the existing allocator compound registry transaction and durable lease/plan authority. It rejects infrastructure, allocated service, relay pool/retained lease and overlapping Web HTTP ports. The receipt binds socket inode, address, port, family and exact route; IPv6 requires V6ONLY, reuse-port is forbidden. Direct accept rechecks this receipt and actual TCP source through the same one-use native NewUserConn policy correlation, never HTTP or termination bypass. Stop fences the receipt and closes only owned descriptors; release requires independent kernel listener absence and existing lease teardown proof. Shared staging excludes retained Direct fixture ports. No installed Direct port allocator, policy or public publication changes. This is an internal raw fixture seam; scheduled mixed-mode acceptance, durable Direct fixture restart ownership and actual installed coexistence remain to be qualified. Regression source covers route/listener replacement and retained kernel listener; NOT_RUN.

**Mixed ingress scheduling checkpoint:** One existing bounded worker pool and readiness loop now accepts both exact Web Unix and adopted Direct TCP listeners, or a Direct-only set. Each Direct owner is claimed once by the scheduler, verifies accepted socket inode and local/remote tuple, and refuses another accept owner. Both relay workers require a preaccepted connection and exact current scheduler, with the existing common policy/one-use correlation unchanged. One capacity bound covers both kinds; a retired route fences the entire immutable scheduler generation, shuts down tracked connections and requires reaped workers, closed descriptors and kernel/Unix path absence before forgetting ownership. Failed handoff retains the scheduler until teardown. The Direct listener remains an isolated transient FD fixture, not a published port or restartable grant. Existing durable lease quarantine remains mandatory on cold restart; durable Direct fixture port reservation beyond process lifetime and actual mixed-mode native qualification remain open. Regression source covers one accept owner and shared capacity with local synthetic TCP/Unix sockets; NOT_RUN.

**Durable Direct fixture reservation checkpoint:** Before scheduling an adopted isolated listener, persist an optional per-route Direct receipt within the existing operational lease, binding the exact runtime claim, route digest, canonical private address, port and socket device/inode. The existing allocator and configuration reservation readers include these additional ports, also after cold lease quarantine; the signed scope, private pool, public publication and canonical admission contracts remain unchanged. The writer rechecks current scope and raw passthrough intent under registry/SQLite authority. Scheduler admission requires the retained receipt. Release requires existing trusted supervisor absence, independent dual-stack kernel absence for the Direct port/inode and the existing all-port bind check. Old leases without receipts remain readable. Cold recovery never resumes the listener, and unknown prior child/material ownership continues to block release. This does not provision a public port or automatically reclaim ambiguous resources. Regression source exercises a synthetic retained receipt through allocation protection, cold quarantine and denied/allowed release; NOT_RUN.

**Shared verification deadline checkpoint:** Native generation verification passes the same monotonic deadline through reviewed control TLS, negative retired SNI, allocator health, WSS and OAuth metadata source proof, and private MCP observer IPC. Each network operation uses the lesser of its existing local cap and remaining generation budget; the HTTP and IPC buffered readers recalculate that budget before and after each underlying receive to reject slow-trickle responses. In-process observer lock acquisition and nonce lifetime are bounded by the remaining budget. Expiration denies the proof, not the existing policy or credentials. No detached timeout worker or abandoned I/O thread. This is a network/observer deadline, not a hard real-time guarantee for synchronous filesystem, registry or process-inventory operations; native end-to-end timing remains unqualified. Regression source covers deadline expiry, no subsequent probe, slow-trickle and expired observer arm; NOT_RUN.

**Integrated isolated allocator lifecycle checkpoint:** The existing native HTTPS allocator may attach one exact verified isolated frontend owner after its normal backend/source observation is live; this avoids requiring a private generation to prove management health before the allocator starts. The existing signed reserve/material/status/revoke handlers are reachable only through that explicit attachment and the actual server-side TLS socket/context. No installed main, new permission, alternate authentication or public activation is selected. The allocator's existing service-actions hook schedules at most one reconciliation pass at a time, outside the accept loop. Revocation acknowledges durable RETIRING while an atomic Web generation drains; ambiguity fences admission and stops automatic reconciliation, with retained journal/lease evidence. Shutdown fences owned children and keeps uncertain frontend evidence for cold recovery. A stale private scope must remain within its configured pool; retained auxiliary Direct ports are checked independently against conflicting listener/range authorities in one SQLite snapshot, rather than requiring them to be inside that pool. Regression source covers TLS attachment/dispatch, revoke/drain and pool separation; NOT_RUN. Native installed service enablement, Windows runtime integration and actual recovery/performance qualification remain open.

**Windows private Relay and maintenance checkpoint:** Windows reuses the enrolled signed management request/nonce/MAC path for the four private Relay operations; relay material requires pinned HTTPS without redirect or temporary curl response files. Both CLR variants share one PKCS#10 P-256 construction and certificate validation implementation (exact scoped subject/local key, exclusive CA signatures and constraints, client EKU and lease expiry). The isolated Windows owner stages only new ACL-protected files in a dedicated existing protected workspace, retains a non-secret attempt receipt, constructs stock frpc TOML from the authenticated route projection, creates a suspended native child and assigns it to a kill-on-close Job before resume. Only exact owned handles may stop the child; job inventory must drain, and unknown material is retained. No installed Agent PID/autorestart or new trust store. The shared maintenance guard refuses retained Relay lease rows, resource journals or frontend markers before Server upgrade and restore; restore also refuses an archived operational lease rather than reviving it. The existing upgrade SQLite writer guard repeats the check before file mutation. Legacy corrupt-current restore remains eligible only without a configured private pool or ownership markers; future installed admission must share maintenance serialization. Windows native execution, C# compilation, exact CSR/material interoperability, installed service selection, and full upgrade/restore qualification are not yet executed. Regression source added; no host ACL, runtime or production changes.

**Service ownership and startup ordering checkpoint:** Ordinary installed certificate reload uses the existing systemd drlink-frontend.service owner instead of signaling a live PID file; isolated fixtures retain their separate process path. The native systemd identity observer captures exact unit invocation, MainPID, cgroup, executable/config ownership, pidfd and direct worker identity. The existing allocator now supports an explicitly supplied isolated owner constructor in its bounded lifecycle job slot, after HTTPS accepts are running. It rechecks the master, worker generation, reviewed config hash and receipt at attachment; startup is attempted once, never on the accept thread, and shutdown fences late attachment and closes the generation receipt. Recovery fences new reservation/material operations but keeps authenticated owner review/status/revoke available for retirement. The ordinary installed allocator still selects no native relay owner or observer; this source seam does not qualify installed source preservation, enable a pending route, introduce another policy authority or change service permissions. Installed owner selection, dedicated source topology and native proof, Agent lifecycle and maintenance integration remain required. Regression source covers stale generation, startup/dispatch/shutdown, ambiguous recovery and unit reload authority; functional qualification is NOT_RUN.

**Agent maintenance serialization checkpoint:** The explicit isolated POSIX private Relay worker holds the existing software-upgrade and synchronization locks in that order, then its owner workspace lock, until teardown and signed revocation complete. Pending Apply/enrollment blocks new admission but not an authenticated retirement of a retained lease. Windows uses the existing client management lock for the same isolated lifetime and checks active runtime intent plus outstanding recovery/enrollment journals before starting a child. No second installed worker or default private Relay selection is added. This exclusive fixture mode deliberately excludes concurrent Agent configuration mutations; the eventual installed shared lifecycle must coordinate ordinary reconciliation without holding an exclusive maintenance lock for every active session. Source regression cases cover lock contention, pending recovery, and pause. Native behavior is not yet qualified.

**Installed source observation checkpoint:** Existing Allocator and MCP service entrypoints now support an explicit, observation-only native source selection. It is not enabled by either installed unit. The Allocator selection requires canonical Server config and exact root service membership; the MCP adapter uses the existing canonical root-owned Unix control socket and its existing same-UID peer check, with additional canonical service membership for arm/read (Allocator) and metadata observation (MCP). No public endpoint exposes the one-use observation; the ordinary metadata response and authorization path are unchanged. The client verifies root-owned non-writable socket ancestry, socket mode 0600, inode and MCP service peer. Installed observer selection cannot start an installed Relay factory: startup rejects it before construction, and the existing attachment and dispatch root guards remain. No new account, directory permissions, service activation, qualification receipt or Relay admission is introduced. This is source wiring for the installed observation boundary; native two-service integration proof, renderer/worker topology and shared owner activation are still required.

**Installed TLS ownership checkpoint:** On Linux with pidfd support, HTTP-01 worker identity is now obtained from the canonical systemd frontend owner, with stable direct-worker identity and one non-root UID across the generation. Failed exact observation does not fall back to the legacy PID/ps path; that compatibility path remains for platforms without pidfd support. Ordinary TLS/ACME regeneration checks retained Relay transition evidence before material staging and before config replacement. Activation, challenge and clear paths retain the exact candidate bytes, recheck them around reload, and compensate only their own candidate. Unknown/replaced mappings are not overwritten or reloaded; rollback failure is reported explicitly. These are source-level ownership and compensation checks, not proof of atomic coordination with every writer or installed Relay source qualification. No service selection, permission change, live certificate change or default FQDN activation is made. Regression source covers owner lookup failures, foreign configuration and pre-staging refusal; functional tests are deferred to source freeze.


**Installed control generation checkpoint:** the explicit installed adapter now captures the canonical systemd Frontend generation and reuses the existing exact PIDFD reload, retired-worker and independent management/source proof. It requires the existing canonical Allocator source-observer contract and a pre-provisioned dedicated non-root worker account/group named drlink-frontend-source with an exact worker-only /run/drlink-frontend-source directory. This separate canonical path avoids changing shared /run/drlink traversal for other services. Rendering and verification share the captured directory inode and worker UID, reject changed ancestry/account/socket identity and refuse an arbitrary configured path or ordinary nginx account. The installed adapter has no automatic startup selection or permission provisioning; control candidate rendering is read-only, installed transition/recovery and Web ingress resource guards remain, and no installed route or lease is activated. Native worker provisioning and actual service integration remain to be qualified. The isolated path retains the same generation state/proof implementation.


**Explicit installed preparation checkpoint (integration source):** The canonical Agent payload now includes the existing Relay certificate/staging/configuration module and hashes it as critical runtime lineage. The existing lifecycle worker has an explicit installed attempt/epoch/digest startup selection; it provisions a new root-owned 0700 attempt under the canonical runtime workspace and consumes the attempt ID before a signed reservation. Reused attempts, unsafe ancestry, paused intent and unresolved Apply/enrollment do not start a child. The explicit shared lifecycle selection runs the ordinary heartbeat and reconciliation cadence alongside the Relay child; short Relay operations hold the existing upgrade then synchronize barriers, while a separate owner lock excludes a second local Relay owner only until local exit. Busy writer, paused intent, pending enrollment/Apply, failed management or changed signed lease retires the selected attempt. The Server independently validates the current publication scope and policy; no automatic reservation replay on restart or lost response. The separate exclusive one-shot qualification command retains its original writer barriers. The Server's existing frontend topology code provides explicit single443/private-pool preparation, verifies a dedicated non-login account and group, creates only missing exact runtime directories, and rejects existing incorrect ownership instead of repairing it. The packaged opt-in boot preparation unit runs before the Allocator/Frontend with no account creation at boot; the ordinary installer does not enable it. Account creation, enablement, installed configuration selection and native verification are not implied by source installation. No new policy authority or default Relay admission; automatic product activation and actual installed qualification remain open; shared lifecycle source is explicitly selectable only.

**Canonical installed qualification selection:** An optional internal `web_relay_qualification_http_port` value in canonical Server configuration selects the existing explicitly scoped high-port single443 qualification runtime. The normal preparation dependency reads the same selection and is a no-op when absent; it never creates an account at boot. The canonical MCP launcher and Allocator select the existing source observer/recovery factory from that same value. The selected port must be disjoint from service/relay/infrastructure pools and existing port ownership. The canonical config writer refuses selection changes with retained Relay evidence; the installed owner checks the current selection before admission. This is source wiring for qualification only, not a new public CLI setting or a product 80/443 activation claim. No live configuration or account modification is implied.

**Common frontend lifecycle and Bundle transaction checkpoint:** Ordinary TLS intent/configuration, activation, removal, ACME challenge setup/compensation and derived frontend writes now take the existing Server lifecycle lock before TLS material and DB writers. Same-thread restore/backup lock ownership is reused by the shared lock context, and reverse control-state-to-lifecycle acquisition is rejected. The legacy ConfigurationBundle TLS writer changes only the transaction-local non-secret intent, including the scratch preview. Real TLS-bearing apply takes the lifecycle lock before BEGIN IMMEDIATE, refuses retained Relay ownership before a clear, records a normal Bundle revision, and converges a committed absent intent outside the SQLite write transaction. A failed post-commit runtime convergence is explicitly reported as committed configuration with failed activation; it is not represented as an atomic rollback of the database. Failed pre-commit apply never changes the frontend. The direct removal and Bundle convergence share the exact-candidate reload/compensation path; ordinary render cannot resurrect a cleared intent from retained certificate files. Configured renewal retains the prior active leaf. External ACME issuance still runs outside the short lifecycle sections; its durable attempt identity and completion fencing against concurrent intent/route changes require the next implementation step. No installed Relay activation or live certificate/permission changes.

Both Direct (FRP control normally on 443) and single443 (stream/control multiplexing) need actual coexistence proof; reserve all existing management/control endpoints and the ACME HTTP-01 handler before shared-80/443 publication. If a mode cannot safely share the listener, report exact unsupported/readiness state until a compatible explicit topology exists; do not silently switch mode, move control ports, or open an alternate listener. Separate transport/policy admission from app-level forwarding and verify on denied and allowed clients, not just HTTP status 200. Existing legitimate port-based access stays as reviewed; new internal relay endpoints must not expose a second public path. No production or credential changes authorized by this document.

## 17. Remote Service target modes

Canonical modes:

```text
SELF
ROUTED
```

### SELF

The effective destination is the Managed Host itself, even if the local process target is `127.0.0.1`.

Example:

```text
ssh
  Target Mode      : SELF
  Local Target     : 127.0.0.1:22
  Effective Target : dp1
  Endpoint Address : 10.10.10.10
```

Policy matching must not treat literal `127.0.0.1` as the network destination.

### ROUTED

The Managed Host acts as the connector to another reachable host/service.

Example:

```text
web1
  Target Mode      : ROUTED
  Effective Target : 10.10.10.20
  Via              : dp1
  Port             : 443
```

The routed target does not require its own DRLink Agent.

## 18. Effective Remote Access

Authorization does not expose arbitrary destinations inside a matching subnet.

Effective access is the intersection:

```text
Rule Match
+
Enabled Remote Service
+
Reachable Connector / target
=
Effective Remote Access
```

A broad destination Network Object therefore does not automatically publish every address or port in that Network Object.

## 19. Service Object wizard presets

Public v2.4 does not expose a standalone preset resource. The operator-facing Service Object wizard presets are SSH, HTTP, HTTPS, RDP, Custom TCP, and Fixed TCP. UDP is not offered in that wizard.

A preset is only a creation convenience. It pre-fills values when a Remote Service is created. It does not own the created service, does not participate in policy evaluation, and changing the preset later does not mutate existing services. The preset is not a separately managed public resource.

## 20. Remote Access evaluation

Match enabled rules using Source, Destination and Service selectors. In BLACKLIST mode, matching traffic is denied and unmatched traffic allowed. In WHITELIST mode, matching traffic is allowed and unmatched traffic denied. No Policy and disabled enforcement allow Remote Access; runtime service reachability remains independent. There is no public rule ordering.

## 21. Internet Access evaluation

WHITELIST only: a matching enabled Rule permits eligible traffic; unmatched, disabled, missing or invalid policy denies traffic. Enforce DNS, destination and source security boundaries independently of a matching Rule.

## 22. Internet Access destinations

Internet Access supports policy destinations represented by:

```text
FQDN
public Host IP
public CIDR
```

Unsafe local/special targets remain denied by the Internet Access security boundary, including private/local/link-local/metadata/multicast/reserved destinations where they are not explicitly part of an approved safe design.

The existing controlled-egress protections remain required: server-side DNS resolution, FQDN canonicalization, DNS rebinding resistance, validated exact-IP connection, SNI/CONNECT binding where applicable, no implicit open proxy behavior, IP-literal safety policy, and fail-closed parsing.

### 22.1 Mandatory installer access to existing Egress datapath (target design)

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

**Implementation gap (PR #344, inspected 2026-12-12 at `7db0fc9e`):** Server-local Agent/FRP artifacts and enrolled product update already exist. The signed Agent grant API and shell helper exist but the dependency installer does not call the helper; pre-enrollment authorization without Python is missing. The current grant returns the existing HTTP Egress listener and creates observed-source-IP Internet Access rules; these are not a qualified same-management-endpoint transport or per-session authorization across shared NAT. The API accepts repository endpoints from the caller, and currently requires WHITELIST mode. Resolve these gaps in the existing IE-1/IE-2 work, not by enabling ordinary Internet Access or exposing another port. No runtime or E2E completion is inferred from this design.

Separate the enrollment/update-scoped grant from normal agentless Internet Access authorization. Reuse existing enrollment and Agent identity authority, existing Egress policy checks and datapath; do not create a second proxy or public policy model. Grant must be usable before dependency installation without assuming Python or Agent service is already installed, and invalidated on completion, cancellation, expiry or revocation. Do not identify hosts by shared proxy/NAT IP. Determine the smallest transport adapter to the existing engine over the current management HTTPS endpoint in a focused proof; the adapter is not a file reverse relay. Authorize the requested repository list on the Server against the installation scope; bind the actual HTTP/CONNECT session to a short-lived grant credential, including concurrent same-NAT clients. Do not create a source-IP-only bypass or require/modify ordinary Internet Access policy. Preserve existing SQLite authority; do not add durable schema unless existing state cannot represent the required lifetime safely. Agent-only customer proxy configuration is local to the selected Agent and survives regeneration/restart/update; old Agent state defaults to direct. Preserve identity, Remote Service reservations and rollback, with no Server-wide or OS-wide proxy changes. See roadmap IE/AP (planned).

## 23. Current policy decision

The policy planes share Object/Rule infrastructure but intentionally have different default-access semantics.

```text
Remote Access
  Mode         BLACKLIST | WHITELIST
  No Policy    ALLOW
  Disabled     ALLOW ALL

Internet Access
  Mode         WHITELIST only
  No Policy    DENY
  No Match     DENY
  Disabled     DENY ALL

AI Access
  Mode         WHITELIST only
  No Policy    DENY after authentication
  No Match     DENY
  Disabled     DENY ALL
```

Unknown/unsupported modes fail closed. Authentication remains mandatory for AI Access and is never sufficient authorization by itself. There is no public rule order and no per-rule ALLOW/DENY action. Deleting the last WHITELIST Rule preserves Mode and yields DENY ALL. Policy Reset restores Remote Access to ALLOW and Internet/AI Access to DENY ALL.


## 24. Rule creation

Public rule commands do not use `before` / `after` ordering. A rule is a named match of source, destination, and service or permission selectors, plus enabled state. Policy mode supplies the decision.

`policy_rules.position` may still be written as an internal insertion column. Operators do not maintain numeric sequence values, and evaluation does not use first-match order.

## 25. Overlap and impact

Overlapping match rules are valid. They are not rejected merely because more than one rule matches.

Current analysis reports security impact of a change:

```text
Access broadened
Access narrowed
Affected rules
Effective decision changes under the current mode
```


## 26. Policy impact analysis

Mutations to referenced entities can change effective access even when no Rule row changes.

Before committing security-relevant changes, analyze at least:

```text
Access broadened
Access narrowed
Affected active rules
Added matches
Removed matches
Effective decision changes under the current mode
```

Broadening requires explicit confirmation in interactive workflows.

Impact analysis applies to:

- Network Object values.
- Network Group, Service Group, and Permission Group membership.
- Rule source/destination/service or permission selectors and enablement.
- Access Policy mode and enforcement.
- Remote Service target or mode.
- Managed Host address inventory changes when they alter policy membership.
- AI destination, permission, and path-scope changes.

## 27. Reference protection

Referenced Network Objects, Network Groups, Service Objects, Service Groups, Permission Objects, Permission Groups, AI Identities, Managed Host identities, and other durable dependencies are not cascade-deleted.

Deletion must fail with references listed, for example:

```text
Cannot remove Network Object.
Referenced by:
  remote-access partner-ssh
  internet-access approved-web
```

The operator removes or changes references first.

## 28. Test and explain UX

Policy debugging uses actual flow inputs.

Remote Access example:

```text
test remote-access source 203.0.113.10 destination 10.10.10.50 service ssh
```

Internet Access example:

```text
test internet-access source 10.10.10.20 destination google.com service https
```

Output must show:

- Source and destination Network Object matches.
- Service or permission matches.
- Policy mode and enforcement.
- Matching enabled rules, without first-match ordering.
- Effective decision from the plane-specific semantics (Remote BLACKLIST/WHITELIST; Internet/AI WHITELIST-only).
- Relevant Remote Service / reachability state for Remote Access.
- Final authorization result.

`test` is an explain/simulation operation unless the command explicitly says it performs live connectivity.

## 29. Revision model

Every material authoritative control-state mutation belongs to one committed revision. Repeated heartbeat timestamp refreshes that do not change effective state need not consume a revision; a material endpoint-address set change does because it can change policy membership and runtime generation.

Conceptual record:

```text
Revision 42
Actor   : root
Command : set network-object external2 value openai.com
```

Revision metadata should support later:

```text
system audit
system revisions
system diff
rollback
```

A revision is committed transactionally with the authoritative data change. Runtime compilation then activates a generation derived from that revision.

## 30. Audit model

Audit captures who changed what and the security impact without copying sensitive payloads blindly.

Recommended fields:

```text
timestamp
revision
actor
action
entity_type
entity_id
operation
before_summary
after_summary
impact_summary
result
```

Impact may include:

```text
access_broadened
access_narrowed
rules_affected
effective_decision_changes
```

Do not persist secrets, arbitrary full file contents, or unbounded command output into the audit database.

## 31. Transactional mutation flow

Security-relevant mutations follow one flow:

```text
read current state + row_version
→ validate request
→ resolve references
→ compute policy impact
→ interactive confirmation when required
→ BEGIN IMMEDIATE
→ re-check row_version / dependencies
→ write authoritative state
→ create revision + audit records
→ COMMIT
→ compile runtime generation
→ validate generation
→ atomically activate / reload
→ verify active revision
```

If compilation or activation fails, the database remains authoritative but system health must report the generation mismatch and enforcement must fail closed for affected policy paths.

### 31.1 Configuration ingestion and shared Change Plan

Direct CLI mutations, AI-generated commands, and `ConfigurationBundle` input MUST NOT maintain separate policy/mutation implementations.

```text
direct public CLI ─┐
AI-generated CLI  ─┼→ canonical Change Plan → validate → resolve → test → diff
ConfigurationBundle┘                       → impact → confirm → concurrency check
                                            → authoritative transaction
                                            → revision/audit → compile/activate/verify
```

The authoritative state remains SQLite. A YAML document is an input/change-set artifact, not a continuously reconciled state owner.

Bundle semantics:

```text
resource omitted → unchanged
state: present   → idempotent create/update
state: absent    → explicit delete subject to reference/destructive checks
same bundle/effective state → NO CHANGE
```

A Change Plan is revision-bound. If state changes after planning, commit fails with a revision conflict rather than silently rebasing security-relevant intent.

The bundle path cannot write authoritative tables, generated runtime JSON, or legacy state through an alternate implementation. It must invoke the same domain mutations and safety checks as canonical public CLI.

Export is redacted and never emits enrollment tickets, install URLs containing credentials, OAuth/static bearer secrets, private keys, or Agent identity private material.

Existing Agent Host local target/service mutations that are not remotely supported return `CLIENT_ACTION_REQUIRED`; the server must never report false success.

Full schema/CLI/audit semantics are defined by `CONFIGURATION_BUNDLE.md`.

### 31.2 Zero-Touch planning and bounded ticket issuance

Configuration intent and enrollment secret issuance are separate operations.

A ConfigurationBundle may create enrollment plans, but applying it creates zero raw tickets. A DRLink Agent and its Managed Host identity continue to materialize only after successful enrollment.

Server-enforced ticket rules:

```text
one issuance request        ≤ 10 tickets
active + unused tickets     ≤ 10 total
one ticket                  = one intended enrollment context
use count                   = 1
TTL default                 = 1 hour
TTL maximum                 = 24 hours
raw enrollment credential  = confidential; never in entry file
stored server credential    = verifier/hash only
successful consume          = atomic
```

If 3 active unused tickets remain, the next issuance can create at most 7. Expired/revoked tickets leave the active-unused count; consuming/expiring an enrollment ticket never disconnects an already enrolled Managed Host.

Neither configuration fields nor hidden/public CLI flags may raise these server-side ceilings. The customer entry is a separate eight-character root-path Bootstrap filename, a sensitive first-claim capability distinct from the internal enrollment code. Its only variable fields are Server authority and filename; use the OS-specific fixed invocation in `ZERO_TOUCH_REGRESSION_CONTROL.md`. Bootstrap handles later downloads, authorization, installation and idempotent retry.

## 32. Migration framework

Database evolution uses ordered migrations recorded in `schema_migrations`.

Upgrade flow:

```text
pre-upgrade consistent backup
→ compatibility check
→ BEGIN IMMEDIATE
→ apply ordered migrations
→ PRAGMA foreign_key_check
→ integrity validation
→ update migration ledger
→ COMMIT
→ compile policy/runtime artifacts
→ reload
→ verify active generation
```

An older binary encountering a newer unsupported schema must fail closed with a clear diagnostic. It must never guess how to interpret unknown schema.

Legacy JSON files are migration inputs only during the implementation transition. They are not retained as dual authoritative stores.

## 33. Backup and restore

Do not back up a live WAL database with a naive file copy.

Use the SQLite Online Backup API or an equivalent consistent snapshot mechanism.

A product backup includes the state required for recovery, including:

- SQLite snapshot.
- Product configuration.
- PKI/public trust metadata.
- Required root-owned secret files or secret references.
- Version/provenance metadata needed to validate restore compatibility.

Restore flow:

```text
validate archive
→ stop or quiesce affected mutation paths
→ consistent pre-restore safety snapshot
→ restore DB/config/secrets with ownership and modes
→ validate DB integrity + foreign keys + schema
→ compile runtime artifacts from DB
→ atomically activate
→ verify generation and services
→ run diagnostics
```

A backup never treats derived runtime JSON as the canonical recovery source.

## 34. Secret storage

SQLite is the control-plane SSOT, not necessarily the raw secret store.

Secrets such as CA private keys, TLS private keys, raw transport credentials, and short-lived bootstrap secrets may remain in root-owned files or a future OS secret store.

The database may store:

```text
secret reference
credential identifier
hash
status
creation/rotation metadata
```

Raw secret material must not be exposed through normal `show`, audit, completion, support bundles, or policy test output.

## 35. AI Access and MCP Bridge

MCP is part of the v2.4.0 target architecture.

The current server hosts a Python MCP bridge with bounded Rust helpers; the planned replacement is one Rust-native MCP service, retaining the existing Control Plane and Agent contracts. Internal endpoints do not each run a separate MCP server.

```text
ChatGPT Web / Claude Web / Claude Code / Codex (target; actual-client E2E required)
                │
          MCP over HTTPS
                │
                ▼
        Data Relay Link Server
             MCP Bridge
                │
          AI Policy Engine
                │
     existing DRLink control path
                │
        Managed Host
                │
       private / closed host
```

MCP does not bypass the existing client identity or transport boundary. The bridge dispatches authorized operations through a dedicated authenticated Data Relay Link management/RPC path implemented by the existing client agent; Remote Services and exposed SSH are not prerequisites for an approved AI operation.

## 36. MCP protocol baseline

Implementation must target the then-current official Model Context Protocol specification and supported SDKs, re-verified immediately before coding and interoperability qualification.

As of the architecture freeze in September 2026, the official MCP `2026-07-28` revision uses an HTTP-native/stateless protocol core for modern remote requests, and Streamable HTTP is the modern remote transport. Legacy HTTP+SSE is not the target for new implementation.

Modern 2026-07-28 requests do not use `initialize`, `notifications/initialized`, `Mcp-Session-Id`, or protocol `ping`. Capability discovery is `server/discover`. Identity is never taken from `_meta.clientInfo`.

Do not hard-code assumptions from older MCP revisions when the current standard provides a different authorization, transport, or operation model.

## 37. AI Identity

Public noun: **AI Identity**. Storage remains `ai_principals`.


AI identity is not a Network Object.

Canonical public resource:

```text
AI Identity
```

Examples:

```text
chatgpt-support
claude-ops
claude-code-dev
codex-dev
```

Conceptual fields:

```text
id
name
provider_or_type
enabled
credential_reference_or_subject
created_at
updated_at
last_seen
row_version
```

Authentication credentials are never stored or displayed as plaintext merely for CLI convenience.

## 38. AI Access rules

AI Access is a policy family over authenticated AI Identities. Its public policy semantics are WHITELIST-only and deny-by-default; authentication alone never grants a capability.

Canonical public rule shape:

```text
name
source      → verified AI Identity
destination → server:self / trusted Managed Host / supported group selector
permission  → Permission Object / Permission Group
execution   → allowed OS accounts + one default for account-bearing tools
paths       → direct-file scopes
enabled / disabled
```

AI Access is WHITELIST-only: no policy, disabled enforcement, unsupported mode or no complete matching enabled rule is DENY. Authentication is required, never sufficient. For each qualified execution target, a single matching rule must authorize capability, selected account and path together, with independent target-local eligibility. No cross-rule account grant union. Conflicting implicit defaults fail closed; explicit account selection must satisfy a complete grant. Native root is explicitly locally approved and granted to the identity, never inferred. UEI retains central AI Access and adds independent host-local account eligibility, replacing inherited service-identity execution only after qualification. See [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract).

## 39. Initial MCP capability surface

The implementation review should support at least the following target capabilities, subject to real interoperability and security validation:

```text
list_hosts
get_host
get_system_info
exec
read_file
write_file
upload_file
download_file
list_processes
```

The minimum product requirement includes:

```text
exec
read_file
write_file
upload_file
download_file
```

Capabilities are explicit policy grants. Unknown or ungranted tools are denied.

## 40. AI path scopes and exec constraints

File capabilities may be scoped to allowed path patterns.

Example:

```text
Allowed paths:
  /etc/vendor/**
  /opt/vendor/**
  /var/log/vendor/**
```

`exec` is a qualitatively stronger permission. A shell can often modify the filesystem even if direct `write_file` is denied.

Therefore:

```text
true read-only AI role => exec=false
```

When `exec=true`, the chosen account's real OS authority, groups and any pre-existing escalation rights apply. Direct-file paths and initial cwd are not a shell sandbox. Native Server root requires explicit local and per-rule approval; AI discovers allowed native accounts, defaults to the authorized account and explicitly selects another only for the user's task. UEI targets the same account contract on Managed Hosts; AI-specific authorization remains central. Historical inherited Agent execution is not qualified UEI. No automatic escalation. See the canonical execution-account contract.

## 41. AI authorization timing

Every new MCP tool invocation evaluates the current AI Access policy and current target identity.

Canonical rule:

> **Policy changes apply immediately to new operations.**

A long-running operation is not terminated solely because an unrelated policy edit occurs. Tracked native Server jobs must be cancelled upon loss of effective grant/account eligibility under [SERVER_NATIVE_MCP.md](SERVER_NATIVE_MCP.md); subsequent calls reauthorize. Managed Host operations retain their existing cancellation/lifecycle contract. This is an authorization boundary, not a general OS process sandbox.

## 42. AI audit

AI activity records at least:

```text
timestamp
AI Identity
target Managed Host
client identity
tool
matched rule
result
duration
configuration revision
```

For `exec`, store bounded/sanitized command metadata or a fingerprint and exit status, not unrestricted sensitive output by default.

For file operations, store path, direction, byte count, result, and policy attribution, not file contents.

A call dispatched to a Managed Host is recorded intent first: an allowed call writes a `DISPATCHING`
row before its job is queued and fails closed if that row cannot be written; the completion row
carries the same correlation id. If the completion row cannot be written, the result is still
returned, marked `audit_status: failed`, and the failure is logged at ERROR
(`docs/MCP_BRIDGE_DISPATCH_DESIGN.md`, D4).

## 43. MCP authentication boundary

Remote MCP access requires authenticated HTTPS and a current-standard authorization design. The implementation must not invent a proprietary trust shortcut simply because the endpoint is an MCP server.

Requirements:

- Strong AI Identity binding.
- Credential rotation/revocation.
- No anonymous privileged tool calls.
- Server-side authorization on every operation.
- Least-privilege capabilities and target scopes.
- Protection against confused-deputy behavior.
- Rate/resource limits.
- Audit attribution to the effective AI Identity.

The four mandatory clients are ChatGPT Web, Claude Web, Claude Code and Codex. The Rust-native MCP transport/OAuth HTTP layer must use the existing sole Control Plane authority for durable identity, consent, credentials, authorization, jobs and audit; see the [Universal MCP roadmap](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). Do not create a parallel authorization database or claim additional clients supported.

Authorization-server strategy (v2.4.0 MCP public-endpoint closure):

```text
Strategy A — Data Relay Link built-in minimal OAuth 2.1 authorization service
plus Static Bearer as a separately named authentication mode.
```

Why A, not only an external AS:

```text
lightweight
no extra DB daemon
1–50 clients
CLI-first operator consent
strong AI Identity binding
no general identity-management product
```

Mechanics:

```text
Auth model: static-bearer+built-in-oauth2.1-as/rs+rfc9728

Static Bearer     operator-issued drk_ token in Authorization: Bearer
                  (not OAuth)

OAuth             Data Relay Link is both the built-in OAuth 2.1
                  authorization server and the MCP resource server.
                  RFC 9728 Protected Resource Metadata
                  RFC 8414 authorization-server metadata
                  RFC 9207 iss on authorization responses
                  authorization_code + PKCE S256
                  refresh_token rotation (drref_) + offline_access metadata
                  RFC 7591 Dynamic Client Registration (/oauth/register)
                  Client ID Metadata Documents (CIMD) when advertised
                  client_credentials with RFC 8707 resource
                  resource-bound expiring drauth_ access tokens
                  AI Identity mapping is explicit and revocable
```

`client_credentials` exists for machine/API MCP clients that can present
`client_id` plus the AI Identity's Static Bearer as `client_secret` and receive a
short-lived resource-bound `drauth_` access token. That access token is not the
Static Bearer token. Existing separately scoped automation authentication is not an additional interactive client-support claim.
ChatGPT Web, Claude Web, Claude Code and Codex are the planned interactive clients using authorization_code+PKCE,
with DCR or CIMD for client registration and refresh tokens for persistent
sessions; verify each actual client. Each DCR/CIMD authorization transaction remains unbound until explicit operator approval against a concrete AI Identity, including reconnect. The application registry is independent of AI Identity ownership. Legacy application aliases never select the principal of a new request. Pending approval, authorization codes and token grants carry the principal ID; existing grants and policies are retained. Static named Identity clients are unchanged. Legacy already-bound unapproved dynamic requests require fresh consent, not reassignment. For the target beginner UX, use the single approval lifecycle in `AI_ACCESS_MCP.md`.

Issuer, resource, authorization endpoint, token endpoint, registration
endpoint, and Protected Resource Metadata are taken from the configured
control-plane public identity.
They are not derived from an arbitrary request `Host` or `X-Forwarded-*` header.

Threat model (must remain fail-closed):

```text
public MCP only at https://<control-host>/mcp
backend remains 127.0.0.1:6103
do not bind 0.0.0.0:6103
do not expose MCP /healthz publicly
TLS terminates on the existing single-443 frontend
Host/X-Forwarded-* from direct clients are not used for issuer/resource identity
Origin is validated to block loopback DNS rebinding
Bearer tokens never appear in show/status/audit/support bundles
OAuth codes are one-time; tokens expire and are resource-bound
issuer and audience/resource mismatches are rejected
authenticated != authorized; AI Access remains fail-closed under WHITELIST-only semantics
```

## 44. Runtime health and consistency

System status must make revision divergence visible.

Example:

```text
DB Revision       : 42
Remote Policy     : 42 active
Internet Policy   : 42 active
AI Policy         : 42 active
```

A plane at revision 41 while the DB is at 42 must not render simply as Healthy.

The control plane should expose enough metadata to diagnose:

- compile failure.
- activation failure.
- stale generation.
- database integrity failure.
- unsupported schema.
- missing referenced endpoint/service.

## 45. Failure behavior

Fail closed for ambiguous or invalid security state, including:

```text
DB corruption
foreign-key violation
unsupported schema
invalid Network Object value
invalid Network Group membership for the selected field
invalid context assignment
missing referenced Network Object, Service Object, or Permission Object
runtime generation mismatch where safe enforcement cannot be proven
unsafe DNS result
AI Identity authentication failure
unknown AI capability
path-scope violation
```

Do not silently fall back to legacy JSON, `main`, a default allow, or a newly created identity.

## 46. CLI architecture boundary

The canonical guided menus are the Server and Agent Host menus in `Data Relay Link CLI Information Architecture.md`. An older Clients / Objects root is not the current public menu.

The canonical direct roots remain action-oriented:

```text
show
set
unset
test
system
menu
help
exit
```

The CLI IA and command grammar are defined in:

```text
docs/Data Relay Link CLI Information Architecture.md
docs/CLI_REFERENCE.md
```

The old public nouns `acl`, `service-profile`, and `internet-profile` are not canonical v2.4.0 target resources.

## 47. Security-impact confirmation

Interactive confirmation is required for meaningful access broadening.

Example:

```text
Policy behavior will change

Adding to Network Object external2:
  openai.com

Affected Internet Access rule allow-web
  Access broadened under the current policy mode

Continue? [y/N]:
```

Automated/direct workflows require an explicit non-interactive acknowledgement mechanism defined by implementation; they must not bypass the impact check silently.

## 48. Release transition from legacy state

The v2.4 target does not use these as public authority:

- `registry.json` as control-plane authority.
- `egress-control.json` as control-plane authority.
- legacy `service-profile` public resource.
- legacy `internet-profile` public resource.
- legacy ACL public model.
- a v2.4.x MCP exclusion as product policy.

The authoritative store is embedded SQLite. Do not maintain dual writes that treat legacy JSON as a second control-plane authority. A one-time migration may protect existing lab state.

## 49. Stable-release qualification gates

The final exact HEAD must prove at least:

```text
CONTROL_PLANE_DB=PASS
NETWORK_OBJECT_MODEL=PASS
SERVICE_OBJECT_MODEL=PASS
PERMISSION_OBJECT_MODEL=PASS
MANAGED_HOST_MODEL=PASS
ENDPOINT_ADDRESS_INVENTORY=PASS
REMOTE_SERVICE_MODEL=PASS

REMOTE_ACCESS_POLICY=PASS
INTERNET_ACCESS_POLICY=PASS
AI_ACCESS_POLICY=PASS
BLACKLIST_WHITELIST_SEMANTICS=PASS
NO_RULE_ORDERING=PASS
NO_PER_RULE_ACTION=PASS
INITIAL_NO_POLICY_ALLOW=PASS

POLICY_IMPACT_ANALYSIS=PASS
REFERENCE_PROTECTION=PASS
CONCURRENT_EDIT_PROTECTION=PASS

MCP_BRIDGE=PASS
MCP_AUTH=PASS
MCP_HOST_ROUTING=PASS
MCP_CAPABILITY_ENFORCEMENT=PASS
MCP_FILE_SCOPE=PASS
MCP_AUDIT=PASS
MCP_REAL_E2E=PASS

SQLITE_MIGRATION_FRAMEWORK=PASS
TRANSACTIONAL_MUTATION=PASS
REVISION_AUDIT=PASS
RUNTIME_GENERATION_CONSISTENCY=PASS
BACKUP_RESTORE=PASS
DB_CORRUPTION_FAIL_CLOSED=PASS
UPGRADE_MIGRATION=PASS

CLI_IA=PASS
FRESH_INSTALL=PASS
UNINSTALL_ZERO_RESIDUE=PASS
REINSTALL=PASS
MULTI_HOST_REAL_E2E=PASS
FULL_REAL_E2E_PASS_1=PASS
FULL_REAL_E2E_PASS_2=PASS
PASS1_HEAD==PASS2_HEAD
```

Any product/dependency code change between the two final Full Real E2E passes resets the pass counter.

## 50. Explicit non-goals for this architecture phase

The CLI foundation does not require these as dependencies before v2.4.0 stable; an independently maintained Web UI must follow the same current contract:

```text
Web UI
central multi-server SaaS control plane
PostgreSQL/MySQL/Redis service
HA database cluster
hundreds/thousands-endpoint orchestration
SIEM/reporting platform
automatic firewall rule changes
automatic DNS changes
```

Those can be added later without replacing the local SQLite control plane or the current public object and policy identity model.

## 51. Architecture freeze rule

Changes after this document is adopted are classified as:

```text
FOUNDATION CHANGE
  changes identity, schema authority, policy-mode semantics,
  MCP trust boundary, or backup/migration contract

IMPLEMENTATION DETAIL
  changes internal module layout, serialization, query shape, UI spacing,
  or another detail that preserves this contract
```

A foundation change requires an explicit architecture decision before implementation. Implementation details do not.

## 52. Documentation authority

Use `DOCUMENTATION_INDEX.md` for the current document map. For the target AI onboarding flow use `AI_ACCESS_MCP.md`. Historical migration decisions and replaced specifications live in Git history; current database migration and release qualification remain governed by `UPGRADE.md`, `VERSION_POLICY.md`, `RELEASE_CHECKLIST.md`, and `RELEASE_VALIDATION.md`.

### Isolated Agent lifecycle integration (2026-12-15)
The existing signed management transport exposes private Relay review only through an explicitly attached isolated frontend owner. The reply binds the exact Server epoch and opaque plan digest, the authenticated owner's enabled route count and readiness, and (only for that owner) a minimal retained lease receipt for retirement after ambiguous delivery. It returns neither route targets nor credentials, and never proves activation. New reservations serialize with the maintenance lifecycle lock; existing material and revoke operations continue to use their retained lease and exact frontend transaction. The portable lifecycle module and Windows lifecycle script support explicit isolated review, one-shot start with the reviewed epoch/digest, and cold retirement of the retained Server lease. They durably consume the workspace before reservation and never replay it. Normal installed worker commands are unchanged; cold retirement does not infer local process or material absence, and no blind release or activation occurs. Native compilation and functional validation remain pending.
The periodic isolated owner reconciler may release an expired or revoked reservation only if no material, runtime claim, Direct receipt, local lane or control review ever existed, no transition/ownership journal remains, and the existing exact compare-and-release and port-absence checks succeed. Issued or ambiguous resources remain quarantined.

Issued local lanes are now reclaimed by the isolated shared frontend owner only after durable retirement, scheduler and callback drain, exact child and material teardown, independent current-generation negative control-route proof, and the existing CAS/dual-stack port checks. The proof receipt is rechecked inside the release transaction without recursive registry access. A closed callback listener alone is not proof that its bounded workers have finished; retain its object and material until nonblocking drain confirmation. Startup can explicitly quarantine persisted leases and recover an empty verified frontend before attaching the owner. Cold issued leases lacking an exact local owner remain quarantined. This is an isolated integration seam, not installed service enablement or executed native qualification.

### Completed runtime retirement across restart
Server and POSIX Agent use explicitly owned private session material rather than recursively cleaned temporary directories. The directory and each created token/certificate/key/config file are checked by identity, owner-only mode and content digest before deletion; unexpected or replaced entries are retained, and no object finalizer deletes them. Stock FRP children are launched in a separate process group; the exact child must exit and the group must be absent before cleanup (no signal is sent to unknown prior processes). A local Server runtime retirement receipt is written to the existing retiring lease only after the current owner has proven child/group, material, callback, scheduler and Direct resource teardown. It binds the existing claim, scope, issued material and Direct receipt digests. The receipt is not a public activation or policy grant. A restart may finish the separate release transaction for this already-retired record after fresh negative frontend/worker proof and existing dual-stack port/kernel checks; an issued record without this completed receipt remains quarantined. No prior PID, unowned path or material is replayed. Unknown crashes before completed teardown, installed service selection, and platform-specific runtime qualification remain open. No installed activation is enabled by this change.


### Remote Service TLS staged lifecycle (2026-12-16)
The existing protected per-SAN-scope record is the sole staged certificate authority. Version 2 retains at most one prior key/chain candidate in the same atomic record; legacy version 1 remains readable. Rotation (manual import), rollback and local withdrawal change an opaque scope revision. The plan binds that revision so restoring identical leaf material cannot resurrect a stale reviewed lease. Explicit rollback and withdrawal use exact revision CAS and confirmation through the existing Certificates CLI/menu. Rollback validates the prior certificate and consumes history; local withdrawal retains a public SAN tombstone, not a private key or fallback candidate. Exact-name withdrawal cannot silently select a wildcard. Status reports manual renewal due/required independently of listener activation. Old binaries fail closed on version 2; downgrade and backup/restore qualification are still required. No CA revocation, live atomic frontend cutover, automatic ACME or public exposure is claimed. Existing Relay retirement/review owns the next runtime transition.


### Installed single443 public candidate (2026-12-16)
The internal explicit `web_relay_public_ingress` boolean selects TCP/80 only on the canonical single443 topology with a disjoint private pool and TCP/443 frontend. It is mutually exclusive with the high-port qualification selector. It is not a new public CLI setting or an enabled-by-default feature. The same native Allocator, MCP observation and prepare paths select the existing owner; no independent proxy or authorization authority is added. Public HTTP scope participates in the reviewed plan and installed schema-3 generation journal. Nginx shares IPv4 TCP/80 with its existing named ACME HTTP-01 vhost; unknown Hosts reject, and every reviewed route uses the existing owned private Unix listener. The current nginx master must own any existing TCP/80 listeners before staging; reload and independent route proof remain mandatory. Retirement permits the unchanged ACME listener only when the exact current frontend rejects retired Hosts (404/421) and old sockets/workers are absent. No live activation, ACME issuance/renewal, external-vhost or legacy SNI coexistence, Direct topology, IPv6 publication or end-user E2E is claimed.


### Existing single443 frontend coexistence source (2026-12-16)
The explicit installed public candidate now carries an exact existing frontend review: canonical legacy HTTPS SNI-to-port map and external vhost configuration digest. A change invalidates the Web plan/lease review. The legacy raw TLS map retains its existing target port and transport semantics through the private stream hop; it is not admitted via the new Web broker and this does not claim to improve its original-source semantics. Operator-managed external HTTPS vhosts are routed to the shared inner TLS listener, with exact SNI/Host binding and trusted Unix source restoration in the installed owner. No additional public or private TCP listener is allocated. The ordinary stream renderer also avoids duplicate TCP/443 binds with external vhosts. High-port Web qualification retains its previous restrictions. These are source-level coexistence changes, not independent route-health receipts; native tests must verify existing endpoints, policy, route changes, rollback and external certificate replacement before product activation. Direct preflight reports its existing FRPS bind conflict and requires compatible reviewed topology; it does not move FRPS, enable Nginx, change deployment mode or open alternate ports.


### External native ingress integration checkpoint (2026-12-16)

The protected external vhost manifest now includes reviewed native HTTP fragments, with additive legacy include migration. Both legacy structured and native exact names join the existing SNI inventory; the literal loopback backend ports participate in the allocator/pool conflict review. A direct HTTP renderer uses the operator includes unchanged. The stream renderer compiles the reviewed native HTTPS listener onto the same existing inner loopback or trusted Unix TLS listener, with SNI/Host binding; HTTP-only servers keep their listener. Separate source and exact compiled byte digests prevent silent loss of modified generated authority. Mixed HTTP/HTTPS blocks and competing real-IP trust on the Unix hop fail closed. The existing owned Relay generation verifies external differential observations before promotion and on recovery; ordinary TLS, update and restore use the same health contract. Native isolated tests verified actual legacy TLS passthrough plus external HTTPS, and original source restoration on the private Unix PROXY hop. This is not a new proxy, an installed/public activation receipt, or evidence of complete installed dual-FRPC qualification.

### Managed installed Agent Relay lifecycle (2026-12-16)
The existing signed owner review now supports request protocol v2 with a strict managed-lifecycle eligibility bit; v1 response shape remains unchanged. Only the exact installed public candidate may grant eligibility, not a high-port or isolated fixture. An internal explicit Linux worker option selects managed reconciliation within the ordinary heartbeat loop. It uses the same authenticated plan, fresh one-shot reservation/CSR, stock frpc and owner/synchronization locks; it never reuses an attempt directory or cached grant. A new attempt requires confirmed local child/material retirement, signed revoke acknowledgement for any acquired lease, and a fresh signed review with no retained lease. Paused/offline heartbeat suspends the Relay without replacing ordinary Agent runtime. Consumed and retired attempt markers fence restart; incomplete attempts cannot be replayed automatically, even if a transport response was lost. Confirmed local exit permits release of the local owner lock for explicit recovery. No automatic recovery of an unknown old child or ambiguous reservation, default service-unit activation, certificate seamless cutover or real network acceptance is claimed. Incomplete-attempt recovery and completed-history retention remain explicit integration tasks.


### Managed Relay retirement recovery (2026-12-16)
The existing exact owner writes a durable local-stop receipt only after its child and material cleanup complete. The internal `private-relay-recover` lifecycle entry point holds the same local owner and writer barriers, accepts bounded owner-only JSON evidence and refuses unknown residual material. For an acknowledged lease, it compares owner, epoch, lease ID, scope digest and expiry to fresh signed Server inventory before exact idempotent revoke. A further signed review must establish that no lease remains before the retirement marker is committed. An unresolved reservation with no acknowledged lease cannot be inferred absent from a later empty inventory because an older request might still arrive. It stays fenced. No cold process adoption, PID-based cleanup, deletion of historical receipts, automatic regrant, or deployed configuration change. Recovery of pre-stop crashes, definitive ambiguous-reservation fencing and history retention remain open.


### Managed reservation attempt fence (2026-12-16)
The signed v3 owner review returns the next monotonic sequence for the exact installed public single443 candidate. A v2 reservation request binds the sequence, random attempt ID and current reviewed epoch/plan digest to the existing authenticated management identity. The same canonical registry and SQLite write transaction commits the lease and one per-owner high-water record; there is no unbounded per-attempt Server ledger. The existing signed revoke route accepts v2 attempt cancellation: if cancellation wins, the sequence is consumed before reservation; if reservation wins, the exact retained lease is retired atomically and remains quarantined until the existing supervised release. Duplicate cancellation of the same current operation is safe; stale sequences, different attempt IDs, changed epoch/identity or unrelated leases fail closed. Agent durably records the attempt before reservation and can reconcile lost responses only after verified local stop, using signed cancellation receipts with no retained lease. Historical v1 ambiguous reserves, unknown local child/material, replaced authority and superseded attempt recovery are not silently cleared. v1 review/reserve/revoke and v2 review stay compatible; v3 workers do not fall back to unfenced reservation. No extra public endpoint, permission, runtime activation or installed unit change. Native transport and restore qualification still required.


### Exact-host staged ACME and reinstall retention (2026-12-16)
Explicit publication settings survive installer regeneration, subject to canonical pool/range and installed quiescence checks. The Remote Service certificate issue/renew path requires one canonical assigned enabled HTTPS server-termination publication, exact public candidate selection and current plan/config/epoch review. The existing external issuance lock, account engine, HTTP-01 recovery receipt and lifecycle CAS are reused without mutating MCP intent or active certificate. Temporary challenge routing preserves any existing MCP HTTP-01 hostname; it is compensated before exact SAN and revision-checked staging. Uncertain compensation retains existing recovery evidence. Only quiescent frontend issuance is implemented: active Relay generation support, scheduled automatic renewal, actual public CA/browser proof and native installer lifecycle qualification remain open.


### Scheduled exact-scope ACME renewal (2026-12-16)
The canonical certificate record optionally stores explicit auto-renew authority from successful reviewed ACME issuance, bound to the exact hostname, publication ID, Server epoch, directory and contact. Old records and imported material have no automatic authority. The existing twelve-hour renewal entry point considers certificates within the thirty-day expiry window, handles at most four orders per invocation, and records retry delay on the exact current revision/policy without changing leaf material. Changed authority, active/retained Relay or invalid inventory defer. Manual replacement without opt-in, rollback and withdrawal discard scheduled authority. During quiescent issuance, the existing TLS issuance receipt is committed under the registry lock after verifying no retained Relay, and new reserve/review sees that receipt until successful compensation and staged commit. No automatic active-route retirement or live certificate generation rotation is implemented. Old binaries may reject records with the optional renewal policy; native downgrade/restore qualification remains required.


### Port-to-FQDN replacement review (2026-12-16)
The canonical Server read-only review acquires the registry lock and one SQLite snapshot, matches the exact existing port claim and registry service, resolves the current Service Object/destination, and verifies the existing policy proxy owner. The same hostname allocator as pending creation proposes a collision-free replacement without removing the existing alias. The review binds epoch, DB revision, source ID/generation, config digest, effective selector and candidate certificate revision. It returns a deterministic digest with REVIEW_ONLY / NOT_ACTIVE, never a reservation or activation receipt; replacement runtime proof and explicit cutover remain mandatory. The prior port, policy, registry and publication are untouched. The default-new-web switch stays disabled pending qualified ingress.


### Public Web data-plane policy admission (2026-12-16)
Bare pending intent and an authenticated Relay lease alone remain insufficient to pass the public/legacy Remote Access gate. For the explicitly selected installed public single443 candidate only, after consuming an exact native socket source correlation, the supervisor checks the active scheduler's transferred resource owner, verified generation, exact route listener, current native child and lease before handing the lease to the existing policy evaluator. The same SQLite policy snapshot independently checks current installed selection, durable runtime claim and scope, expiry, epoch, plan digest, desired route and selector. Only that private path may pass the pending-row disabled sentinel; the canonical Remote Access decision still decides every connection. No default, policy rule, permission or installed service change. High-port/isolated fixtures and ordinary callbacks do not get this proof. Synthetic policy allow/deny tests do not establish native or production activation.


### Normal installed Linux Agent Relay lifecycle (2026-12-16)
The standard lifecycle worker lazily enables its existing managed Relay component only on a canonical root-owned Linux Agent and an additive owner-scoped heartbeat hint from a selected Server. The discovery hint is not authority: each new attempt requires the existing signed v3 review and sequence, local owner lock, maintenance barriers, clear history and a second exact review before reserve. Ordinary heartbeat/reconciliation and Port projection are unchanged; no hint means no extra review, no owner lock and no private material creation. The owner lock is held through confirmed local retirement and released when idle; unknown local history prevents replacement. Legacy Servers and noncanonical platforms retain their original behavior. Retained/ambiguous operations still require the existing explicit recovery; no new permission, service or activation default. Native installed qualification and continuous lease renewal remain required.


### Managed operational deadline renewal (2026-12-16)
An additive authenticated heartbeat capability negotiates reservation protocol v3. The existing maximum one-hour credential lifetime is immutable; its shorter 15-minute operational deadline can be extended via a separate signed owner renewal request with exact previous-deadline CAS. Only the owned installed public scheduler, claimed native runtime, unchanged enrollment/epoch/scope/plan and live operational deadline permit renewal. The canonical SQLite record retains the same lease identity, material and runtime claim; concurrent read snapshots tolerate only monotonic extension of that one field. The Agent begins renewal five minutes before expiry, bounds it by the original wall-clock and monotonic credential deadline, and retires on ambiguous response. Existing status and revoke receipts still bind the immutable hard expiry, including local recovery after a lost renewal receipt. No new public listener, change to Remote Access rules, CA key retention or credential reissue. Old binaries may reject renewable records; retire/release before downgrade. A rolling credential/generation handover at the hard cap is still needed for indefinite continuity, and installed dispatch and live traffic must be qualified.


### Live owner ingress observation (2026-12-16)
The existing signed status operation supports an additive v2 response with INGRESS_READY or UNVERIFIED and exact owner publication IDs/generations. The installed public supervisor checks the current scheduler and verified frontend, previously authenticated native RunID, and exact loopback listener ownership by its FRPS process, then the existing signed operation revalidates the durable lease and current scope in its policy snapshot. This observation does not grant traffic, change configuration or establish target application health. Agent show remote-service(s) observes one current local attempt with no cached readiness and matches epoch/ID/generation; stopped, missing, stale or unreachable evidence does not promote the reservation. Server reservation views do not pretend to have live observer access. Installed native E2E and Server-local live view remain required, as does credential generation handover.


### Normal worker stopped-attempt recovery (2026-12-16)
On a selected normal installed Linux Agent, only a sequence-fenced attempt with an existing durable local stop marker is eligible for the existing recovery operation. The normal worker obtains the existing owner and maintenance locks before examining history; it waits for exact signed cancellation or revocation and Server absence before new review and reservation. A lost response consumes the old attempt and detaches it only after confirmed local stop; uncertain child/material, unfenced ambiguity, multiple unfinished attempts or changed authority remain blocked. A new reservation always uses a fresh sequence and review, never repeats the original write. This is reconnect recovery, not an overlapping runtime or certificate generation handover; the current hard-expiry shared generation still has an interruption.


### Accepted connection versus shared frontend ownership (2026-12-16)
The existing scheduler pins each accepted connection to its original scheduler instance, lease, listener and proxy. Admission and ongoing transport authorization require that same identity; replacement scheduler ownership cannot revive an older connection. A per-lease fence rejects newly accepted or queued traffic and interrupts only its owned sockets, with independent connection-drain observation. This is a connection lifecycle boundary, not permission to reuse a port or unlink a listener. The installed owner still retires the whole immutable frontend generation, preserving the existing journal and quarantine. Independent persistent candidate/active/draining generation ownership and verified rolling handover are outstanding.


### Generation-scoped Web socket identity (2026-12-16)
New resource stages use their existing transaction ID as a durable socket namespace. Each route's Unix listener path derives from namespace plus publication ID; the Nginx TLS termination path derives from namespace independently. The same identity is included in rendered frontend review and resource receipt, checked against the bound journal, native worker/peer observations and retirement/reboot absence proofs. Legacy receipts without the namespace use their original names. Unpublished cleanup refuses an unreceipted termination socket or configuration reference to that namespace and cannot remove another generation's sockets by publication ID. This does not relax the current single-generation journal or one-lease-per-owner authority; overlapping installed generation ownership and verified handover remain outstanding.

### Bound Web resource predecessor/successor ownership

The canonical resource ledger accepts a maximum of two generation-keyed records. An overlapping write requires the exact ACTIVE predecessor journal and configuration digest, a shared source topology and disjoint material/socket paths. Each record is independently CAS-bound and sealed; legacy single-record format is preserved when only one record remains. Unpublished successor discard requires exact file/socket ownership and kernel-listener absence, leaving the active resource record and journal unchanged. Legacy operations cannot implicitly select one of multiple generations. This is resource staging and discard, not live activation, dual-lease admission, or installed cold-recovery qualification.

Cold recovery now recognizes the two-record resource inventory only with an exact ACTIVE predecessor journal and unchanged observed frontend bytes. The other record must be an unpublished successor with the predecessor config digest and no referenced resource paths. The existing lifecycle/maintenance lock and ledger CAS serialize candidate-only cleanup after lease quarantine. Same-boot cleanup uses exact inode and listener absence; prior-boot absence never authorizes deletion. Interrupted reduction is retryable without dropping predecessor evidence. The ordinary clean-frontend retirement still independently verifies old routes/workers; uncertainty retains quarantine. No live rolling cutover or parallel lease authority is implied.

The initial native Web activation may overlap an exactly verified control-only predecessor only when control reviews are identical and the canonical reviewed idle timeout is present. A boot/config-bound durable predecessor-worker receipt is committed before HUP; runtime admission requires an in-memory arm from that exact prior proof, disjoint current PID/start identities and actual native shutdown titles on every surviving prior worker. Route probes and Unix peer receipts use the current cohort, not all master children. A bounded monotonic deadline derived from the existing idle timeout fences admission if a predecessor remains; it is not authority to kill a process or release resources. Normal predecessor exit returns to the existing fast path after proof. Cold recovery and clean retirement remain strict, and old binaries may reject the optional receipt until retirement. Live Web-to-Web handover and same-owner parallel lease authority are still required.

The existing shared frontend owner retains one active stage and at most one unpublished successor with an independent detached route probe. Staging and exact cancellation preserve the serving scheduler and its lease/route bindings. Candidate failure is compensated only under unchanged predecessor evidence; otherwise retain quarantine. No automatic replacement or lease admission is enabled by staging.

The optional schema-3 web_predecessor receipt binds the previous resource snapshot, exact Web review, TLS termination inode and reaped state to the successor resource prior digest. The reader distinguishes both applied generations even when their plan digests are identical. A published pair cannot enter unpublished-stage cleanup. Existing installed prestart and live cold-recovery paths preserve both receipts while preparing the ordinary frontend, then use exact per-snapshot cleanup and a single inventory CAS after the existing clean running/negative-route proof. Missing resources do not imply release before proof; prior-boot absence never authorizes unlink. Live paired transition is not enabled yet; older binaries may reject this optional journal field.

The native paired transition verifies the existing active peer before installing the detached successor probe. Its paired journal and boot-bound worker receipt are durable before the internal admission fence and exact HUP; only successful candidate route and current worker proof permits ACTIVE promotion. Unconfirmed paired transitions preserve both snapshots for the existing cold retirement. Predecessor cleanup requires closed exact listener descriptors, absence of old worker identities, independent current running proof and exact resource removal. Persist reaped before reducing the inventory so interruption is recoverable. Scheduler drain and ownership transfer remain required before enabling live replacement; no alternate public admission path or rollback to unverified old bytes.

Same-scope Web replacement retains exactly one draining scheduler under the existing supervisor. Post-callback admission pins the accepted socket/route/peer receipt; durable paired APPLYING intent precedes the freeze of new and not-yet-admitted connections. Only the explicitly retained scheduler may continue its pinned connections, subject to unchanged live lease authority, exact process/socket ownership, durable predecessor and current generation proof, and monotonic drain deadline. The current scheduler uses the existing aggregate admission cap minus still-owned predecessor sockets. Reconciliation, lease stop and service shutdown preserve both ownership records until the applicable native absence proof. This is an internal lifecycle, not an alternate public policy path.

The managed replacement reservation is a bounded two-record exception in the existing lease inventory, never a second allocator or policy grant. An immutable replacement receipt binds the predecessor lease/scope and predecessor/current attempt identities to the durable high-water head. Both scopes differ only in transport ports; old authority and renewal are unchanged. The staged candidate cannot issue material, claim runtime or enter public admission. Exact candidate cancellation/release retains the old lease and permanently consumes its attempt. Predecessor release is denied until the dependent candidate is removed; cold recovery retains both port sets. This staged reservation is internal until the Server/Agent transition protocol is integrated.

**Signed promotion and Agent handoff checkpoint (2026-12-16):** the existing explicit installed qualification owner may dispatch a distinct enrolled, nonce-fenced promotion request bound to the exact candidate lease, epoch, scope and immutable replacement link. Protocol v4 status is read-only; only a fresh native serving observation matched to the current ledger yields SERVING or SETTLED and its stable selection digest/route generations. SETTLED requires the durable predecessor retirement anchor. Agent records consumed promotion intent before mutation, reconciles a lost response by status alone, retains the confirmed candidate and stops the predecessor under its local deadline and exact Server retirement evidence. The settled parent/adopted-child receipts preserve the original attempt history without rewriting signed reservation identity. The normal managed worker may schedule a bounded successor only with the additive selected-qualification capability, local maintenance fences and a fresh signed review. Two stopped attempts are recoverable only with both exact local-stop receipts, no unknown material and signed cancellation/absence; a cold unknown child is never resumed or inferred absent. Source and deterministic regressions do not establish native installed qualification or enable default publication.


Signed managed successor reservation reuses the existing HTTPS/ECDSA/nonce and registry transaction, with an explicit v4 session receipt binding both attempt identities and predecessor lease/scope. The installed dispatcher supplies only the exact live verified owner, not a request-supplied runtime object. The Agent persists successor intent before sending, validates the signed returned binding, and uses v3 attempt cancellation for ambiguous delivery. The active owner may release a never-issued candidate only after the current generation and lack of candidate mapping/runtime ownership are confirmed. Candidate material and public admission are not enabled by reservation; the next integration phase must establish distinct control/child preparation and exact promotion.

Managed successor material/claim preparation uses the existing registry transaction and canonical scope review with an explicit preparation boundary tied to the live predecessor. The candidate has a separate native FRPS child and callback fence; control callbacks use preparation authority while public admission and source correlation retain the original public authority path. The internal owner withholds Agent material pending exact control SNI publication proof. Candidate retirement does not retire the serving scheduler. Releasing an unpublished claimed candidate requires durable local teardown, exact current frontend proof excluding its previous/current mapping, and private port absence; uncertain cold material stays quarantined.

A prepared successor may contribute one explicitly linked control review to a paired Web generation. Its immutable review binds both attempt identities and the predecessor lease/scope. Rendering and recovery select the predecessor as the sole serving Web lease; changes beyond one linked control addition/removal or unchanged Web scope are rejected. Native verification must prove both SNI mappings and the exact new cohort before scheduler handoff; the old admitted connections retain their existing bounded authority. This internal control-coexistence transition is not yet an enabled management material delivery path. Subsequent promotion/removal must account for old nginx workers retained by long-lived FRP control streams as well as Web streams, without bypassing the existing negative proof or releasing either lease prematurely. For an exact paired ACTIVE journal, the old scheduler enforces its own Web drain deadline; an owned, shutting-down predecessor that retains a control stream does not invalidate current-cohort admission solely because that deadline expires. Old workers are excluded from new admission, and worker disappearance remains mandatory for resource reclamation. The recovery inventory can now validate up to four linked, non-branching Web snapshots (initial Web, control publication, serving promotion, control removal). A retained cohort receipt binds boot identity, exact PID/start set, adjacent config hashes and independent Web ownership; the optional first control-only cohort has no Web resources. Retirement preserves every snapshot and requires strict clean-generation and negative-route proof. The live owner may stage the next same-scope Web generation after the previous Web scheduler has durably drained, even if its exact Nginx cohort still owns control connections. At most four Web resource generations and one initial control-only predecessor are retained. Each new admission uses only the independently verified current cohort, while the historical schedulers have no open listeners or admitted application sockets. The bounded chain retains all old material and resource records until every exact old worker is absent, then removes the whole old chain under the lifecycle lock and rechecks current ownership before ledger clearance. A full chain rejects further staging before creating resources; cold owners never inherit live authority. The internal signed successor material handoff now binds protocol v2 to both managed attempts, exact candidate scope, reviewed control endpoint and local CSR. It prepares the independent FRPS child, publishes its control SNI using the paired generation writer, and returns the signed response only after the ACTIVE journal, exact current Web owner, original serving lease and candidate control-only authority are independently rechecked. Signed status v3 distinguishes PREPARED (native Login/RunID and all owned proxy listeners) from INGRESS_READY; candidate status always has authority_current=false and never renews or admits Web traffic. The Agent can start a separately owned successor child from the exact durable reservation, with exclusive material-attempt and local-stop receipts; a lost request is consumed and candidate cleanup does not stop the serving child. Two unfinished attempts remain fail-closed on cold recovery. The installed material dispatcher and automatic successor start remain disabled until changed-serving-lease promotion, published cancellation and exact retirement/recovery are integrated.
