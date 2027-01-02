# Data Relay Link 3.0 — Team workspace and IPv6 expansion

> **Status:** planned scope update, owner request 2026-12-29. No implementation or release qualification is claimed.
> **Applies to:** Link 3.0 only. Link 2.4 remains on its existing release path. Preserve all existing 3.0 commitments and the single-Core/native-first deployment model.
> **Authority:** accepted expansion of [Product Master](PRODUCT_MASTER.md) and [Roadmap](DATA_RELAY_ROADMAP.md); detailed Web behavior in [Web Management](WEB_MANAGEMENT.md) and acceptance in [V30 acceptance](V30_ACCEPTANCE_PLAN.md).

## 1. Admission and priorities

| ID | Priority for 3.0 | Outcome |
|---|---|---|
| V30-T01 | P0 must ship | Personal/team Workspace ownership and scoped management RBAC; no other user's/team's resources can be mutated accidentally |
| V30-N01 | P0 must ship | Native dual-stack IPv4/IPv6 support for the existing product surfaces; IPv6-only qualification |
| V30-I01 | P1 must ship, optional at deployment | Generic OIDC for corporate or private IdP, alongside local users/TOTP and offline recovery |
| V30-E01 | P1 must ship | Reusable Enrollment Profiles; issue a fresh bounded single-use enrollment for every Host |
| V30-J01 | P1 must ship | A single scoped request/reviewer step over existing Temporary Access, not a governance engine |
| V30-K01 | P1 verify then close the gap | Safe Agent reauthentication/key replacement while retaining authorized Host configuration; use existing lifecycle if it already fulfills this contract |

These features are selected for 1–100 Hosts and team collaboration, not competitor feature parity. Existing Host Approval/Quarantine, staged updates, service accounts, events/webhooks, policy builder/simulator/preview, access hygiene and live access visualization remain required, not duplicate work. Actual 2.4 fixes must be inherited and qualified on the 3.0 candidate before this new work ships.

## 2. Workspace authorization and object ownership (V30-T01)

A Workspace is a Core-enforced **administrative isolation boundary**, not a network/host/service/permission Group, a UI filter, a second fleet/controller or separate SQLite database. Personal workspaces and team workspaces are assigned immutable IDs. A Team is a collection of people with membership/role bindings to workspaces; one person may belong to several teams and hold different roles. Host Groups remain selectors for policy; group membership cannot by itself grant administrative rights. Each owned Host has exactly one workspace, immutable Host identity, enrolling human/service principal and recording time. Read-only ownership history is preserved through rename, reboot, update and recovery. Resources are owned by the workspace, not the individual's login lifetime. A personal workspace is private by default. Platform-owned resources (Server, global policy, shared port pools, credentials, service endpoints) are not silently copied into personal/team scope.

Every scoped object (Host, service, policy/rule, network/service/permission object and group, enrollment/profile, proxy user, AI Identity, Service Account, Job, request, audit event, revision/change plan, saved test) has a server-resolved owner/scope or an explicit platform scope. Inherited and explicit shared-use references are typed; the default is no cross-workspace reference. Moving/ownership transfer is an explicit privileged Change Plan with impact, policy revalidation and audit; failure leaves old ownership/state. Existing 2.4 inventory migrates to a platform-owned/default administrative workspace, no automatic personal exposure; only explicit admin allocation moves resources. Do not change existing policy decisions or re-enroll on migration. Backups, restore, rollback, export and services cannot erase scope, revive revoked grants or expose other workspaces.

| Role / assignment | Scope and powers |
|---|---|
| Platform Administrator | global infrastructure/security, team creation, role delegation, recovery, all workspaces |
| Team Administrator | that team's users/roles, enrollment, Hosts/services, scoped Remote/Internet/AI rules, access requests and allowed sharing; no global bypass |
| Host Operator | scoped enrollment/Host and service lifecycle only for owned or delegated resources; no policy privilege escalation |
| Policy Manager | scoped rule/object/group changes subject to delegated ceilings; no new role rights, no global policy mutation |
| Viewer (Read Only) | approved scope and resource metadata, filtered audit/diagnostics; no mutation |

Preserve existing Admin/Operator/Read Only as compatible role templates mapped to scoped bindings; enforce separate capabilities for registering a Host, service CRUD, policy CRUD, request review, approve/quarantine, revoke/retire, and sharing. Template or scope changes never enlarge the caller's delegated ceiling. Team Admin cannot grant Platform Admin or another workspace's rights. Delegated access has explicit principal, resource, action, optional TTL and owner; use-only access never imply manage/delete rights. The platform can grant cross-workspace access without moving ownership. A team can approve/share only resources it owns and only within allowed platform limits. Foreign destination/source references need explicit shared-use authorizations; no arbitrary IP, name, group or ID substitution. Team membership deletion revokes its bindings, active authorizations, applicable operator/AI sessions, credentials/unused enrollment and cancelable running Jobs; re-validate in-progress work at each authorization boundary. A Host stays owned by its team rather than becoming unowned when its creator leaves.

Management rights and actual network/OS access are different. A human administrator needs both the capability and resource scope; a data-plane request must also satisfy current Remote / Internet / AI Access policies and local Agent execution approval (where applicable). Scope checks must not turn platform deny, current effective policy, revocation or a local OS restriction into allow. Preserve supported BLACKLIST/WHITELIST policy semantics rather than invent new rule ordering; introduce explicit, fail-closed administrative/data access scope gates ahead of scoped policy mutations, ensure any scoped rules cannot broaden access beyond platform ceilings. Raw TCP/IP attribution remains honest: never pretend a source IP proves an operator or Host identity. Reject ambiguous selectors rather than allowing another host behind a shared NAT. Server-self management remains separately authorized; workspace rights do not grant local root/sudo.

One Core management decision for **Web, CLI, Bundle, Automation API, and authorized management MCP operations**: actor + capability + immutable resource ID + actual scope + expected revision. Derive scope from authenticated server-side identity/binding, not supplied Workspace header/client claims. Evaluate each row, list/count/search/export/graph/preview/audit result and nested references server-side; do not leak names/counts/secrets via errors, filters, suggestions or status. Bind approval and Change Plan to actor, scope, target IDs and reviewed revision; re-evaluate at apply and job dispatch; revoke tokens/bindings without relying on UI. Team-scoped backups/exports cannot import or overwrite another workspace. Local privileged emergency/recovery CLI remains available without Web or IdP; document and audit it separately, do not grant team users root/sudo on the Link Server. Normal operators authenticate to the management service. Existing management MCP allowlist remains bounded; no new unrestricted MCP administrative tool.

## 3. Web UX contract

Use current Foundation authentication, user-administration and product-shell components and common design tokens, not a new UI library. Desktop/laptop first (1280, 1366, 1440, 1920 px) with accessible keyboard/focus and responsive mobile fallback; render actual code-driven UI, not generated reference images as acceptance. Top-left visible Workspace selector: My Workspace, joined team names, All Workspaces (Platform Admin only). Default to authorized last/selected scope, invalidate cached/list/detail/URL scopes on switch or membership change. Scope and privilege are visible on every action/confirmation; no hidden scope guess.

```text
Overview
Infrastructure
  Managed Hosts
  Connect Agent
  Remote Services
  Objects & Groups
Access Control
  Remote Access
  Internet Access
  AI Access
  Access Requests
  Policy Test / Draft Workspace
Operations / Observability / Audit
Administration
  Users
  Teams & Workspaces
  Roles
  System
```

Retain existing navigation grouping, page names and workflow coverage; this is context-aware extension rather than independent redesign. Managed Hosts view: My Hosts, Team Hosts, Shared with Me; columns Name, status, owning workspace, registered by, groups, services, last seen, OS; filters/search within current access. Host detail shows Overview, Services, Access, AI Access, Activity with immutable identity, owner, share provenance and allowed actions. Users/Teams detail shows roster, role bindings, grants, pending registrations, Hosts and audit. Preview on enrollment/role/share/policy change shows actor, explicit workspace, exact affected resources, inherited/platform constraints and any active-access impact. Disabled controls explain lack of permission; hidden data is never returned by Core.

Example: Alice selects Engineering → Connect Agent → Linux/profile → hostname build01 → issue fresh command → install on target → Engineering-owned Host registered by Alice → add SSH/HTTPS or edit only permitted scoped rules. Bob in SOC cannot discover or modify build01. If Bob needs limited investigation, request access to an explicitly shareable target; Engineering reviewer approves a bounded use-only grant, not rule edit or team membership. Audit shows both actors, scope and TTL; expiry denies new authorization and live termination only where current plane guarantees it. Team Admin can transfer responsibility without changing Host identity by reviewed owner transfer. Platform Admin uses All Workspaces to diagnose overlap/conflict, not to bypass confirmation.

## 4. IPv4 and IPv6 (V30-N01)

Support IPv4-only, dual-stack and IPv6-only paths within Link's existing product scope. This is not network-wide IPv6 VPN or UDP. Specify separate supported address families for public/management listeners, Agent-to-Server transport, Remote Service public Port/Fixed TCP/FQDN, Agent destination, source ACL (CIDR/address), controlled Internet Access destination and source and MCP HTTPS. Both families must be functional without NAT64 assumptions; a v6-only target/user/Agent can use supported existing flows as appropriate (v4/v6 bridging only where explicit endpoint mapping is supported). Retain DNS A/AAAA, literal bracket syntax, unambiguous address/port parse, certificate verification and actual public endpoint discovery.

Review and qualify existing IPv4 bind assumptions in FRP configuration, allocator and Fixed TCP listener; reserve port collision rules atomically across dual-stack listeners, explicitly set IPv6-only/dual binding behavior to avoid duplicate ownership, use the same authorization and audit across both families. Canonicalize IPv4-mapped IPv6 for policy comparison without accidentally widening IPv4 ranges; `::/0` is IPv6 only and `0.0.0.0/0` IPv4 only. Handle malformed, special-purpose and scoped/link-local addresses explicitly, reject unsupported scope rather than silently strip zone; ensure no IPv6 path bypasses local policy, source identity, deny rules, port limits or trust. Retain supported offline/zero-touch, customer proxy (when supported), Direct/single443, TLS/DNS lifecycle, diagnostic truth and native Windows/Linux/macOS Agent support. No new IPv6 claims until real address-family qualification; no forced FRP fork or UDP. External DNS/firewall prerequisites remain operator-controlled and validated, not silently changed.

Official FRP listener configuration and address syntax: [FRP server config](https://gofrp.org/en/docs/reference/server-configures/), [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.html), [RFC 4291](https://www.rfc-editor.org/info/rfc4291/). Tailscale [IPv6](https://tailscale.com/docs/concepts/ipv6) demonstrates the dual-stack expectation, not a reason for Link to copy its overlay.

## 5. Optional corporate sign-in (V30-I01)

Offer generic OIDC as an optional authentication adapter (e.g. corporate Entra ID or self-hosted Keycloak). Existing local username/password, per-user TOTP, offline recovery and independent CLI/Core operation remain; no SaaS IdP required. Configuration via Platform Admin UI → Administration → Identity providers: issuer, client configuration, approved callback/claims, test discovery/login, explicit activation, safe disable/failure recovery. Use standard authorization code flow and PKCE where applicable; validate issuer/audience/signature/nonce/state/expiry and secure redirects/session handling. Treat identities as stable issuer+subject, not same display name/email. Map only explicitly approved group claims to local workspace membership/role ceilings; user stays unprivileged until assigned, never map external claims to Platform Admin automatically. Apply local session/expiry/revocation; re-evaluate external membership on supported refresh or re-login and bound stale entitlement; removing local membership must revoke immediately. No automatic SCIM, SAML, direct LDAP, full IdP platform, remote IdP dependency for relay enforcement, or secret in ordinary logs/exports. Test private IdP and unavailable IdP/local admin recovery.

## 6. Enrollment Profiles (V30-E01)

Connect Agent UI reuses scope-bound profile: name/revision, allowed platform, owning workspace, preselected Host Group(s), approved default services and permissions, optional approval requirement, and allowed operator bindings. Profile edits require scoped permission and preview, must never retroactively alter issued/registered Hosts unless explicit reviewed changes. Profile is not a credential; no reusable long-lived token. Issue one fresh, expiring, single-use Zero-Touch entry per Host, scope/grant bound by Core at issuance/claim, display once, no credential recovered via list/history/API; invalidate on profile revocation or relevant permission change before claim. Enroller chooses only authorized profiles/targets. Pre-approval remains narrowly authorized and OFF by default; team-level grant may enable within platform guardrails. Reuse current installer, job completion, artifact trust, short URL, and enrollment authority. Manual enrollment remains on its existing supported platforms. UI: Profiles list, Create/Edit/Disable, Connect Agent picks a profile and previews exact scope/permissions before issuing; no new agent workflow.

## 7. Scoped one-step temporary access (V30-J01)

Upgrade existing limited JIT request/review feature to required 3.0 functionality for the new team boundary. One requester selects one eligible shared/own resource, existing access-plane target/template, permissions, reason and bounded TTL; one authorized, distinct resource-owner reviewer approves or denies. Request visibility and exact permitted actions are scope-filtered. Revalidate eligible target, role, revision, TTL and ceiling on approval; if scope moved or reviewer lost authority, reject without mutation. Use normal Core Temporary Access grant/evaluator and existing per-plane expiry/cutoff behavior; grant is use-only unless separate explicit management delegation. No self-approval, multi-stage governance, automatic renewal, recurring approvals or external workflow engine. Audit requester/reviewer/resource, TTL, outcome; expose status UI/CLI (webhook optional). Disabled/expired/revoked new access must remain denied on restart/backup restore.

## 8. Agent reauthentication and key replacement (V30-K01)

Audit current Host trust revoke/retire and re-enrollment/recovery before adding code. Never relabel a different Agent as an existing immutable identity on ordinary enrollment. Existing trust-revoke must stop old key/authentication/jobs and preserve inventory/service/policy references pending recovery; retire remains distinct. For legitimate same-host reinstall/recovery or incident key compromise, define privileged, revision-bound recovery/rekey that proves possession or uses explicitly approved replacement enrollment + verified old/new identity binding; never trust client-supplied names/IP alone. Retain workspace, policy intent, stable logical Host reference and safe reservations where justified; rotate/revoke old credential, reject replay of old key, deny during uncertain intermediate state, avoid orphaned policy or privilege broadening, audit and prove reconnect. If existing implementation already satisfies this, qualify it instead of duplicating. Do not introduce forced periodic expiry that disconnects unattended Agents or a vault platform. Emergency lost-key recovery can require local or controlled enrollment steps, not reuse compromised credential. Document actual guarantees.

## 9. Delivery sequence and acceptance

DRL3-0 freeze object ownership, permission/role matrix, scoped query/write/approval contracts, IPv6 family matrix, OIDC mapping and key recovery. DRL3-1 Core scope schema/migration/queries/capabilities, family-aware address/allocator/policy primitives and credential lifecycle. DRL3-2 Foundation scope selector/roster and optional OIDC/local fallback. DRL3-3 scoped enrollment/profile, inventory CRUD, service and CLI/Bundle/API parity. DRL3-4 scoped rule builder, tests, access sharing and one-step temporary approval. DRL3-5/6 diagnostics, scoped audit/health/Jobs, existing staged updates and reauth. DRL3-7/8 harden and qualify combined candidate incl. 100 Hosts across teams, dual-stack and two real campaign repetitions. Keep security invariants in Core and use current accepted 3.0 work rather than restart. Develop features together before broad CI/acceptance; pin exact candidate and run affected targeted tests and full gates after integration. No 2.4 change, premature main merge, release, deployment or environment mutation.

## 10. Competitive evidence (official docs reviewed 2026-12-29)

These are public documentation/UI-guide observations, not authenticated competitor console tests or verified parity claims. Use patterns, not wholesale product architecture.

| Product | Relevant pattern to adopt or distinguish | Official reference |
|---|---|---|
| NetBird | Roles/peers/groups, auto-assigned setup-key groups, source/destination policy; scope-aware API/MCP; optional local and OIDC auth | [roles](https://docs.netbird.io/manage/team/user-roles), [access](https://docs.netbird.io/manage/access-control/manage-network-access), [setup keys](https://docs.netbird.io/manage/peers/register-machines-using-setup-keys), [IdP](https://docs.netbird.io/selfhosted/identity-providers) |
| Boundary | Org/project permission containers, scope selector, project targets and role grants | [Admin UI](https://developer.hashicorp.com/boundary/tutorials/get-started-community/community-get-started-console), [scopes](https://developer.hashicorp.com/boundary/docs/domain-model/scopes), [OIDC](https://developer.hashicorp.com/boundary/docs/authentication) |
| Cloudflare | Specific-resource tunnel/mesh delegation and filtered listings; not equivalent to whole-account role; resource-scope roles in beta | [granular permissions](https://developers.cloudflare.com/cloudflare-one/networks/connectors/granular-permissions/), [role scopes](https://developers.cloudflare.com/cloudflare-one/roles-permissions/) |
| Tailscale | Machine owner/tag owner and visual policy editor; tagged keys and selective expiry, not global forced expiry | [tags](https://tailscale.com/docs/features/tags), [visual editor](https://tailscale.com/docs/reference/visual-editor), [auth keys](https://tailscale.com/docs/features/access-control/auth-keys), [key expiry](https://tailscale.com/docs/features/access-control/key-expiry) |
| Teleport | Roles separate resource access and administration, resource labels, bounded requests | [RBAC](https://goteleport.com/docs/zero-trust-access/rbac-get-started/), [resource requests](https://goteleport.com/docs/identity-governance/access-requests/resource-requests/) |
| Twingate | Groups, scoped resources, delegated resource approvers and temporary expiry | [admins](https://www.twingate.com/docs/admins), [reviewing requests](https://www.twingate.com/docs/resources-reviewing-access-requests), [temporary access](https://www.twingate.com/docs/ephemeral-access-to-resources) |
| ZeroTier | Organization scope selector; legacy UI individual-network authorization delegation | [organizations](https://docs.zerotier.com/organizations/) |
| MeshCentral | Agent device groups and user/group management including authenticated CLI | [MeshCtrl](https://docs.meshcentral.com/meshctrl/) |
| JumpCloud | Device ownership/primary user distinct from OS permissions; user/device groups | [device list](https://www.jumpcloud.com/support/admin-portal-devices-list), [groups](https://www.jumpcloud.com/support/add-user-group-to-a-device-group) |
| StrongDM | Separate Groups and Roles, dynamic resource permissions | [groups](https://docs.strongdm.com/admin/principals/groups), [roles](https://docs.strongdm.com/admin/access/roles) |

Not admitted: UDP, mesh/VPN expansion, MDM/RMM, SASE/CASB/DLP, browser SSH/RDP terminal (Reach is separate), session recording, vault, generic discovery, multi-stage governance, proprietary vendor identity connectors, SCIM/SAML/LDAP, distributed/multi-server management, HA/controller architecture, and new mandatory infrastructure.
