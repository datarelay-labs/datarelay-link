# Data Relay Link — AI Identity, AI Access, and MCP

> **Status:** v2.4 development operator/developer guide
> **Authority:** Public CLI semantics come from the CLI/AI Master; security and transport boundaries come from `SECURITY.md`.

## 1. Model

```text
Authentication
→ establish verified AI Identity

AI Access
→ decide which destination and permission that identity may use

MCP Bridge
→ integration/transport layer
```

MCP does not create a separate public identity model.

## 2. AI Identity

Canonical public resource:

```text
AI Identity
```

Examples:

```text
chatgpt
claude
cursor-dev
custom-ai
```

A display name alone is not trusted identity.

Server CLI entry:

```text
set ai-identity <NAME>
```

Interactive AI uses OAuth Authorization Code verification where supported.

Automation/custom AI may use OAuth Client Credentials where supported.

The exact public MCP/OAuth endpoint design and host interoperability must remain consistent with `SECURITY.md` and exact-HEAD qualification evidence.

Public MCP is served only through the `single443` HTTPS frontend. `direct` deployment mode uses its public control port for the FRP listener and therefore must not advertise or activate `https://<host>/mcp`; `set mcp-tls` and certificate mutation commands fail closed until the Server is reconfigured to `single443`. The supported transition is to re-run the Data Relay Link Server installer from the same immutable release/source ref with `FRP_DEPLOYMENT_MODE=single443`, confirming the cutover by typing `SWITCH` on a TTY or setting `FRP_CONFIRM_MODE_SWITCH=yes` for a non-interactive run. A stale TLS intent or certificate from an earlier configuration does not make Direct mode MCP-capable.

### v2.4.0 release status

MCP Bridge is included in the v2.4.0 target. The current stable-release blocker is the real ChatGPT Plus user authentication path, not MCP protocol implementation itself.

The release gate requires retained owner/UI evidence that a real ChatGPT Plus user can:

1. connect to the public Data Relay Link MCP endpoint;
2. complete OAuth Authorization Code and consent successfully;
3. discover the expected MCP tools;
4. execute one operation that current AI Access policy allows; and
5. receive a policy denial for one intentionally out-of-scope operation.

Machine-side OAuth discovery, token exchange, MCP initialize, tools/list, and direct allow/deny tests remain required evidence, but they do not replace this real-user acceptance gate.

### Several people on one MCP endpoint (3.0)

Give each person who connects ChatGPT, Claude or another MCP client an account of
their own. An account is an AI Identity made for one MCP user:

```text
set ai-identity alice mcp-account
set ai-access alice-logs mode whitelist source alice destination host-a permission read-only paths /var/log/app/** enabled
```

1. The person adds the MCP server address in their client. The client opens a page
   that waits for approval.
2. An Admin sees the request in `show ai-requests` or in the Web console under
   **AI accounts**, checks with the person, and approves it for their account:
   `system credential approve-oauth <REQUEST> alice`.
3. The client signs in. `show ai-connections` lists the connection.

What this guarantees:

- **The Admin chooses the identity, every time.** Everybody who uses the same MCP
  client shares its registration, so the registration never decides who signs in.
  Data Relay Link cannot verify a name, e-mail or subject that a client sends, so it
  ignores them, and shows the client name as "not verified".
- **An account starts with no access.** It needs an AI Access WHITELIST rule. BLACKLIST
  mode, or AI Access enforcement turned off, gives it nothing. Other AI Identities
  follow the policy mode as before.
- **Each sign-in is one connection.** Refreshing, signing out or disconnecting one
  leaves the person's other connections and everybody else alone.
- **Every call is checked again.** A changed rule, a disabled or expired account and a
  closed connection apply to the next call. A command that already runs on the host is
  not stopped.
- **The log names the person.** AI activity records the identity, the connection, the
  client and why a call was denied. Approvals, denials, new and closed connections, and
  refused sign-ins of known connections are security events. Tokens and codes are never
  recorded.

- **One busy person does not block the others.** Each connection may make 300 calls a
  minute, even when everybody reaches the server through the same hosted client. Beyond
  that the server answers 429.

Changing an account:

```text
set ai-identity alice disabled                       every connection ends now
set ai-identity alice expires 2027-01-31T00:00:00Z   or: never
set ai-identity alice command-timeout 60             or: default
unset ai-connection <CONNECTION>                     disconnect one client
system credential revoke ai-identity alice           refuse this identity; to pause it, use disabled
unset ai-identity alice                              after its rules are gone
```

Enabling an account again, or giving it more time, asks for confirmation and does not
bring old connections back.

After an upgrade, clients that are signed in stay signed in. Approvals that were
remembered for a shared client are dropped, so the next sign-in through it asks an
Admin to choose the identity.

An MCP client's own subscription or workspace may limit which users can add a server.
Data Relay Link does not control that.

## 3. Permission Objects

Permission Objects contain reusable DRLink operation permissions such as:

```text
host-info
process-read
file-read
command-exec
file-write
file-upload
file-download
```

Permission Groups collect Permission Objects.

Example:

```text
set permission-object read-only permissions host-info,process-read,file-read
```

A true read-only role does not grant command execution.

## 4. AI Access Rule

Canonical fields:

```text
name
source      → AI Identity
destination → Network Object / Network Group
permission  → Permission Object / Permission Group
enabled
```

Example first rule:

```text
set ai-access claude-prod mode whitelist source claude destination production-servers permission read-only enabled
```

## 5. Policy semantics

AI Access uses the same public policy mode model:

```text
BLACKLIST
→ matching enabled Rule DENY
→ otherwise ALLOW

WHITELIST
→ matching enabled Rule ALLOW
→ otherwise DENY
```

Rules are not ordered and do not carry per-rule ALLOW/DENY actions.

AI authentication remains mandatory even when AI Access enforcement is disabled.

## 6. Test and audit

Test authorization without mutation:

```text
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION>
```

Audit views:

```text
show ai-access-log
show ai-access-log identity <IDENTITY>
show ai-access-log destination <DESTINATION>
show ai-access-log permission <PERMISSION>
```

Useful entries expose timestamp, AI Identity, destination, permission, and result. Sensitive file contents, bearer tokens, and unrestricted command output are not audit payloads.

## 7. MCP security boundary

The intended server-side flow is:

```text
MCP host
→ authenticated HTTPS public MCP endpoint
→ server-side MCP Bridge
→ authenticated AI Identity
→ current AI Access authorization
→ authenticated DRLink Agent management path
→ target OS permission boundary
```

Remote Services or exposed SSH are not prerequisites for an authorized MCP operation.

Every new privileged tool invocation is authorized against current policy.

## 8. File and command permissions

Direct file operations must enforce configured path scope after safe canonical path resolution.

Public v2.4 configuration binds those scopes on the AI Access rule:

```text
set ai-access allow-read ... permission read-only paths /var/lib/vendor/** enabled
```

ConfigurationBundle rules use the same `paths` list. Omit `paths` on edit to preserve existing scopes; export includes configured scopes so same-state reapply is NO CHANGE.

`test ai-access` accepts optional `path <PATH>` so public policy test agrees with MCP runtime authorization for in-scope and out-of-scope file operations. Without a path, file permissions do not report unconditional ALLOW.

When `permission` is a Permission Group, public `test ai-access` expands to atomic permissions, evaluates each member with the same path-aware rules, and aggregates ALLOW only when every atomic member allows. Mixed Permission Groups therefore cannot report a false scalar ALLOW.

Command execution is stronger than direct read/write permissions because a shell may modify system state. Grant `command-exec` only when the target OS identity and privilege boundary are appropriate.

Unknown or ungranted operations are denied.

## 9. Secrets

Do not expose or place in ConfigurationBundle/AI copy-paste output:

```text
OAuth access/refresh tokens
Static Bearer tokens
private keys
enrollment tickets
credentials
```

Support bundles and logs must redact protected values.

## 10. Interoperability qualification

Do not claim ChatGPT, Claude, Cursor, or another MCP host as supported solely from protocol conformance.

Release qualification must retain real interoperability evidence for every host explicitly claimed as supported.

## 11. Data Relay Link 3.0 management MCP boundary

The planned 2026-12-29 [Workspace and IPv6 requirements](V30_TEAM_IPV6_EXPANSION.md)
bind human, AI Identity and Service Account management permissions to explicit resource
scopes; existing per-person MCP credentials do not by themselves authorize modifying other
teams' resources. Scope authorization, existing AI Access checks, Agent-local approved
execution account and server:self authorization are separate requirements. Any admitted
management MCP operation must use the same Core scoped authorization, filtered results and
revision checks as Web/CLI/API. No additional general administrative MCP surface is implied.

The current v2.4 target focuses AI Access on authorized Managed Host operations. Data Relay
Link 3.0 may additionally expose a bounded product-management MCP surface, but that surface
must follow `MANAGEMENT_SURFACE_CONTRACT.md`.

Key rules:

- management tools are defined by DRLink Server/Core, not by the optional Plugin relay;
- the Web `/api/v1` adapter and `/api/automation/v1` Public Automation API are not the Plugin backend;
- Public Automation Service Accounts are management principals, not AI Identities, and
  never inherit target-OS AI permissions;
- target-OS permissions such as `command-exec` or `file-write` never imply DRLink
  management permission;
- 3.0 management permissions are a separate capability family frozen during DRL3-0;
- management reads/tests may be exposed broadly when explicitly authorized;
- Temporary Access mutation uses shared Change Plan preview/apply semantics;
- Emergency New-Access Cutoff uses a dedicated high-impact permission and confirmation
  class;
- restore, uninstall, Web operator/MFA administration, protected credential workflows, and
  unsupported active-connection termination are not part of the default 3.0 Plugin surface;
- authorization is re-evaluated on every privileged management tool call.

The optional `datarelay-link-plugin` continues to act as transport, subject-to-server
binding, OAuth/authentication seam, and MCP pass-through. A passing Plugin relay test does
not replace direct Core MCP qualification, and direct MCP PASS does not prove the Plugin
distribution path.
