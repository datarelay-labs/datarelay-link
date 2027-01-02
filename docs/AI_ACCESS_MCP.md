# Data Relay Link — MCP Server Settings and AI Access

> **Status:** owner direction 2026-11-28: centralized Managed Host authorization; native Server multi-account execution. Installed-runtime qualification pending.
> **Authority:** Public CLI semantics come from the CLI Master; security and transport boundaries come from `SECURITY.md`.


## Native MCP integration boundary (NRA-2 and expanded runtime)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) reuses #331/#332 Native MCP transport, now integrated in development candidate `c1414072` with bounded private control exchange. Additional NRA-2A/2B Management/Agent transport and NRA-4A bounded File/Process Worker are implementation work, not a second MCP listener, new public tool or permission model. Preserve current OAuth, AI Identity, AI Access, approved OS accounts, path limits, job ownership/attempts, cancellation/revocation, signature/MAC/nonces, audit, fail-closed and no automatic replay. Python remains sole authorization/durable-state authority. Implement the remaining runtime inventory before consolidated qualification, keeping existing public contracts and supported client compatibility. No installed-runtime or authorization change is claimed.

## 1. Model

### MCP Server Settings and AI Access workflow

This is the candidate UX contract, not a claim of installed release qualification. This guide is the detailed normative workflow; CLI, menu, help, completion and tests must converge on this contract; any Web UI consuming these functions must follow the same design. Do not retain alternate public spellings, parallel wizards or duplicate menu entry points for retired UX. Preserve persisted identities, policy, certificates and audit history; no permission widening, implicit trust or silent reconfiguration during migration.

- **Managed Hosts**: register/enroll and manage actual hosts. Never add a host through an AI connection screen.
- **MCP Server Settings** (`set mcp-server`): one Configure endpoint, TLS and Server execution flow plus Diagnostics. Reuse valid TLS; optionally prepare or review the Server-local executor and eligible existing accounts. Skip Server execution for Managed Host-only access. No AI grant is created.
- **AI Identities** (`set ai-identity`): connect, verify, reconnect and manage credentials. Authentication alone is not authorization.
- **AI Access Rules**: select verified Source, Destination (existing host, trusted group/dynamic scope or explicitly selected `server:self`), Permission, direct-file paths, and execution-account selection for an eligible target (UEI target contract). Account selection is part of the same reviewed rule, not an independent grant.
- **MCP Server Settings** uses shared System infrastructure, reuses ready TLS, and checks actual readiness. Offer the same AI Access wizard after connection; show and validate the local executor ceiling inline, using explicit local review when needed. Direct mode retains the single443 prerequisite. No silent deployment-mode switch; diagnostics without live evidence are NOT TESTED.
- **Advanced Permissions**: custom Permission Objects/Groups only when needed. Read Only grants host-info, process-read and scoped file-read, never shell. For qualified execution targets, Full Access supports selected existing OS accounts, including explicitly approved root, with direct-file paths defaulting to `/**` only on a new explicitly reviewed rule. No automatic root grant.
- AI Access is WHITELIST-only. The wizard and one-shot Rule grammar require no mode field; first reviewed rule initializes WHITELIST atomically. No Policy, disabled enforcement, unverified/revoked identity, no matching rule or unsafe/unavailable target remains DENY.

First connection: MCP Server Settings (endpoint, TLS and optional native execution) → AI Identity: connect an interactive client through the common OAuth flow → complete verified OAuth/PKCE or supported credential workflow → open the named Access Rule with Source preselected → choose Destination, Permission and the approved target default or optional allowed account, review effective paths and OS authority → apply once and verify. Skipping the rule leaves DENY. The optional first-owner shortcut is only an explicitly reviewed rule, not a special trust mechanism. Existing hosts are the default; future trusted group members require explicit dynamic scope. Under UEI, configure each host’s approved existing default account once; ordinary requests require no account input. Removing trust/group membership withdraws applicable grants. Subsequent AI connections reuse infrastructure, not other identities' grants.

The Wizard of a Rule (`set ai-access`) asks in this order:

1. **AI Identity.** Only a connected and verified one can get access. Without one the Wizard connects it first and then
   goes on; a sign-in that is cancelled or fails creates no Rule.
2. **Access Target.** This DRLink Server (MCP Server); All Trusted Managed Hosts, present and future, without this
   Server; an Individual Managed Host; or a Managed Host Group, which can be made here with its hosts. A Rule of a group
   covers its members at the time of each call: membership changes access, and the Rule stays as it is.
3. **Permissions.** Read Only (host information, processes, files); Run Commands (also run commands); Full Access (all
   seven permissions, so also write, upload, download and delete files); or Custom, with single permissions or a stored
   Permission Object or Group. Full Access is no right to other hosts, to root or to directories that are not approved.
4. **Run As.** For a group or all hosts it is the default account approved for each host. For one host it is that
   default or one approved account; for this Server one of its own approved accounts. It is asked only where there is a
   choice. An administrator account is used only when a Rule for that one host names it.
   Where no account is approved for a chosen host yet, the Wizard offers to approve one in passing.
5. **How long it remains active.** Permanent, 1 hour, 24 hours, 7 days, or "Custom duration or expiration": a duration
   such as 90m or 3d, or a date and time with its timezone offset. Every new Rule says so; a changed Rule shows its
   present setting, and Enter keeps it. The Review shows the end that Apply stores. The end stops new access only;
   sessions and jobs that were admitted before are not ended by it.
6. **Review** with a suggested Rule name, then Apply. Paths, further accounts and the job limit are under Edit.

File access is limited to the directories that were approved on this Server for the account that runs on each host. The Rule stores `/**` for
that, and at each operation the Server and the host compare the path with the approval of that account on that host: two
hosts of one Rule open different directories, a changed approval takes effect without a change of the Rule, and a host
without an approval opens nothing. Paths written in the Rule can only narrow this. They do not confine a command, which
has all rights of its account.

Individual hosts are listed also when they are offline; Network Groups that contain Managed Hosts are offered too. Routed LAN Network Objects (including `enrolled-target-*`) are not AI executors; preserve their Remote Service references. Server-local execution setup reviews eligible OS accounts and optional nonprivileged workspace but does not grant AI access. A rule chooses the authorized host default or an explicitly permitted subset. Under UEI, Managed Host rules may reference the approved host default or explicitly restrict eligible accounts; the approval of an account for a host is independent of the Rule. When This Server management is selected without a configured execution profile, offer the same local setup inline; declining or failed verification cancels Rule creation. Local configuration is independently reviewed and survives cancellation of the subsequent Rule. Native read-only file/process grants require an available nonprivileged reader. Switching an existing management Rule to read-only proposes the configured nonprivileged reader as its sole reviewed binding, not the former administrative accounts. CLI and Bundle account edits are reviewed; account-only Bundle changes require confirmation. Invalid per-account roots or default directories make the profile not ready. Legacy singleton read-only access cannot inherit administrative UID 0 authority. No automatic privilege expansion.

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

Normal commands:
```text
set mcp-server
set ai-identity <NAME>
show ai-identities
show ai-identity <NAME>
unset ai-identity <NAME>
set ai-access
set ai-access <RULE>
set ai-access <RULE> job-timeout <seconds|inherit>
show ai-access
unset ai-access <RULE>
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION> [path <PATH>]
show ai-access-log
```
`set mcp-server` opens MCP Server Settings; `set ai-identity` opens the single connection/authentication wizard; `set ai-access` opens the Wizard of a Rule, `set ai-access <RULE>` the same for a stored one. Named Identity opens onboarding or management; named Rule opens create/edit. Reusing a Rule name replaces selected Source/Destination rather than adding a second Rule. File permissions require absolute path scopes such as `/**`, `/home/**` or `/home/**,/opt/**`; command execution is not a filesystem sandbox. `show ai-identity <NAME>` lists its configured rules; `unset ai-access <RULE>` deletes only that rule, while `unset ai-access policy` resets all rules after confirmation. Cancellation preserves policy. AI Identity management contains pending requests, approve/deny, reconnect, authentication method, rotation and revocation; security-sensitive effects require the existing explicit review/authorization, never a duplicate or bypass. Explicit TLS intent uses `set mcp-server <SETTING> <VALUE>`; MCP Server owns `unset mcp-server` (remove route, retain certificate/account material), `unset mcp-server purge` (interactive destructive confirmation), certificate lifecycle and `system diagnostics mcp`. The approved one-shot grammar is documented in CLI Reference. Preserve real user OAuth, positive and negative authorization, safe certificate activation/rollback, upgrade state continuity and exact-head E2E release gates.


Async Managed Host jobs default to a 3,600-second deadline and have an absolute 86,400-second maximum. `job_start.execution_timeout` above the effective Server, Agent, or matching AI Rule cap is denied and audited with the requested value, effective cap, and limiting source. Configure the Server cap with `sudo /usr/local/lib/drlink/frp-server-set managed-job-timeout-cap <1..86400>`; unset inherits the 86,400-second maximum. Configure an Agent-local cap in its service environment with `DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS` (default 86400). An AI Rule may set `job-timeout <seconds>` or `job-timeout inherit`; this setting applies only to asynchronous jobs. Synchronous `exec_timeout` remains 30 seconds and is unchanged.

```text
Authentication
→ establish verified AI Identity

AI Access
→ decide which destination and permission that identity may use

MCP Bridge
→ integration/transport layer
```

MCP does not create a separate public identity model. Managed Host tools accept the exact name or full Client ID returned by `list_hosts`; prefixes and ambiguous identifiers fail closed. Both identifiers use the same existing AI Access rules. Server-self is separately controlled and must be explicitly enabled. Agent connectivity does not imply AI executor readiness. Windows Agent lifecycle support alone does not establish AI executor readiness. The Windows native executor reuses authenticated claim/complete transport with mandatory response HMAC. It remains disabled unless the local operator explicitly opts in using a protected execution-account profile. The signed claim records the Windows path dialect; native file paths use drive-qualified paths (for example `C:/Data/**`), and `/**` is the explicit all-file policy scope. The local allowed roots intersect with the Server Rule scope. UNC/device paths, traversal, streams, reparse points and multiply linked files are rejected. Native Windows and enrolled-host qualification remain separate from implementation. Installed Windows upgrades harden the product code-tree ACL without widening OS ancestors or changing identity/state; see [WINDOWS_CLIENT.md](WINDOWS_CLIENT.md).

## 2. Connect and authenticate an AI Identity

The MCP server first checks the access token and then counts:

| Requests | Counted for | Limit in one minute |
|---|---|---|
| With a valid access token | the AI Identity, over all its addresses, sign-ins and tokens | 600 |
| Failed or without a token | the address (an IPv6 /64 network counts as one) | 30 |
| With a token that the server has not accepted in the last hour | the address | 120 |
| With one and the same refused token | that token | 30 |

The next request gets HTTP 429 (`rate_limited`) with `Retry-After: 60`, and nothing was started. Users behind one NAT gateway, company proxy or hosted AI service do not share a limit when they use different AI Identities, and a client there that keeps failing does not stop those who are already signed in. A sign-in at an address with more than 30 failures may have to wait a minute. The limit belongs to the AI Identity and not to a person: people who sign in with the same AI Identity share its 600 requests a minute; give each of them an AI Identity of their own where that matters. Sign-in itself (`/authorize`, `/register`, `/token`) keeps its limits for each address.

For the Server as a whole, a fixed number of calls run at the same moment. When there are more, it answers `busy` (JSON-RPC -32001) with `retry_after_ms`; nothing was started, and the call can be repeated after that time.

The MCP server accepts `notifications/cancelled` with HTTP 202 but does not stop the call: it goes on to its own time limit. To end a command that runs as a job, use `job_stop` (Managed Host) or `server_job_stop` (Server).

Use `set mcp-server` for MCP Server Settings (Configure endpoint, TLS and Server execution; Diagnostics). Use `set ai-identity [NAME]` to connect or manage an AI Identity and review pending requests. Authorization is separately managed by `set ai-access`.

```text
AI Identity
```

Examples:

```text
chatgpt
claude
claude-code
codex
custom-ai
```

A display name alone is not trusted identity.

Existing action-first Server CLI resource command:

```text
set ai-identity <NAME>
```

Interactive AI uses OAuth Authorization Code verification where supported.

Automation/custom AI may use OAuth Client Credentials where supported.

The exact public MCP/OAuth endpoint design and host interoperability must remain consistent with `SECURITY.md` and exact-HEAD qualification evidence.

Operator credential / OAuth lifecycle:

```text
set ai-identity <IDENTITY> rotate
set ai-identity <IDENTITY> revoke
set ai-identity <IDENTITY> authentication <static-bearer|oauth>
set ai-identity <IDENTITY> oauth-redirect <URI>
set ai-identity <IDENTITY> approve <PENDING-ID>
set ai-identity <IDENTITY> deny <PENDING-ID>
```

Credential rotate/revoke/configure are security-sensitive authentication changes; revoke can interrupt active clients. OAuth approve is an explicit authorization decision that can widen access, while deny rejects the pending authorization. These explicit commands are themselves operator approval and do not add a second confirmation prompt.

Public MCP is served only through the `single443` HTTPS frontend. `direct` deployment mode uses its public control port for Link Control and therefore must not advertise or activate `https://<host>/mcp`; `set mcp-server` and certificate mutation commands fail closed until the Server is reconfigured to `single443`. The supported transition is to re-run the Data Relay Link Server installer from the same immutable release/source ref with `FRP_DEPLOYMENT_MODE=single443`, confirming the cutover by typing `SWITCH` on a TTY or setting `FRP_CONFIRM_MODE_SWITCH=yes` for a non-interactive run. A stale TLS intent or certificate from an earlier configuration does not make Direct mode MCP-capable.

For a single443 Server with an explicitly configured MCP TLS hostname and mode, that hostname is the canonical `https://<MCP-HOSTNAME>/mcp` origin for OAuth issuer, discovery, registration and token exchange. The configured MCP hostname is the authoritative public origin; do not expose a competing public configuration path. After a hostname change, inspect `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource/mcp` through the externally reachable MCP HTTPS hostname; the issuer, registration endpoint, token endpoint and protected resource must all match the routed, certificate-valid FQDN. Internal loopback discovery checks do not substitute for the external client test.

### First-time remote OAuth connection (DCR / CIMD)

On a fresh DRLink Server, there may be no existing AI Identity. The first
remote OAuth authorization must **not** require a pre-existing VERIFIED
identity (that would make initial onboarding impossible).

1. Add the public `https://<MCP-HOSTNAME>/mcp` endpoint in the supported
   ChatGPT MCP connection UI; this opens an OAuth request.
2. Copy the Pending request ID (oap_...) displayed on the browser consent page and paste it into the Pending request ID prompt in `set ai-identity`. Review the client, redirect origin, requested resource and scope before approving. Alternatively, on the **DRLink Server** run:

   ```text
   set ai-identity chatgpt approve <PENDING-ID>
   ```

   For a previously absent AI Identity, this explicit action creates only
   an **enabled PENDING** identity and binds only this authorization transaction to it. It
   does not grant VERIFIED trust or bypass consent. Existing disabled,
   revoked or otherwise unverified identities remain ineligible.
3. After CLI approval, select the OAuth browser page's **Retry** link. The one-time code
   is delivered only to the originally registered redirect. Only a valid
   authorization-code exchange with matching client, redirect URI, resource
   and PKCE verifier transitions the new identity to VERIFIED. A wrong
   verifier, expired/replayed code or revoked identity cannot do so.
   If the operator approves a newer request for this same still-PENDING
   first identity, the superseded authorization code is invalidated and
   cannot later acquire trusted access.
4. The verified identity remains DENY until the operator reviews and applies a separate Access Rule. The wizard may preselect the verified source and offer an explicit Owner profile as described above; no policy is created if the operator skips this step.

**Planned four-client target:** ChatGPT Web, Claude Web, Claude Code and Codex. The above ChatGPT example is the existing onboarding pattern, not proof of CLI support. The future client setup uses the same public HTTPS `/mcp` endpoint and common operator approval; no separate client-specific bridge. For ChatGPT Web and Claude Web, add the endpoint in their remote MCP connector UI. For Claude Code, the intended native setup is `claude mcp add --transport http drlink https://mcp.example.com/mcp` followed by authentication through `/mcp`; for Codex, `codex mcp add drlink --url https://mcp.example.com/mcp` followed by `codex mcp login drlink` if required. Replace the example hostname with the configured MCP hostname. These command patterns are taken from ISOC's verified client workflow and remain unqualified for DRLink until UMCP-6. A client name or registration is not an AI Identity: approve the actual pending request against its independently managed identity, then explicitly configure AI Access. Existing automation credentials are separate from interactive support. The Rust-native implementation must preserve explicit operator approval, verified identity binding and separate AI Access authorization, with native loopback callbacks, DCR/CIMD and exact token-exchange binding. See [DL-9 Universal MCP roadmap](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). Other clients are outside this workstream.

**Shared OAuth application identifiers (OMI):** DCR/CIMD client IDs identify applications, not user accounts. Every new authorization, including reconnect, requires explicit approval of its exact pending request for the intended AI Identity. Existing approved requests, codes, tokens, identities and policies retain their ownership. Refresh, revocation and deletion remain identity-scoped. Explicitly named static clients retain their existing binding. An unapproved dynamic request already bound by an older release must be restarted after upgrading, never reassigned. No manual database changes are required.

This flow permits first-time OAuth onboarding without using a private
registration database edit, fabricated credentials or an automatic
operator-approval bypass.

### v2.4.0 release status

MCP Bridge is included in the v2.4.0 target. The current stable-release blocker is the real ChatGPT owner/UI authentication path on a plan/surface that officially supports full MCP at evidence-capture time, not MCP protocol implementation itself.

The release gate requires retained owner/UI evidence that a real user on a currently supported ChatGPT full-MCP plan/surface can:

1. connect to the public Data Relay Link MCP endpoint;
2. complete OAuth Authorization Code and consent successfully;
3. discover the expected MCP tools;
4. execute one operation that current AI Access policy allows; and
5. receive a policy denial for one intentionally out-of-scope operation.

Machine-side OAuth discovery, token exchange, MCP initialize, tools/list, and direct allow/deny tests remain required evidence, but they do not replace this real-user acceptance gate.

## 3. Permission Objects

The normal Rule wizard offers built-in Read Only, Run Commands, Full Access, and Custom choices. Built-in choices resolve to deterministic reusable permission objects, with path scope shown and reviewed separately on the Rule. No separate Permission Object creation is required for built-ins. Custom Objects/Groups remain advanced and use the same policy engine. Do not silently change existing named objects or grants.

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

`set ai-access` / `set ai-access <RULE>` opens the canonical reviewed rule wizard. It asks for the AI Identity, the Access Target, the Permissions and, where there is a choice, the account, as described in section 1; paths and further accounts are under Edit in the Review. A named rule replaces its prior destination; separate rules add destinations. Account-bound rules cannot be retargeted implicitly; a changed destination requires a fresh complete review. Existing trusted Managed Host/group selectors, immutable group IDs, explicit dynamic trusted membership and separate `server:self` remain unchanged. `show ai-access`, `show ai-identity <NAME>` and `test ai-access` must show configured versus effective permissions and account readiness; deletion/reset remain fail-closed.

Canonical fields:

```text
name
source      → AI Identity
destination → Managed Host / Network Object / Network Group / Managed Host Group / managed-hosts:trusted / server:self
permission  → Permission Object / Permission Group
execution   → approved host default reference or explicitly allowed accounts/default (UEI target)
paths       → absolute direct-file scopes
enabled
```

Example first rule:

```text
set ai-access claude-prod source claude destination production-servers permission read-only paths '/var/log/**' enabled
```

### 4.1 Canonical execution-account contract

**User outcome:** a user says "fix the project, test and deploy it". For Server-self and qualified Managed Hosts, the AI discovers its effective execution context and uses the approved default or an explicitly allowed account. The operator configures each host default once. The user never has to provide an account or path for routine requests. No automatic root retry, sudo password manager, command classifier, new gateway or sandbox is in scope.

For Full Access (and Custom with account-bearing operations) on a qualified target, show the default existing OS account, additional existing accounts (multi-select), and explicit Administrator/root choice. Root may be the only or default account; no forced `drlink-mcp` account. Default is one allowed account, chosen explicitly; root must never be selected implicitly. A read-only rule offers no arbitrary execution account switch: diagnostic tools and scoped reads use a locally approved nonprivileged reader, and shell/write/delete/transfer permissions not granted by the rule are denied. Read-only plus management are not independent modes that can be combined to elevate a grant; Permission describes capabilities and accounts describe execution identity.

```text
Source           : ChatGPT
Destination      : server:self
Permission       : Full Access
Default account  : aella
Additional users : ubuntu
Administrator    : root (explicitly approved)
Direct file paths: /**
Review           : aella, ubuntu, root; default aella
```

Select accounts from the target host’s eligible existing OS users, not arbitrary names supplied by an AI. Target-local eligibility and the authenticated AI’s complete matching AI Access Rule must both authorize the chosen account. Existing guided CLI reviews local eligibility and the Rule. Never silently increase the local ceiling. Root grants real administrative authority, including the ability to change DRLink itself. Existing OS escalation rights remain real authority.

**Unified Execution Identity (UEI, owner decision 2026-12-16; Linux development source implemented, not installed-qualified):** the 2026-11-28 Server-self-only policy is superseded for future qualified Managed Hosts. Preserve Agent enrollment, signed transport, AI Access and durable jobs. Approve one existing host-default account for each host on the Server (owner decision 2027-01-02, replacing the approval on each host), optional additional accounts only as needed, and explicit administrative opt-in. Managed Host/group rules resolve the approved default separately on each eligible host, inside one complete matching grant; no inference from Agent service account, no cross-rule union. Missing configuration, stale account identity, or unsupported peers deny AI execution while Remote Access and Internet Access continue. Existing installed versions may still implement the historical Server-self-only interface and Agent identity execution; do not treat that behavior as UEI or advertise unimplemented options. No per-operation confirmation, password storage, IAM/PAM/PEDM or additional policy engine.

For each qualified execution operation, resolve target and current identity, then choose the explicitly requested `run_as` or a unique effective default. Apply one complete enabled matching rule that authorizes the capability, account and applicable path together; do not union independent rules into a new grant. If matching eligible rules disagree on the implicit default, return an ambiguity error with the authorized choices; explicit `run_as` can select an otherwise fully authorized rule. Never silently choose root or substitute another account. Job operations inherit the original target, immutable identity, UID/account, rule context and cwd; do not accept an account switch. Recheck current entitlement for every call, deny revoked job access and terminate tracked running jobs and descendants on revocation or loss of their grant within a measured bound. Current process-group cleanup does not prove containment of detached descendants; UEI must qualify native containment before claiming it.

**Paths:** direct file operations enforce rule scopes and OS permissions; qualified execution targets additionally enforce their approved local direct-file ceilings; all files is `/**` in policy and `/` as an OS root. Full Access defaults to full direct-file paths only with explicit review; narrower custom paths remain possible. Initial cwd is not a shell sandbox. For qualified commands, omitted cwd selects the target-approved per-account default (normally its accessible HOME); if no safe approved default exists return a diagnostic, never guess or fall back to root. Explicit invalid/out-of-scope cwd fails. A filesystem-wide grant may resolve legitimate existing directory aliases to their canonical cwd; scoped file operations retain traversal/symlink protections. For a general shell, the actual account's OS authority applies regardless of direct-file paths.

**Execution account selection:** an explicitly reviewed host-default reference selects only the host's approved nonadministrative default; an explicit account binding authorizes only the approved choices for the selected target. Optional alternatives and administrators are separately allowed, never inferred from the host's service account or ordinary host-default reference. Dynamic group selection resolves each host independently. A host default change invalidates old grants; subsequent ordinary requests use the newly reviewed default only if a complete Rule authorizes it. No automatic administrator selection or legacy inherited-identity migration. Existing Server-self explicit bindings retain their verified semantics.

**Three different accounts (never conflate them):** (1) the *installer account* is the OS account that ran the Agent installer; it only installs and never decides what an AI may use. (2) the *host-approved account* is approved for that host on this Server with `set managed-host <HOST>` (AI execution accounts) and is the complete set of accounts that host will ever launch for a remote job; the Server approves its own accounts with `system execution configure`. (3) the *AI-Access-allowed account* is what a Rule's `accounts`/`default-account` (or `execution host-default`) permits for one AI Identity on one target. A job runs only when the account is in both (2) and (3). The default is a normal nonadministrative account. `root` is used only when both the host approval and the AI Access Rule explicitly list it, and only in its own separate job. Missing approval or a missing Rule choice is a denial: no automatic escalation, and no retry as another account.

**Discovery and normal use:** `get_server` exposes the requesting identity's effective native execution context. Managed Host discovery retains existing host information and readiness, not OS account selection. Unsupported targets/capabilities report unsupported, not false READY. Native Server MCP command, Git and applicable file/process calls take optional `run_as`; native command cwd is optional. Default is used when omitted; AI tool descriptions direct development/Git to the project-owning approved account and system changes to explicitly approved root only when appropriate to user intent. Never auto-escalate on permission failure. No need to reconnect OAuth after an ordinary policy edit.

**Operator verification:** the native policy test separates Policy Result, configured per-capability execution grants, and Live OS execution (NOT TESTED until a real authenticated operation). Show the chosen identity/target/account, effective paths, local executor readiness and actual command/file checks appropriate to the permission. Separate local executor self-test from real authenticated remote MCP checks; never claim remote PASS from local tests. Provide machine-readable denial codes identifying authentication, policy, account, cwd, file scope, OS permission or unavailable target, with only authorized recovery information. Audit the resolved account/UID, identity, target, rule/revision, tool and result without tokens or sensitive file contents.

**Existing Server-native tracked jobs (baseline, not UEI containment evidence):** the candidate revalidates the complete grant against a single read snapshot before launch and on access. While jobs are active the native executor also checks current grants on a bounded 0.5-second interval (plus DB/OS scheduling latency); it terminates the managed process group and permanently denies the revoked job receipt. No client poll is required. Regranting access permits new jobs, not reuse of revoked job IDs. Detached OS processes are not guaranteed retractable.

**Persistence and upgrade:** one canonical rule representation across CLI, ConfigurationBundle, policy and any Web consumer; preserve omitted fields, reject unknown/ambiguous defaults, validate local account eligibility independently. UEI must never implicitly migrate a legacy root/SYSTEM execution path into an approved default. Preserve OAuth, certificates, identities, audit and non-widening rules; disable incompatible/unconfigured AI execution on both sides, including rollback/old backups, without breaking connectivity. A restored grant cannot override current host-local eligibility. Upgrade/downgrade/rollback qualification must prove this floor before enabling the new path. See [UEI architecture and qualification](CONTROL_PLANE_ARCHITECTURE.md#unified-execution-identity-uei-target).

## 5. Policy semantics

AI Access is explicitly deny-by-default and **WHITELIST-only**.

```text
Managed Host (UEI target): authenticated AI Identity + complete matching Rule + host-local approved account + qualified execution readiness → ALLOW
Server-self: authenticated AI Identity + complete matching enabled Rule + local Server execution eligibility → ALLOW
No Policy / No Rules                              → DENY
No matching Rule                                  → DENY
Enforcement DISABLED                              → DENY ALL
Unsupported/invalid mode                          → DENY
```

Rules are not ordered and do not carry per-rule ALLOW/DENY actions. Authentication is necessary but never sufficient authorization. Disabling AI Access enforcement preserves configuration but shuts privileged AI/MCP operations fail-closed.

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

Useful entries expose timestamp, AI Identity, destination, permission, selected execution account/UID, rule/revision and result. Sensitive file contents, bearer tokens, and unrestricted command output are not audit payloads.

## 7. MCP security boundary

The intended server-side flow is:

```text
MCP host
→ authenticated HTTPS public MCP endpoint
→ server-side MCP Bridge
→ authenticated AI Identity
→ current AI Access authorization
→ local Server executor or authenticated DRLink Agent management path
→ target OS permission boundary
```

Remote Services or exposed SSH are not prerequisites for an authorized MCP operation.

Every new privileged tool invocation is authorized against current policy.

## 8. File and command permissions

Direct file operations must enforce configured path scope after safe canonical path resolution.

Public v2.4 configuration binds those scopes on the AI Access rule:

```text
set ai-access allow-read ... permission read-only paths '/var/lib/vendor/**' enabled
```

ConfigurationBundle rules use the same `paths` list. Omit `paths` on edit to preserve existing scopes; export includes configured scopes so same-state reapply is NO CHANGE.

`test ai-access` accepts optional `path <PATH>` so public policy test agrees with MCP runtime authorization for in-scope and out-of-scope file operations. Without a path, file permissions do not report unconditional ALLOW.

When `permission` is a Permission Group, public `test ai-access` expands to atomic permissions, evaluates each member with the same path-aware rules, and aggregates ALLOW only when every atomic member allows. Mixed Permission Groups therefore cannot report a false scalar ALLOW.

Command execution is stronger than direct read/write permissions because a shell may modify system state. The account selection, optional cwd, target-local ceiling and effective rule semantics in §4.1 are mandatory. Direct-file paths and initial cwd are not a shell sandbox.

Unknown or ungranted operations are denied.

### 8.1 Tools

A client sees these tools. Each call is checked against the AI Access rules at that moment; a tool in the list is
not a permission.

| Permission | On a Managed Host (`endpoint`) | On this Server |
|---|---|---|
| `host-info` | `list_hosts`, `get_host`, `get_system_info` | `get_server` |
| `process-read` | `list_processes` | |
| `file-read` | `read_file` | `server_read_file` |
| `file-download` | `download_file` | |
| `file-write` | `write_file`, `delete_file` | `server_write_file`, `server_delete_file` |
| `file-upload` | `upload_file` | |
| `command-exec` | `exec` for a short command; `job_start`, then `job_poll`, `job_input`, `job_stop` | `server_exec` (shell), `server_run` and `server_git` (argument list), then `server_job_poll`, `server_job_input`, `server_job_stop` |

A command that outlasts the wait time of its call goes on as a job: poll it with the returned `job_id`. If the answer
itself was lost, repeat the call with the `request_id` that it had ([Long jobs](MANAGED_HOST_LONG_JOBS.md)); a call without
one would run the command again. The tool descriptions give the size and time limits. A file tool reads or writes a file of at most 1 MiB; a larger file is refused
with `file too large`. A replaced file keeps its owner, group, permissions, POSIX access list, SELinux label and user
attributes; when the account cannot keep one of them, nothing is written.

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

Certificate activation must regenerate the project-owned single-443 frontend
from the Server configuration and active certificate metadata before reload.
Activation validates nginx configuration and the actual loopback TLS peer with
the configured MCP SNI hostname. Certificate and frontend configuration are
restored together on failure. Clearing MCP TLS intent removes its SNI route;
purging secrets happens only after that route has been removed and reloaded.
The distinct control hostname retains its private-CA certificate and WSS route.
The Agent allocator/management authority and Link Control authority retain
the enrolled Private CA trust contract. A public MCP certificate
(AUTO_ACME or USER_CERTIFICATE) must use a separate TLS authority from these
pinned endpoints on the same listener. TLS certificate selection precedes
HTTP routing. An incompatible configuration fails with
`ENDPOINT_TLS_ROLE_CONFLICT` before publishing new certificate material or
committing an upgrade; correct the allocator/control authority and SAN
using the existing CA, rather than switching trust or re-enrolling Agents.
The short Bootstrap entry authority can still be distinct; its downstream
authenticated installer continues to use the pinned allocator.
HTTP-01 is enabled only for AUTO_ACME; an imported certificate does not require
a new listener on port 80. On **first** AUTO_ACME issuance there is not yet
an active public MCP certificate: the issuer must first stage a challenge-only
HTTP/80 nginx route for the configured hostname, while preserving the existing
Link Control over WSS, HTTPS/443 configuration. The challenge listener is prepared only within
the authorized issuance lifecycle, and the exact previous frontend bytes and
listener state are restored if ACME issuance fails. Therefore HTTP/80 being
closed before the first issuance request is **not by itself** proof that the OCI
Security List is closed; cloud ingress policy, actual challenge listener and
external ACME reachability need separate evidence. No private CA, -k/skip-verify
or successful unit fixture substitutes for a real publicly trusted certificate.
These checks qualify local certificate activation; real MCP host interoperability
remains a separate user gate.

Do not claim any of the four target clients supported solely from protocol conformance. Each requires actual-client evidence; no additional client is in scope.

Release qualification must retain real interoperability evidence for every host explicitly claimed as supported.

### Upgrade data retention

Pre-v2.4 capability/action records are not an effective authorization source and are retained for recovery and audit. The current CLI shows their count separately; it never lists them as active rules, completes their names or edits/deletes them through the current rule command. Recreate an explicitly reviewed current rule only when needed. Existing canonical rules and saved credentials remain unchanged. No old allow/deny order is automatically translated into a broader WHITELIST grant.


### Execution accounts of a Managed Host: decided on the Server, enforced on the host

`set managed-host <HOST>`, AI execution accounts, approves, changes and withdraws the OS accounts that AI operations
may use on one host. Nothing is approved by default, and no step on the host is part of it.

1. The Agent reports the accounts of its host that have a shell and a home, each with a digest of its identity. The
   administrator of the Server chooses one or more, a default, the directories for files and the start directory. The
   screen names the Agent that reported the accounts and its last heartbeat. `root` is offered under Advanced and asked
   for by name. A Windows host has another screen: AI operations run there as `SYSTEM` only, so it asks for the folders,
   for commands, and for `SYSTEM` by name as an administrator. macOS runs no AI commands in this version.
2. The decision is stored with a number that only grows, a random ID, the host and the enrollment it was made for. It is
   recorded like every configuration change (`show revisions`).
3. The Agent receives it only in the signed answer to its own heartbeat, which is bound to that request. It refuses a
   decision for another host or an earlier enrollment, one that a later decision replaced, and an account that is gone or
   is not the one that was chosen. What it accepts becomes its own protected approval, which is what it enforces for every
   operation.
4. The Server compares what the Agent runs with the present decision for every operation and lease. A withdrawal or a
   change ends the earlier approval there at once, also for a host that cannot be reached; waiting operations end, and
   running commands lose their lease.

An administrator of the host can stop AI execution there at any time with `system execution withdraw`; the Server shows
`BLOCKED ON THE HOST` and cannot lift it. `system execution configure` on the host lifts the block, and the present
decision of the Server applies again; where nothing is blocked it only shows the state. `system execution` on a host
shows what is approved there and names these two commands. A host never approves an account of its own.

**Hosts from before.** An approval that was made on the host itself goes on after an update until the Server decides;
then the decision replaces it. An approval that was withdrawn on the host counts as a block of that host. An Agent of an
earlier release shows `AGENT UPDATE REQUIRED`. After a new enrollment, and after this Server was restored from a backup
that is older than the last decision, the host needs a new approval.

### Rule intent

`system execution [status|configure|withdraw]` on the Server approves the accounts of the Server itself; the MCP Server
setup calls the same reviewed workflow. Status reports the stored approval, not runtime qualification. A local
administrator chooses existing accounts, roots, default cwd and explicit
administrative intent, then reviews and confirms. Withdrawal retains a
generation marker. No user account, OS permissions or central AI Access Rule
are automatically created. The Rule CLI supports `execution host-default` or
paired `accounts` and `default-account`; Wizard and ConfigurationBundle use
the same stored forms. Host-default cannot select an administrator or an
alternate. Explicit names for a remote target require one negotiated host
with reported approval. Unqualified legacy execution cannot consume the
new bound Rule. Legacy unbound Rules are not automatically migrated.
No installed-product or non-Linux qualification is implied.
