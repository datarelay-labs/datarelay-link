# Data Relay Link — CLI Reference

> **Status:** v2.4 candidate CLI reference; installed-runtime qualification is separate
> **Primary CLI:** `drlink`
> **Authoritative behavior:** `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`

This document is a compact public command reference. The Master defines exact semantics when an example here is abbreviated.


> **Native Runtime scope update (2026-12-14):** Internal native runtime implementation is tracked by the [expanded NRA roadmap](DATA_RELAY_ROADMAP.md); no public CLI grammar, defaults, role permissions or tool semantics change as a result of that roadmap update.

## 1. Command model

Inside the REPL:

```text
drlink> show status
drlink> set network-object github
```

From a shell:

```bash
drlink show status
drlink set network-object github
```

Common roots:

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

Discovery:

```text
?
help
help managed-hosts
help network-objects
help commands
<verb> ?
Tab completion
```

## 2. Server show commands

```text
show status

show managed-hosts
show managed-services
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

## 3. Server set commands

`set enrollment bulk` opens a reviewed count/CSV wizard, with at most 10 codes
per batch and 10 active unused codes. UTF-8 CSV uses the header
`label,note`; for example `agent-a,lab`. Label and note may be
blank; bulk creates management-only enrollments. The default lifetime
is 1 hour and the maximum is 24 hours. Zero-Touch issuance authorizes automatic first-claim registration. Share the sensitive eight-character command privately. Outstanding six-character links must be reissued; already enrolled Agents are unaffected. See [Zero-Touch Bootstrap](ZERO_TOUCH_REGRESSION_CONTROL.md).

```text
set enrollment zero-touch
set enrollment manual
set enrollment bulk

set server public-hostname <FQDN>
set server bootstrap-hostname <FQDN>

set managed-host-group <GROUP>
set managed-host <HOST> group <GROUP>
set managed-host <HOST> remote-service <NAME>
set managed-host <HOST> remote-service <NAME> destination this-host service https enabled
set managed-host <HOST> remote-service <NAME> destination this-host service https hostname app.example.com enabled
set managed-host <HOST> remote-service <NAME> hostname none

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
set ai-access <RULE> job-timeout <seconds|inherit>
set ai-access enabled
set ai-access disabled


set mcp-server hostname <FQDN>
set mcp-server mode <auto-acme|user-certificate>
set mcp-server contact-email <EMAIL>
set mcp-server acme-environment <production|staging>
set mcp-server acme-directory <URL>
```

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-11-25).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. No preinstalled DataRelay software, inline configuration, separate enrollment ID, fingerprint, artifact hash, or installer body in the customer command. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code. See `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for exact target templates, the automatic first-claim policy, the explicit initial-transport risk and actual acceptance status. This is a design target, not installed-product qualification.

Bare named `set` enters Guided Create/Edit. A complete one-shot form skips the Wizard. Bootstrap hostname inherits public hostname and retains the allocator HTTPS port unless explicitly configured; if both are unset, use the allocator HTTPS authority. Linux/macOS and Windows installer sources are automatic qualified Server-local artifacts; previous installer URL overrides are ignored. Server settings remain action-first under `set server ...` / `unset server ...`; the guided menu places the same settings under System → Server Settings.

Examples:

```text
set network-object github type fqdn value github.com
set network-object office-admin type ip value 203.0.113.10

set network-group approved-admins members office-admin,vpn-admin

set service-object ssh type tcp port 22
set service-object dns-udp type udp port 53
set service-object legacy-db type fixed-tcp port 1521

set service-group web-services members http,https

set permission-object read-only permissions host-info,process-read,file-read
set permission-group operators members read-only,operator

set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only paths '/var/lib/vendor/**' enabled
```

## 4. Access Policy commands

First non-interactive Remote Access or Internet Access Rule in an unconfigured policy must include `mode`. AI Access always initializes WHITELIST without a mode field.

Remote Access:

```text
set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled
```

Rule detail uses `Service` for the selected Service Object or Service Group name,
which can be reused in `test` or an edit. `Service details` shows its expanded
protocol/port values; those values do not replace the named selector.

### Optional Rule expiry (WHITELIST allow Rules)

Remote Access and Internet Access Rules, plus AI Access Rules, accept optional
`expires` and AI-only `job-timeout` fields. Omit a field to preserve its current
value; `job-timeout inherit` clears the Rule cap.

```text
set remote-access allow-ssh source office destination ubuntu-prod service ssh expires 24h enabled
set internet-access allow-update source office destination updates.example.com expires 2026-12-31T09:00:00+09:00
set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only expires never
set ai-access managed-run source automation-ai destination ubuntu-prod permission command-exec job-timeout 1800 enabled
```

- `expires 24h` (`<n>m`, `<n>h`, `<n>d`) is resolved once, when the change is committed, and stored as a UTC
  absolute time. `expires <RFC3339 with offset>` is stored as that instant in UTC. `expires never` clears it.
- A new Rule is permanent. Editing a Rule without `expires` keeps its current value.

### Managed Host Async Job deadline

`job_start` defaults to 3,600 seconds; its hard maximum is 86,400 seconds. The
requested timeout must be within the minimum configured Server, Agent and
matching Rule caps or the Bridge denies the start and records the requested
timeout, effective cap and limiting source. Use `frp-server-set managed-job-timeout-cap <1..86400>`
for the Server setting and
`job-timeout <seconds|inherit>` on an AI Access Rule. The Agent-local cap is
`DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS` in its service environment. These
settings apply only to Async Jobs; synchronous `exec` remains 30 seconds.
- Only an allow Rule in a WHITELIST can expire. A BLACKLIST Rule or a deny Rule is rejected with no change.
- An expired Rule is kept and shown as `expired`, which is different from `disabled`. Setting a later
  `expires` (or `never`) on an enabled expired Rule reactivates it after the normal review.
- When the last Rule of a WHITELIST expires the plane keeps its mode: access is denied, never opened.
- Expiry is checked for every new connection, request or job (including AI jobs that were queued before
  they start). It does not end sessions or jobs that were already admitted.
- Creating or changing an expiry is audited with the absolute time. The first time an expired Rule causes a
  denial, one `rule-expiry-observed` audit event is written; repeated denials do not add more.

Internet Access:

```text
set internet-access github-https mode whitelist source ubuntu-prod destination github service https enabled
```

AI Access:

Authentication and authorization are separate. After verified OAuth, offer the reviewed Access Rule wizard; no policy is created if skipped. The optional first Owner profile is explicitly selected and reviewed, including future-host scope, permissions and paths. Other identities remain DENY until separately granted.

```text
set ai-access claude-prod source claude destination production-servers permission read-only enabled
set ai-access trusted-hosts source claude destination managed-hosts:trusted permission read-only paths '/var/log/**' enabled
set ai-access developers-read source claude destination managed-host-group:developers permission read-only paths '/var/log/**' enabled
set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only paths '/var/lib/vendor/**,/opt/app/**' enabled
set ai-access allow-dev source chatgpt destination server:self permission operations paths '/**' accounts aella,root default-account aella enabled
```

File permissions (`file-read` / `file-write` / `file-upload` / `file-download`) use rule-bound `paths` scopes. Omit `paths` on edit to preserve existing scopes; use `paths -` or `paths none` to clear. Missing scopes remain fail-closed at runtime (no unrestricted filesystem default).

For Remote Access and Internet Access, when Policy Mode already exists, `mode` may be omitted. A conflicting requested mode is rejected. AI Access accepts no mode field.

Policy enforcement:

```text
set remote-access enabled
set remote-access disabled
set internet-access enabled
set internet-access disabled
set ai-access enabled
set ai-access disabled
```

Rule disable excludes only that Rule from evaluation.

## 5. Policy semantics

Remote Access initial state:

```text
No Policy
No Rules
Effective = ALLOW
```

Remote Access BLACKLIST:

```text
match    → DENY
no match → ALLOW
```

WHITELIST (all three planes):

```text
match    → ALLOW
no match → DENY
```

Internet Access and AI Access support WHITELIST only. No Policy, No Rules,
no match, disabled enforcement, and unsupported/invalid mode all mean DENY.
Remote Access disabled enforcement means ALLOW ALL.

There is no public rule-order command and no per-rule `allow|deny` action field.

### Managed Host Remote Service (Server)

The Server operator can create or edit a compatible Agent's Remote Service using the
reviewed wizard or one-shot command above, and can disable/enable it using the
same named command with only `disabled` or `enabled`. The owning Agent receives
the typed request on its authenticated lifecycle exchange and uses its existing
local mutation and synchronization logic. `show managed-host <HOST> remote-services`
lists the request result (`PENDING`, `APPLIED`, or `FAILED`) separately from runtime
health. A queued request is not a working endpoint. A disconnected or older
Agent may leave a request pending; do not assume success. Concurrent local
configuration changes reject the queued edit instead of overwriting them.
Existing TCP/Fixed TCP Service Objects and Groups are selected in the wizard (UDP and
other unsupported choices are not offered), and a missing Service Object can be
created inline. An Apply that changes nothing writes no revision. Existing access policies
remain unchanged; test the appropriate policy and real traffic independently.
Deletion requires confirmation, and same-pool edits preserve the existing
endpoint. Linux/macOS Agents apply requests in the Python lifecycle worker and
Windows Agents in the PowerShell lifecycle worker, under the same local lock and
with the same stale-definition, replay and result rules.

## 6. Server unset commands

```text
unset managed-host <HOST>
unset managed-host <HOST> group <GROUP>
unset managed-host <HOST> remote-service <NAME>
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

Referenced Objects/Groups/Identities/Managed Hosts are protected from deletion until references are removed.

Inspect `show network-object <NAME> references`, `show network-group <NAME> references`,
`show service-object <NAME> references`, or `show service-group <NAME> references`
before deletion. Reference validation precedes confirmation; a blocked deletion
lists dependencies and applies no change. Replace or remove policy/member
references, including disabled Rules, before retrying. Confirmed deletion is irreversible.

Bare Managed Host retirement removes Server trust, inventory and the owned Agent
Remote Service endpoint reservations after reference checks and confirmation.
Inspect `show network-object <NAME> references` on the Server using the Managed
Host's Network Object name, and `show managed-host <HOST> remote-services` for its
owned Remote Services. Managed Host views are overview, `remote-services`, `agent`,
and `addresses`; there is no Managed Host `references` view. Re-enrollment
establishes new trust rather than undoing retirement.

For Permission dependencies, inspect `show ai-access` and `show ai-access <RULE>`; inspect `show permission-groups` and `show permission-group <GROUP>` for Object membership. A blocked `unset permission-object <PERMISSION>` or `unset permission-group <GROUP>` lists the references before confirmation and applies no changes. Review each referencing Rule with `set ai-access <RULE>` to choose a replacement permission, or explicitly remove that Rule with `unset ai-access <RULE>`. Use `set permission-group <GROUP>` to review membership without the Object being retired. Disabling a Rule retains its reference. Review access impact and the required confirmations, then retry deletion only when all references have been removed. No Permission `references` subcommand is required.

`unset enrollment <ENROLLMENT>`, `unset network-object`, `unset network-group`, `unset service-object`, `unset service-group`, `unset permission-object`, `unset permission-group`, and `unset ai-identity` are destructive lifecycle operations and require explicit `y/N` confirmation after existence/reference validation. Default is No and cancellation applies no change. Enrollment accepts only the 16-hexadecimal-character ID from `show enrollments`, validates existence and lifecycle state before confirmation, and asks once for revoke or terminal deletion. These are normal `y_n` flows rather than TTY-only flows, so controlled automation may provide `y`/`yes` on stdin; there is no public hidden environment-variable or `--yes` bypass for these commands. Policy Rule deletion uses effect-aware `conditional_y_n`: confirmation is required when the calculated change broadens or materially narrows access, while full `unset <plane>-access policy` reset always requires explicit confirmation.

A **Managed Host Group** is an inventory grouping of registered Managed Hosts. Use `show managed-host-groups` for the group list and counts; `show managed-host-group <GROUP>` shows its actual members (full Host ID, name and hostname), or an explicit empty-group message. Tab completes current group names even when the group has no members. It is distinct from a **Network Group**, which is a reusable policy selector made from Network Objects. Adding or removing Managed Host Group membership does not retire the Managed Host, change Remote Services, reallocate public ports, or create/change a Network Group. The explicit `unset managed-host <HOST> group <GROUP>` command approves that metadata edit without an additional prompt. Bare `unset managed-host <HOST>` remains reference-safe irreversible retirement with explicit y/N confirmation. `unset managed-host-group <GROUP>` requires interactive y/N confirmation; public `--yes` is not supported.

## 7. Policy test commands

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION> [path <PATH>]
```

Output includes Mode, Enforcement, selectors, matched Rules, and Effective Result. Where relevant, Remote Service runtime state is shown separately from policy authorization.

When a selector is a Network Group, Service Group, or Permission Group, the public test expands every leaf member (stable sorted order), evaluates each concrete combination with the same atomic/runtime evaluators used for single Objects, and reports member/combination detail. Top-level Effective Result is ALLOW only when every expanded member/combination is ALLOW; mixed outcomes aggregate to DENY. Single Object / Service / Permission Object / atomic permission behavior is unchanged.

For `server:self`, the test reports configured policy separately from each native execution grant (account and path) and marks live OS execution NOT TESTED. For command-only permission, an optional path is the initial cwd; when omitted, the approved default cwd is tested. For compound permissions a supplied path is the file operand and commands use the default cwd. For file permissions, omit `path` and `test ai-access` will not claim unconditional ALLOW (runtime requires an in-scope path). Provide `path <PATH>` to evaluate the same fail-closed path-scope contract used by MCP. Permission Groups that include file permissions apply that fail-closed rule per file member before aggregation.

## 8. Server system commands

The Server guided System menu includes Configuration (Test / Diff / Apply / Export), Revisions / Rollback, Backup & Restore, Certificates, Updates, Diagnostics and Audit Log. Under Managed Hosts, use Managed Host Groups to create, inspect, edit, manage membership or delete groups, and Managed Services to inspect all published Remote Services. On the Agent Host, Agent → Autostart offers Show / Enable / Disable; Synchronize Remote Services uses the existing local Agent command. A host supports one installed role: Server or Agent. Conflicting, ambiguous, unknown, or uninstalled role state is rejected before installation or restore changes are applied; read-only `system diagnostics` remains available to inspect that state. Certificate Import accepts the certificate and private key paths and optionally a separate chain file. Managed Host Group deletion shows the immutable Group ID, name and reviewed member count before prompting; a concurrent name or membership change rejects the deletion without applying changes.

For Internet Access, Policy readiness describes configuration enforcement only. Runtime readiness separately reports unavailable endpoints or connectivity not tested. Use `system diagnostics` to investigate runtime readiness.

**Documented automation options:** `system diagnostics --json`, `--verbose`, `--quiet`; `system support-bundle --output <PATH>`; `set managed-host-group <GROUP> --description <TEXT>`. These explicitly supported options do not grant additional authority or bypass confirmations. Enrollment remains guided without GNU options. Declining policy reset returns nonzero for all three policy families.


```text
system status
system version
system diagnostics
system audit

system revisions
system revision <REVISION>
system diff <REVISION_A> <REVISION_B>
system rollback <REVISION>

system backup
system backup validate <FILE>
system restore <FILE>

test configuration <FILE|->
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
system update check-rollback
system update rollback
system support-bundle
system uninstall
```

Software rollback (Server only) returns a host to the release it ran before its
last successful `system update product`. `system update check-rollback` is read-only
and prints the running release, the return release, the snapshot, the services that
would restart, and the configuration and state scope. `system update rollback`
prints the same pre-check, then asks `y/N`; anything other than `y`, including EOF,
changes nothing. Before any service is stopped it confirms the snapshot integrity,
host identity, the execution security floor, configuration and state compatibility,
and the live approval generation; if any of them cannot be confirmed it refuses and
changes nothing. Approvals, withdrawals, enrollments and other runtime state are
never restored, so an older snapshot cannot revive a withdrawn permission. If the
return fails the running release is recovered and the command reports FAIL (exit 3);
if recovery also fails it reports the actual state and exits 4. The rollback point is
single-use and covers only the immediately preceding successful update: it is not an
arbitrary-version or archive recovery, it does not change `system restore`, and it is
different from `system rollback <REVISION>`, which rolls back configuration.

Restore validates the archive before offering live replacement confirmation.
Backups contain private identity and PKI material; restrict access and store them
securely. Run the read-only `system backup validate <FILE>` before restore.
After restore inspect `show status` and `system diagnostics`. Preserve the archive
and error evidence if restore or rollback fails before attempting further recovery.
After replacement, backup-time host presence and proxy health require fresh
Agent verification; reconnect reconciliation reapplies the Agent runtime while
preserving its identity and allocated endpoints.
Connected Agents also reconcile when the Server lacks current Remote Service
verification. A heartbeat alone never establishes service health.

`system status` is the detailed Server read-only view. In addition to runtime/control-plane health, it shows the current public hostname, bootstrap hostname, Linux/macOS Agent installer source, and Windows Agent installer source, including their automatic/default fallback semantics. `show status` remains the role-aware summary.


`system certificate status` is the single public MCP TLS/certificate status surface. Configure TLS intent with `set mcp-server ...`; there is no separate MCP TLS status read command.

The explicit `system certificate issue`, `import` or `renew` command authorizes
activation and required service changes without another confirmation prompt.
Activation may interrupt MCP connections. Inspect `system certificate status`
and `system diagnostics` afterward.

## 9. Managed Host as Network Object

Registered Managed Hosts appear in `show network-objects` with type `Managed Host`.

Managed Host lifecycle is never performed through `set/unset network-object`.

Internet Access source may use a Managed Host. Because the egress proxy is agentless, that selector is proven only when the observed proxy peer IP matches an eligible active address for the Managed Host. Internet Access is WHITELIST-only, so an unprovable or NAT-translated Managed Host source does not match and is denied. Behind NAT, prefer an IP/CIDR selector for the proxy-visible source. Internet Access destination may not use a Managed Host, directly or through a Network Group.

Internet Access supports TCP, HTTP and HTTPS CONNECT. UDP Service Objects and
Service Groups containing UDP are rejected.

Policy Rule and referenced Network/Service/Permission Object or Group edits
calculate security impact before mutation. A y/N confirmation is required for
calculated access widening or material narrowing. Safe creation and no-change
paths do not need an additional confirmation; cancellation preserves state.

## 10. Agent Host commands

Agent lifecycle commands act on the local Agent Host. The explicit command
authorizes pause, restart, synchronization and complete Remote Service edits;
these operations can interrupt connections and use no additional confirmation
prompt. The name-only Remote Service form still reviews its wizard draft before
apply. `system autostart disable` leaves the current runtime alone but prevents
automatic startup after the next boot; `system autostart enable` reverses that
setting. `system resume` restores automatic startup and starts the Agent.

`set proxy <URL>` routes this Agent's Server connections through a customer
HTTP CONNECT proxy, for example `set proxy http://10.10.10.100:8080`. It applies
to this Agent only and changes no operating system proxy setting. Do not put
credentials in the URL: when the proxy authenticates, the username and password
are requested interactively and stored locally with owner-only permissions, and
they are never printed. The route is verified before the setting is applied and
the previous setting is restored if the Agent does not come back healthy;
Agent identity and allocated public ports are preserved. `show proxy` prints the
endpoint and whether it authenticates, and `unset proxy` returns to direct
connections.

If an interrupted proxy change cannot restore its previous state, the Agent
prints `RECOVERY_REQUIRED` and preserves `agent-proxy.json.previous`. Do not
run another `set proxy` or `unset proxy`: those commands stop and print the
exact `drlink_agent_proxy.py recover --dir ... --mode set` command to restore
the saved state. After recovery, run `show proxy`, then apply that restored
value again with `set proxy <URL>` (or `unset proxy` when it reports Direct) so
the generated runtime configuration is rebuilt and restarted. Recovery failure
can leave the running Agent on the candidate configuration until this repair
finishes; the marker is retained if recovery itself fails.

```text
show status
show agent

show remote-services
show remote-service <NAME>

set remote-service <NAME>
unset remote-service <NAME>

show proxy
set proxy <URL>
unset proxy

system info
system pause
system resume
system restart
system autostart enable
system autostart disable
system update product
system update engine
system synchronize

test configuration <FILE|->
system export configuration <FILE>
system diff configuration <FILE|->
system apply configuration <FILE|->

system diagnostics
system support-bundle
system version
system uninstall
```

Agent one-shot example:

```text
set remote-service ssh-access destination this-host service ssh enabled

```

`SERVICE` selects a Server-defined TCP or Fixed TCP Service Object. The Server allocates and reserves the public endpoint; the Agent does not choose a public port.

Relay example executed on `branch-gateway`:

```text
set remote-service internal-db-postgres destination internal-db service postgres enabled
```

The current Agent Host is the Relay Host.

### Planned Agent customer proxy extension (owner 2026-12-11)

The existing Server `set enrollment zero-touch` / manual enrollment workflow gains one optional customer proxy choice (default none, explicit URL). No new Server command. The no-proxy fixed command remains unchanged; proxy-selected entry adds only native curl/curl.exe proxy option as specified in [Zero-Touch contract](ZERO_TOUCH_REGRESSION_CONTROL.md). Use actual configured authority/port; no password in generated command. The same setting is retained locally across install/update and applied to management and FRP control.

Planned Agent-only commands (not installed until implementation/qualification):

```text
set proxy <URL>
show proxy
unset proxy
```

`set proxy` supports guided safe local authentication input when necessary; validate the route and apply to that Agent only, preserving identity/ports and recovering prior configuration on failed activation. `show proxy` and `show status` mask credentials; Agent status and reachability checks use the saved proxy when configured and fail closed if that setting is unreadable. Diagnostics report proxy failure without secrets. `unset proxy` explicitly restores direct connection. Existing restart, synchronize, update product/engine and remote-service commands retain their grammar. No OS-wide proxy or general Internet Access rule changes. Installation downloads use existing Egress engine with a short-lived enrollment/update grant automatically. See roadmap IE/AP.

## 11. Remote Service contract

Remote Service uses exactly one Service Object.

Supported:

```text
TCP
Fixed TCP
```

Rejected:

```text
UDP
Service Group
CIDR/multi-target destination
duplicate Destination + Service on the same Agent
```

States:

```text
HEALTHY
DEGRADED
DISABLED
PAUSED
```

A valid but temporarily unreachable destination is saved as `DEGRADED`.
`PAUSED` means the Agent runtime was intentionally paused; it is distinct from a degraded service.

New valid Remote Service created while the Server is unavailable may show:

```text
Status   : DEGRADED
Endpoint : Pending allocation
```

After reconnect, DRLink synchronizes, allocates/activates, and transitions to `HEALTHY` only when the current runtime generation is verified. If stored state says `HEALTHY` but the active Agent generation cannot be verified, `show remote-service <NAME>` remains `DEGRADED` and explains that verification is unavailable. The operator can follow `system diagnostics`, `system synchronize`, then `show remote-service <NAME>`; a `DEGRADED` projection alone does not establish that real target traffic is down.

### Implemented HSI preparation fields (development candidate)

`set service-object <NAME> application <tcp|http|https>` classifies ordinary TCP Service Objects without changing their transport or publishing a new endpoint. Verified new HTTP/HTTPS presets carry explicit intent; legacy objects are not classified by name or port. Omission preserves existing ordinary TCP intent. The same optional `application` field is supported for Server Service Objects in ConfigurationBundle.

`set server publication-domain <FQDN>` and `unset server publication-domain` configure the independent publication suffix in Server Settings. No DNS, TLS, existing endpoint, listener or control/bootstrap authority changes occur. FQDN default publication and Server certificate activation remain planned.

`set server web-relay-pool <START> <END>` and `unset server web-relay-pool` configure an explicit, disjoint private Relay port interval (minimum four ports; no default). Existing Server Settings and status surfaces show configuration only. Canonical registry/SQLite validation rejects overlapping infrastructure, published, Fixed TCP, retained Direct and private lease reservations. Clearing or moving a pool cannot discard retained leases. No listener, service, or public endpoint is activated by this configuration. Native qualification remains pending.

`system certificate remote-service import <CERT> <KEY> [CHAIN]` validates and stages one DNS SAN set in the Server-only secret store. When no Relay is retained, same-scope import atomically replaces staged material. With retained Relay ownership, it queues a nonselectable candidate without changing the selected revision. Overlapping identical SANs across distinct sets are rejected. `system certificate remote-service status` lists only public certificate metadata and staging state. `system certificate remote-service preflight` reports publication-domain wildcard coverage, deployment mode, per-assigned-FQDN certificate coverage for Server TLS termination (HTTP and passthrough are marked NOT_REQUIRED), and remaining prerequisites without DNS or listener changes. Exact SAN selection precedes wildcard; expired, invalid or ambiguous higher-priority matches fail closed rather than falling back. Use `system certificate remote-service promote <SCOPE> <REVISION> <CANDIDATE-REVISION>` to select after verified Relay retirement, or request supervised live selection on an exact ACTIVE native generation. `system certificate remote-service rollback <SCOPE> <REVISION>` similarly requests live rollback to the one retained valid prior certificate with a fresh revision, or restores it when quiescent. A live request expires after ten minutes, is bound to the current boot and native generation, and is NOT ACTIVE until all serving owners consent and the Supervisor confirms the journal and finalizes every lease. Check `status` for the current and pending revisions; an expired or changed request requires renewed operator confirmation. `system certificate remote-service discard <SCOPE> <REVISION> <CANDIDATE-REVISION>` removes the pending candidate/request while preserving the current certificate and renewal policy. All commands require confirmation and exact observed revision(s). Reimport never promotes a queued candidate. These commands use the existing Certificates menu. STAGED is not ACTIVE; no browser-trust or runtime activation claim follows from a certificate record. Confirmed `system certificate remote-service issue <FQDN> [auto-renew]` supports first issuance on a quiescent public single443 candidate. `system certificate remote-service renew <FQDN> <REVISION> [auto-renew]` may also use the exact existing native HTTP-01 vhost without replacing or reloading the frontend. It stages the newly issued material and requests supervised live selection; the current certificate stays selected until all owner consents and journal/lease finalization. The existing timer renews only opted-in exact scopes and reports pending selections separately. Expired or changed selection requests require renewed confirmation; no automatic replay. `system certificate remote-service revoke <SCOPE> <REVISION>` withdraws the local staged scope and fences current plan authority; active worker material and port reservations require supervised retirement. This is not CA revocation or secure erasure of backups. Backup/restore includes the secret tree; support output does not expose the material.

### Copy-ready public connection endpoints

`show managed-services`, `show managed-host <HOST> remote-services` and Python Agent Remote Service views display the public connection in its client-ready form: `ssh -p 6000 <username>@remote.isoc.ooo`, `http://remote.isoc.ooo:6001`, `https://remote.isoc.ooo:6002`, `https://xyz.remote.isoc.ooo` or `mstsc /v:remote.isoc.ooo:6004`. Replace the SSH username placeholder before running the command. Unknown or explicitly generic TCP remains host:port; unclassified legacy standard origin ports provide display-only hints, never application detection or publication defaults. FQDN uses the configured public scheme, not the origin scheme; PENDING_INGRESS remains not exposed. No configuration, policy, allocation or reachability status changes are made by the view. Windows Agent port-based Remote Service views use the same client-ready formats and cached Service Object application metadata; Windows pending FQDN views now display last-observed reserved URL and PENDING_INGRESS, separately from runtime services.

### Short service commands and explicit pending FQDN (development candidate)

`set remote-service portal service https publication fqdn enabled` reserves an unexposed Server hostname. Optional `hostname auto|FQDN`, `application http|https`, `public-scheme http|https` and `tls server|passthrough` select web intent. Use `show remote-service portal` or `show remote-services` for last-observed PENDING_INGRESS status; `set remote-service portal disabled` changes desired state; `unset remote-service portal` cancels the pending reservation after interactive confirmation. A current authenticated Server catalog and CAS are required for mutations. The existing Remote Service certificate preflight additionally reports read-only ingress review and blockers; REVIEWED_INTENT does not mean reachable, qualified, or active. New reservation writers require pendingWebSelectorCAS: the reviewed Service Object and resolved destination binding are checked inside the Server write transaction, including restores. Older Servers lacking the capability cannot receive new reviewed reservation writes. No active route, raw port, or automatic legacy fallback is created. For new services only, destination defaults to this-host; existing edits retain their destination. On Server, `set managed-host branch remote-service portal service https publication fqdn enabled` creates a pending reservation; `show managed-services` and `show managed-host branch remote-services` report PENDING_INGRESS, and `unset managed-host branch remote-service portal` confirms cancellation. Existing port requests still use the owning Agent queue. Explicit new Service Objects can use `set service-object web application https` (TCP/443) or `set service-object web8080 application http port 8080`; existing objects keep omitted fields. No name/port classification. For an explicitly classified web Service Object, the Agent and managed Server Wizards offer Reserve FQDN instead at Review, then show the effective unexposed web reservation before Apply. Existing pending FQDNs open directly at Review; Edit asks only for the selected field, and Apply rejects a changed publication generation or Server epoch. Inline creation remains on the legacy reviewed port path. Python Agent pending FQDN Bundle Plan/Apply/Export/Rollback source is implemented using authenticated catalog review and publication CAS; see ConfigurationBundle §11. Pending-only changes do not activate the Agent runtime. Windows Agent development source now supports the same explicit pending FQDN set/edit/show/unset commands with authenticated nonce-bound responses, Server epoch/publication CAS, retained last-observed catalog and no legacy offline queue or FRP runtime mutation. Windows guided FQDN create/edit and ConfigurationBundle test/diff/apply/export source now use the same reviewed pending intent. Existing pending FQDNs start at Review; classified new web services offer an explicit FQDN reservation. Pending-only Bundle changes do not activate FRP; mixed Python and Windows Bundles negotiate Server epoch/selector-bound port CAS and exact endpoint restoration. Unverified writes or conflicting compensation require recovery review. Windows has no local revision counter; restore an earlier exported desired-state Bundle explicitly rather than invoking a Server-only revision rollback command. Integrated regression execution, default-new-web and active ingress are still open.

Pending origin options (source only): origin-host <HOST[:PORT]|none>, origin-tls-name <DNS|none>, origin-trust <SERVER-REFERENCE|none>. Set a named CA with system certificate remote-service import-origin-trust <NAME> <CA> on the Server. These fields do not activate an endpoint. Omission preserves existing intent; none clears; TLS passthrough forbids the overrides. Native qualification is deferred.

### Planned HSI-5..9 web-publication extension

Not installed or supported until qualified. See the [CLI Master §32.1](DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md#321-planned-hsi-59--cli-first-httphttps-publication) for the proposed action-first syntax, conditional defaults, roles, migration and certificate workflow. New confirmed HTTP/HTTPS Remote Services will use FQDN by default; existing ports and hostname aliases are preserved. Standard create keeps the current mandatory fields; publication and TLS are optional reviewed edits. Existing System → Server Settings and Certificates are the only guided Server setup locations. Current commands above remain unchanged until the same-HEAD parser/help/catalog and native acceptance are verified.

## 12. Fixed TCP

Fixed TCP is a Service Object subtype.

```text
set service-object legacy-db type fixed-tcp port 1521
```

The external endpoint is allocated when an Agent creates a Remote Service using that Service Object. Standard TCP and Fixed TCP Remote Services use separate endpoint pools.

An existing Remote Service cannot change in place across standard TCP and Fixed TCP pool classes.

## 13. MCP Server Settings

The canonical setup command is `set mcp-server` (MCP Server Settings): Configure MCP Server connectivity and execution. Authentication is managed by `set ai-identity`; authorization is managed by `set ai-access`.

### MCP Server Settings and AI Access workflow

Local execution approval (Linux): `system execution [status|configure|withdraw]` uses the same local reviewed approval workflow on Server and Agent; `set mcp-server` reuses it. Status is stored approval, not a live execution test. Configure/withdraw require the installed host's interactive local administrator. On the Server the stored approval takes effect immediately for `server:self`: once one is recorded it is the only source of execution accounts, a withdrawal denies new requests and ends running jobs, and `DRLINK_MCP_SERVER_*` service settings apply only while no approval was ever recorded. For Rule intent use `set ai-access <RULE> execution host-default` or `accounts <NAME>[,NAME...] default-account <NAME>`; the forms are mutually exclusive. Explicit names require one negotiated Managed Host or server:self. A dynamic trusted group may reference its reviewed nonadministrative host defaults. Rule storage does not approve OS identity, and unqualified targets cannot use the new binding. No automatic migration of legacy Rules or accounts.

**Three different accounts (never conflate them):** (1) the *installer account* is the OS account that ran the Agent installer; it only installs and never decides what an AI may use. (2) the *host-approved account* is chosen on the host itself with `system execution configure` and is the complete set of accounts that host will ever launch for a remote job. (3) the *AI-Access-allowed account* is what a Rule's `accounts`/`default-account` (or `execution host-default`) permits for one AI Identity on one target. A job runs only when the account is in both (2) and (3). The default is a normal nonadministrative account. `root` is used only when both the host approval and the AI Access Rule explicitly list it, and only in its own separate job. Missing approval or a missing Rule choice is a denial: no automatic escalation, and no retry as another account.

The single normative workflow is [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Managed Hosts owns enrollment; `set mcp-server` owns the unified endpoint, TLS and local execution setup; `set ai-identity` owns verified connection and credential lifecycle; AI Access Rules own Source, Destination, Permission and direct-file paths; only This Server Rules include allowed execution accounts and a default. Managed Hosts keep existing Agent execution with centrally managed AI Access and no additional Agent configuration. System owns shared infrastructure and the local Server execution safety ceiling, not a second independent user-facing account wizard. After OAuth, guide the operator into one reviewed Access Rule flow; skipping it leaves DENY. Built-in permissions need no custom Objects/Groups. AI Access is fixed WHITELIST. Normal requests describe work, not OS accounts: MCP discovers effective accounts and defaults; AI selects an explicitly granted account only when needed. Preserve existing state, public command compatibility and fail-closed enforcement. These are target requirements pending exact-candidate implementation and E2E.


```text
set ai-identity <NAME>
show ai-identities
show ai-identity <NAME>
unset ai-identity <NAME>
```

Interactive AI binds through OAuth Authorization Code verification.

Automation / Custom AI binds through OAuth Client Credentials verification.

Authentication is distinct from AI Access authorization. `show ai-identity <NAME>` includes the configured AI Access Rules for that Identity; actual authorization is evaluated per call. Copy the browser Pending request ID into the guided CLI, approve the reviewed request, then select Retry in the browser. File scope examples: `/**`, `/home/**`, `/home/**,/opt/**`. Bare `set ai-access` opens the named Rule wizard; `set ai-access enabled/disabled` controls the whole policy. A named Rule edits the existing rule and replaces its destination if changed. `unset ai-access <RULE>` removes only that rule; `unset ai-access policy` resets all rules after confirmation, leaving DENY ALL.

## 14. ConfigurationBundle

`help configuration` explains the role-specific YAML. Start with an export for
the current host's format. A minimal Server bundle produces no changes:

```yaml
configurationBundle:
  context: server
```

An Agent uses `context: agent`. There are no `apiVersion` or `kind` fields.
Server sections are `networkObjects`, `networkGroups`, `serviceObjects`,
`serviceGroups`, `permissionObjects`, `permissionGroups`, `remoteAccess`,
`internetAccess` and `aiAccess`; the Agent section is `remoteServices`.
Unsupported or wrong-role sections are rejected. Omitted sections and objects
remain unchanged; `state: absent` explicitly deletes an object. Identical content
produces `NO CHANGE`.

```text
test configuration <FILE|->
system diff configuration <FILE|->
system apply configuration <FILE|->
system export configuration <FILE>
```

stdin terminator:

```text
:end
```

Server Bundle and Agent Bundle are independently atomic within their current CLI context. Cross-context distributed atomicity is not provided.

An exported Bundle carries `sourceRevision`. If the revision is outdated, `test configuration` and `system diff configuration` report `WARNING: STALE_CONFIGURATION_REVISION` with the base/current values. A syntactically valid Bundle is **not** necessarily safe to apply; a stale snapshot is rejected by the authoritative apply transaction. Re-export and review the new state rather than applying an old copy.

For two administrators editing the same Network Object, first read the current `Configuration revision` from `show network-object <NAME>` and bind the proposed mutation using the existing public one-shot guard:

```bash
sudo env DRLINK_EXPECTED_REVISION=42 drlink set network-object branch-dns value 198.51.100.20
```

A concurrent change causes `REVISION_CONFLICT` and applies nothing. Without that explicit user-reviewed revision, independently prepared sequential edits can still overwrite one another; the internal per-object guard additionally rejects overlapping stale writes. Use a freshly read revision for each intentional edit.

## 15. Wrong-context errors

Server-only policy/Object mutation on an Agent Host must say the command belongs on the DRLink Server.

Agent-local Remote Service mutation on a Server must say it belongs on the owning Agent Host.

Do not reduce a known role error to an unexplained `Unknown command`.

## 16. Error contract

User-facing errors should state:

```text
what is wrong
what is required
whether a change was applied
what to do next
```

Raw traceback or backend database errors are not the public error contract.

## 17. Obsolete intermediate grammar

The following are not canonical v2.4 public resources/semantics:

```text
object / object-group as the only neutral public object hierarchy
managed-endpoint
published-service
service-preset
ai-principal
ordered-rule movement
per-rule ALLOW/DENY action
implicit default-DENY-only policy model
```

Use the Network/Service/Permission Object model, AI Identity, Remote Service, and plane-specific policy semantics defined by the Master: Remote Access supports BLACKLIST/WHITELIST; Internet Access and AI Access are WHITELIST-only and deny-by-default.

### UEI disaster recovery — development source

Validate an archive with `system backup validate <PATH>`. A UEI archive
is forensic evidence, not renewed authority. When the live or archived
state has UEI history, use `system restore <PATH> withdraw-execution`
and review the interactive confirmation. The internal restore backend
uses `--withdraw-execution`. Restore requires readable, quiescent
current execution history; outstanding attempts or reservations deny.
The existing transaction preserves the original archive and native
receipt directory, restores network/enrollment configuration, but
withdraws local execution approval, disables restored AI identities and
Rules and revokes AI credentials. Automatic rollback likewise does
not revive execution authority. Reapprove local execution and review
central AI Access and credentials before enabling execution again.
Database-only restore of UEI authority, recovery with missing/corrupt
live execution history, and installed candidate qualification are not
yet supported. No change to the public TTY confirmation requirement.

**RECOVERY_REQUIRED boundary:** if current execution history is missing,
corrupt or cannot establish quiescence, or an interrupted UEI restore
journal is present, stop the ordinary restore/update workflow. Retain
the pending journal, pre-restore snapshot, original archive and native
receipts; collect current service/host execution evidence and obtain
reviewed operator recovery. Do not delete the journal, edit the DB, or
install an older binary to bypass the floor. Reconcile all remote
execution attempts before enabling fresh AI Access. Automatic recovery
of lost execution history is not qualified. Use a separately reviewed
new-host recovery/re-enrollment plan when the old authority is unrecoverable.
