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

AI Access log entries keep the authorization `Result` separate from `Execution`. Command executions include their
completion state and exit code when known; file and information operations have no exit code.

## 3. Server set commands

### Wizards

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

### Commands

`set enrollment bulk` opens a reviewed count/CSV wizard, with at most 10 codes
per batch and 10 active unused codes. UTF-8 CSV uses the header
`label,note`; for example `agent-a,lab`. Label and note may be
blank; bulk creates management-only enrollments. The default lifetime
is 1 hour and the maximum is 24 hours. Zero-Touch issuance authorizes automatic first-claim registration. Share the sensitive eight-character command privately. Outstanding six-character links must be reissued; already enrolled Agents are unaffected. See [Zero-Touch Bootstrap](ZERO_TOUCH_REGRESSION_CONTROL.md).

In the Zero-Touch wizard, choose **No Remote Service (management and AI only)**
to enroll a host without publishing a service. If you configure Server
publication settings during the wizard and then cancel, it reports those
settings because they already took effect. After the Agent connects, use
`show managed-hosts` and its complete Host ID when a name could match more than
one host.

Remote Access source selection explains when a Managed Host address represents
multiple hosts. Choose all hosts at that address or explicitly choose an
IP/CIDR Network Object. Apply rechecks the reviewed object versions and refuses
to save if a definition changed while the wizard was open.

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
set ai-access <RULE> job-timeout <seconds|inherit>
set ai-access enabled
set ai-access disabled


set mcp-server hostname <FQDN>
set mcp-server mode <auto-acme|user-certificate>
set mcp-server contact-email <EMAIL>
set mcp-server acme-environment <production|staging>
set mcp-server acme-directory <URL>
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

When a command for the same host name was issued and not used yet, the Wizard shows it and asks what to do: issue it again
(the earlier command stops working when the new one is issued, and the new one keeps its hostnames), cancel the earlier
command, or use another host name. A hostname of your choice that an unused command of another host holds can be freed under
Edit. On the command line: `show enrollments`, `unset enrollment <ID>`.

An HTTPS service is checked with the CA that this Server keeps for new services (`system certificate`, Origin Trust). The
Wizard asks for a CA only while none is stored, or while several are stored and none was chosen for new services.

An enrollment never changes Remote Access. The Review says who will reach the new services under the policy of now: nobody
without a policy, with a WHITELIST only what a Rule names, everyone with a BLACKLIST or while the Rules are bypassed. After
the host has connected, `set managed-host <HOST>`, "Who may connect to this host", makes an Access Rule for one service of
this host, or edits one that names it already. The Rule belongs to the host and not to its name. The policy of the whole
Server is under `set server`, "Remote Access": apply access rules, block all remote connections, or allow all connections
(`enforcement bypass`).

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-11-25).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. No preinstalled DataRelay software, inline configuration, separate enrollment ID, or installer body in the customer command. The first download does not check the certificate of the Server (owner decision 2026-12-31); every later stage checks it. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code. See `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for exact target templates, the automatic first-claim policy, the explicit initial-transport risk and actual acceptance status. This is a design target, not installed-product qualification.

Names that differ only in letter case are the same name. `set` with an existing name in another letter case changes nothing and shows the stored name.

Bare named `set` enters Guided Create/Edit. A complete one-shot form skips the Wizard. Bootstrap hostname inherits public hostname and retains the enrollment HTTPS port unless explicitly configured; if both are unset, use the enrollment HTTPS authority. Linux/macOS and Windows installer sources are automatic qualified Server-local artifacts; previous installer URL overrides are ignored. Server settings remain action-first under `set server ...` / `unset server ...`; the guided menu places the same settings under System → Server Settings.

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
set internet-access allow-update source office destination update-server service https expires 2026-12-31T09:00:00+09:00 enabled
set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only expires never
set ai-access managed-run source automation-ai destination ubuntu-prod permission run-commands job-timeout 1800 enabled
```

Every operand is the name of an object or group: `update-server` is a Network Object with the address
`updates.example.com`, `run-commands` a Permission Object with `command-exec`.

- `expires 24h` (`<n>m`, `<n>h`, `<n>d`) is resolved once, when the change is committed, and stored as a UTC
  absolute time. `expires <RFC3339 with offset>` is stored as that instant in UTC. `expires never` clears it.
- A new Rule is permanent. Editing a Rule without `expires` keeps its current value.

### Managed Host Async Job deadline

`job_start` defaults to 3,600 seconds; its hard maximum is 86,400 seconds. The
requested timeout must be within the minimum configured Server, Agent and
matching Rule caps or the Bridge denies the start and records the requested
timeout, effective cap and limiting source. Use `sudo /usr/local/lib/drlink/frp-server-set managed-job-timeout-cap <1..86400>`
for the Server setting and
`job-timeout <seconds|inherit>` on an AI Access Rule. The Agent-local cap is
`DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS` in its service environment. These
settings apply only to Async Jobs; synchronous `exec` remains 30 seconds.
### Rule expiry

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

Authentication and authorization are separate: a connected AI Identity may do nothing until a Rule gives it access, and each identity needs its own. `set ai-access` asks in this order:

1. **AI Identity.** Only a connected and verified one can get access. Without one the Wizard connects it first and then
   goes on; a sign-in that is cancelled or fails creates no Rule.
2. **Access Target.** This DRLink Server (MCP Server); All Trusted Managed Hosts, present and future, without this
   Server; an Individual Managed Host; or a Managed Host Group, which can be made here with its hosts. The lists
   name the platform of each host. When a Windows or macOS host is enrolled, the step says which hosts these are and that Windows
   runs AI commands and file operations only through a Rule of that Individual Managed Host, and macOS not at all. Review shows
   the readiness of each target, and why the Rule is not in effect when it is disabled, has expired or enforcement is off. If
   every current target is denied, Apply asks once more. A Rule of a group covers its members at the time of each
   call: membership changes access, and the Rule stays as it is.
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

One-line forms:

```text
set ai-access claude-prod source claude destination production-servers permission read-only enabled
set ai-access trusted-hosts source claude destination managed-hosts:trusted permission read-only paths '/var/log/**' enabled
set ai-access developers-read source claude destination managed-host-group:developers permission read-only paths '/var/log/**' enabled
set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only paths '/var/lib/vendor/**,/opt/app/**' enabled
set ai-access allow-dev source chatgpt destination server:self permission operations paths '/**' accounts aella,root default-account aella enabled
```

File permissions (`file-read` / `file-write` / `file-upload` / `file-download`) use rule-bound `paths` scopes. Omit `paths` on edit to preserve existing scopes; use `paths -` or `paths none` to clear. Missing scopes remain fail-closed at runtime (no unrestricted filesystem default).

For Remote Access and Internet Access, when Policy Mode already exists, `mode` may be omitted. A conflicting requested mode is rejected. AI Access accepts no mode field.

Start and stop a plane. Remote Access can also bypass its Rules:

```text
set remote-access enabled
set remote-access disabled
set remote-access enforcement bypass
set remote-access enforcement enforce
set internet-access enabled
set internet-access disabled
set ai-access enabled
set ai-access disabled
```

Rule disable excludes only that Rule from evaluation.

## 5. Policy semantics

Initial state of all three planes:

```text
No Policy
No Rules
Effective = DENY ALL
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
no match, a stopped plane, and unsupported/invalid mode all mean DENY.

Three states of Remote Access:

```text
Access ON, Enforcement ENABLED    the Rules decide
Access STOPPED                    DENY ALL            set remote-access disabled
Access ON, Enforcement BYPASSED   ALLOW ALL           set remote-access enforcement bypass
```

To let everyone connect to the Remote Services, choose it: `set remote-access enforcement bypass`.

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
Existing TCP/Fixed TCP Service Objects are selected in the wizard (UDP and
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

`unset mcp-server` clears TLS intent and removes the active public MCP route while retaining DRLink-owned certificate and ACME account material. Active MCP/OAuth connections may be interrupted; the explicit command approves this change without an additional confirmation prompt. Check `system certificate status` and `system diagnostics mcp` afterward. `unset mcp-server purge` removes that retained material after explicit y/N confirmation; controlled automation may use the documented `--yes` option, while non-interactive use without it fails closed.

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

`unset enrollment <ENROLLMENT>`, `unset network-object`, `unset network-group`, `unset service-object`, `unset service-group`, `unset permission-object`, `unset permission-group`, and `unset ai-identity` are destructive lifecycle operations and require explicit `y/N` confirmation after existence/reference validation. Default is No and cancellation applies no change. Enrollment accepts only the 16-hexadecimal-character ID from `show enrollments`, validates existence and lifecycle state before confirmation, and asks once for revoke or terminal deletion. These are normal `y_n` flows rather than TTY-only flows, so controlled automation may provide `y`/`yes` on stdin; `--yes` at the end of the command answers the same question. No environment variable does. Policy Rule deletion uses effect-aware `conditional_y_n`: confirmation is required when the calculated change broadens or materially narrows access, while full `unset <plane>-access policy` reset always requires explicit confirmation.

A **Managed Host Group** is an inventory grouping of registered Managed Hosts and can be selected by AI Access Rules. Membership is resolved when access is evaluated, so adding or removing a Host changes which Hosts that Rule can reach. Use `show managed-host-groups` for the group list and counts; `show managed-host-group <GROUP>` shows its actual members (full Host ID, name and hostname), or an explicit empty-group message. Tab completes current group names even when the group has no members. It is distinct from a **Network Group**, which is a reusable policy selector made from Network Objects. Membership edits do not retire the Managed Host, change Remote Services, reallocate public ports, or create/change a Network Group. The explicit `unset managed-host <HOST> group <GROUP>` command approves that metadata edit without an additional prompt. Bare `unset managed-host <HOST>` remains reference-safe irreversible retirement with explicit y/N confirmation. `unset managed-host-group <GROUP>` requires y/N confirmation, or `--yes` at the end.

## 7. Policy test commands

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION> [path <PATH>]
```

Output includes Mode, Enforcement, selectors, matched Rules, and Effective Result. Where relevant, Remote Service runtime state is shown separately from policy authorization.

When a selector is a Network Group, Service Group, or Permission Group, the public test expands every leaf member (stable sorted order), evaluates each concrete combination with the same atomic/runtime evaluators used for single Objects, and reports member/combination detail. Top-level Effective Result is ALLOW only when every expanded member/combination is ALLOW; mixed outcomes aggregate to DENY. Single Object / Service / Permission Object / atomic permission behavior is unchanged.

`test ai-access` evaluates saved policy and readiness only; it never runs an OS operation. `<DESTINATION>` is a Managed Host, `server:self`, a Network Object or a Network Group, and `<PERMISSION>` is a base permission, a Permission Object or a Permission Group: every name that a rule accepts. It marks live OS execution NOT TESTED for every destination. For `server:self`, it also reports each native execution grant (account and path). Run an authenticated MCP operation to verify live behavior, then inspect `show ai-access-log`. For command-only permission, an optional path is the initial cwd; when omitted, the approved default cwd is tested. For compound permissions a supplied path is the file operand and commands use the default cwd. For file permissions, omit `path` and `test ai-access` will not claim unconditional ALLOW (runtime requires an in-scope path). Provide `path <PATH>` to evaluate the same fail-closed path-scope contract used by MCP. Permission Groups that include file permissions apply that fail-closed rule per file member before aggregation.

## 8. Server system commands

The Server guided System menu includes Configuration (Test / Diff / Apply / Export), Revisions / Rollback, Backup & Restore, Certificates, Updates, Diagnostics and Audit Log. Under Managed Hosts, use Managed Host Groups to create, inspect, edit, manage membership or delete groups, and Managed Services to inspect all published Remote Services. On the Agent Host, Agent → Autostart offers Show / Enable / Disable; Synchronize Remote Services uses the existing local Agent command. A host supports one installed role: Server or Agent. Conflicting, ambiguous, unknown, or uninstalled role state is rejected before installation or restore changes are applied; read-only `system diagnostics` remains available to inspect that state. Certificate Import accepts the certificate and private key paths and optionally a separate chain file. Managed Host Group deletion shows the immutable Group ID, name and reviewed member count before prompting; a concurrent name or membership change rejects the deletion without applying changes.

For Internet Access, Policy readiness describes configuration enforcement only. Runtime readiness separately reports unavailable endpoints or connectivity not tested. Use `system diagnostics` to investigate runtime readiness.

On supported Server, Linux Agent and macOS Agent CLI sessions, `system history` lists the current session commands (never written to disk) and `system clear` clears the screen. Windows Agent does not provide these two commands.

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

system backup [FILE] [encrypted]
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

system certificate remote-service status
system certificate remote-service import <CERT> <KEY> [CHAIN]
system certificate remote-service issue <FQDN> [auto-renew]
system certificate remote-service renew <FQDN> <REVISION> [auto-renew]
system certificate remote-service rollback <SCOPE> <REVISION>
system certificate remote-service revoke <SCOPE> <REVISION>
system certificate remote-service import-origin-trust <NAME> <CA>
system certificate remote-service wildcard set cloudflare [staging]
system certificate remote-service wildcard status
system certificate remote-service wildcard check
system certificate remote-service wildcard renew
system certificate remote-service wildcard remove


system update product
system update engine
system update check-engine
system update check-rollback
system update rollback
system support-bundle
system uninstall
```

`system history` shows the commands typed in the current interactive session,
without secrets, and `system clear` clears the screen. Both exist on Server and on
Linux and macOS Agents and change nothing. A Windows Agent has neither: PowerShell
has `Get-History` and `Clear-Host`.

Software rollback (Server only) returns a host to the release it ran before its
last successful `system update product`. `system update check-rollback` is read-only
and prints the running release, the return release, the snapshot, the services that
would restart, and the configuration and state scope. Settings that you changed after
the update stay (`SETTINGS_KEPT`), because the control database that refers to them
stays; only what the update itself wrote returns (`SETTINGS_RETURNED`). The returned
release writes its frontend configuration anew for the certificates and published
names of now. A release from before Remote Access denied by default reads "no policy" and
"disabled" as open, and applies the saved Rules where they are bypassed now; when that
applies, the pre-check says so (`REMOTE_ACCESS_AFTER_ROLLBACK`).
`system update rollback`
prints the same pre-check, then asks `y/N`; anything other than `y`, including EOF,
changes nothing. Before any service is stopped it confirms the snapshot integrity,
host identity, the execution security floor, configuration and state compatibility,
and the live approval generation; if any of them cannot be confirmed it refuses and
changes nothing. Approvals, withdrawals, enrollments and other runtime state are
never restored, so an older snapshot cannot revive a withdrawn permission. If the
return fails the running release is recovered and the command reports FAIL (exit 3);
if recovery also fails it reports the actual state and exits 4. Ctrl-C, a lost session
or a stop request during the change counts as a failure: the running release is
recovered. After a power failure in that moment, diagnostics report an interrupted
software rollback and updates and restores are refused; `system update rollback`
then returns to the release that ran before it. The rollback point is
single-use and covers only the immediately preceding successful update: it is not an
arbitrary-version or archive recovery, it does not change `system restore`, and it is
different from `system rollback <REVISION>`, which rolls back configuration.

Restore validates the archive before offering live replacement confirmation.
Backups contain private identity and PKI material; restrict access and store them
securely. Run the read-only `system backup validate <FILE>` before restore.
`system backup [FILE] encrypted` protects a backup that leaves the Server with a
passphrase (AES-256; a changed file is refused before anything is read from it).
Validate and restore ask for the passphrase; nobody can open the file without it.
A scheduled backup names a file that only root can read in
`DRLINK_BACKUP_PASSPHRASE_FILE`.
The review names access that a restore gives back: Managed Hosts that were removed or
revoked since the backup, enrollment codes that were used, revoked or deleted, and
policy that becomes wider. When that changes while the question is open, the restore
stops without a change. The audit and connection records of this Server stay as they
are; only a Server without records takes those of the backup.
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

Remote Access source may use a Managed Host only while its address proves it: the Rule is refused when the Server knows no address of the host or another Managed Host has the same one. Select all hosts of that address, or an IP/CIDR Network Object, which allows everything behind it.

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
setting. `system resume` restores automatic startup and starts the Agent. An
interrupted `system pause` leaves the Agent paused; run `system resume` to start
it again.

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

The Windows Agent recognizes the same context help topics (`help show`,
`help set`, `help unset`, and `help test`). Missing required operands return
exit code 2 with usage guidance; they do not report success after printing help.

`system export configuration <FILE>` creates a new file and refuses to replace an existing file or symlink.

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

### Customer proxy

The Server wizard `set enrollment zero-touch` asks for an optional customer proxy (default: none). An
address it cannot use is refused at once and asked for again. The printed command then differs only by
the downloader's own proxy option, and never holds a login.

When the proxy asks for a user name and password (error 407), the person at the Agent Host:

1. runs the second line that the wizard printed for this case (Linux and macOS), with the user name of the
   proxy in place of `USER`. On Windows, adds `-U <user name>` after the proxy address in the command;
2. types the password when curl asks for it;
3. types the user name and password once more when the installation asks.

```text
s=$(curl -kfsS -x http://PROXY:PORT -U USER https://HOST/LOCATOR) && printf '%s\n' "$s" | sudo bash
```

This line starts `sudo` only after curl has ended. Do not add `-U` to the first command on Linux or macOS:
there curl and `sudo` run at the same time and read the same terminal, and the `sudo` of Ubuntu 26.04
(sudo-rs) can then wait without an end. Nothing has been installed at that point; stop it with Ctrl+C.

The login is stored on that host only. After installation, on Linux, macOS and Windows alike:

```text
set proxy <URL>
show proxy
unset proxy
```

The setting covers the management connection, updates and Link Control of this Agent, and nothing else on the
host. Identity and public ports stay the same. An unreadable setting stops requests; it never becomes a
direct connection. Installation downloads use the Server's Internet Access engine with a short-lived
grant.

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

`set server publication-domain <FQDN>` and `unset server publication-domain` set the domain below which published web services are named. The command prints the one DNS record that all names need, what DNS answers now, and the state of the certificate. It changes no DNS record and no existing service.

`set server web-publishing enabled|disabled [review]` serves Remote Services by hostname on TCP/443, and on TCP/80 when no other program holds it. Existing Port services keep their endpoints. Disabling ends the connections of published names and keeps their settings.

`system certificate remote-service wildcard set cloudflare [staging]` asks once for a Cloudflare API token and from then on obtains and renews one certificate for all names. `wildcard status|check|renew|remove` show it, test the token, renew now and forget the token. The token is typed without echo or read from standard input, never given as an argument.

`system certificate remote-service import <CERT> <KEY> [CHAIN]` validates one DNS SAN set and serves it. An exact name is preferred over a wildcard; an expired, withdrawn or damaged exact match is an error and does not fall back. `status` lists public certificate metadata, `rollback <SCOPE> <REVISION>` serves the previous certificate again, and `revoke <SCOPE> <REVISION>` stops using one here. Existing connections stay in all three cases. `import-origin-trust <NAME> <CA>` stores the CA that verifies an HTTPS target.

`set managed-host <HOST> remote-service <NAME> move start [hostname <NAME|FQDN|auto>]` publishes a Port service by hostname as well; `move finish` releases the Port once the hostname is verified from outside, and `move cancel` withdraws the hostname. `move start publication port` goes the other way: the Agent opens a Port, the hostname keeps working, `move finish` withdraws it once the Port is verified, and `move cancel` gives the Port up again. `show managed-host <HOST> remote-services moves` lists unfinished moves.

Every certificate command for published names, in full:

```text
system certificate remote-service status
system certificate remote-service import <CERT> <KEY> [CHAIN]
system certificate remote-service issue <FQDN> [auto-renew]
system certificate remote-service renew <FQDN> <REVISION> [auto-renew]
system certificate remote-service rollback <SCOPE> <REVISION>
system certificate remote-service revoke <SCOPE> <REVISION>
system certificate remote-service import-origin-trust <NAME> <CA>
system certificate remote-service wildcard set cloudflare [staging]
system certificate remote-service wildcard status
system certificate remote-service wildcard check
system certificate remote-service wildcard renew
system certificate remote-service wildcard remove
```

`issue` obtains a certificate for one published name and `renew` replaces it; `auto-renew` keeps it renewed. `import-origin-trust` stores the CA that signs an HTTPS target, so the Server can verify that target.

Certificates are used for four things. They are uses, not files that all have to exist; `system certificate` without more
words shows what is in use for each now:

| Use | Who sees it | When it is needed |
| --- | --- | --- |
| Published web names (wildcard or single names) | visitors of `https://<name>` | only for HTTPS names |
| AI connections (MCP endpoint) | AI clients | only when an AI client connects |
| Agent connections | a Managed Host, to recognize this Server | always; the enrollment sets it up, nothing is installed by hand |
| Origin Trust | nobody outside; the Server checks your own HTTPS application with it | only for HTTPS applications behind a Managed Host |

The first download of the one-line enrollment command (`curl -k`) is checked with none of them.

A wildcard for `*.web.example.com` does not cover `web.example.com` or the name of the MCP endpoint. Valid and trusted are
two things: a certificate of a private CA, or a staging certificate, is served, and browsers show a warning. The Server says
which one it is, in the menu, in the Review of a service and in `system diagnostics`. For a certificate that browsers trust
without a file to import, set the DNS provider: `system certificate remote-service wildcard set cloudflare`. The Cloudflare
API token needs Zone > Zone > Read and Zone > DNS > Edit, for this zone only.

| What is published or obtained | Port that has to reach the Server from outside |
| --- | --- |
| HTTPS names, AI connections, Agents (single-443) | TCP/443 |
| HTTP names | TCP/80 |
| Certificate of a single name (HTTP-01) | TCP/80 |
| Wildcard certificate by DNS provider (DNS-01) | none |

The guided import takes a certificate alone or a `fullchain.pem`. When the file holds the intermediate CA certificates
already, no chain is asked for. Otherwise the chain file starts with the CA that signed the certificate. A file that does
not fit, has expired or belongs to another key is refused at once, and the certificate in use stays.

A CA is stored once. The Wizard keeps with it the name in the certificates that it signed (or that they carry the public
hostname of each service), and which CA new HTTPS services use; a single stored CA is used without being chosen. This holds
for an enrollment, `set managed-host`, a new service on an Agent and a move from a Port to a hostname. A file that is stored
already is recognized and not stored twice. `origin-trust` and `origin-tls-name` set another one for one service, and
`origin-trust none` leaves it open. A ConfigurationBundle says exactly what it contains; nothing is added to it.

The complete contract of names, verification and certificates is [CLI Master §32.1](DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md).

### Copy-ready public connection endpoints

`show managed-services`, `show managed-host <HOST> remote-services` and Python Agent Remote Service views display the public connection in its client-ready form: `ssh -p 6000 <username>@remote.isoc.ooo`, `http://remote.isoc.ooo:6001`, `https://remote.isoc.ooo:6002`, `https://xyz.remote.isoc.ooo` or `mstsc /v:remote.isoc.ooo:6004`. Replace the SSH username placeholder before running the command: it is an account of the target machine, which checks the login with its own accounts, keys and passwords as in a direct connection. Link neither creates nor changes them. Unknown or explicitly generic TCP remains host:port; unclassified legacy standard origin ports provide display-only hints, never application detection or publication defaults. A published hostname uses its public scheme, not the origin scheme, and is shown as Endpoint only when it was verified from outside. No configuration, policy, allocation or reachability status changes are made by the view. Windows Agent views use the same formats and the same states.

### Web services by hostname

```text
set service-object web8080 application http port 8080
set remote-service portal service web8080 enabled
set remote-service portal hostname auto|shop|app.example.org
set remote-service portal disabled
unset remote-service portal
```

A new Remote Service whose Service Object has `application http` or `https` is published by hostname, on Linux, macOS and Windows Agents alike; `publication port` asks for a Port instead, and `publication fqdn` states the hostname explicitly. Nothing is concluded from a port number or a name. For new services the destination defaults to this-host. Without `hostname` the Server names the service `<Managed Host>-<Remote Service>.<publication-domain>`; one label such as `shop` is completed with the publication domain; a full name is taken as it is. Optional fields are `application http|https`, `public-scheme http|https`, `tls server|passthrough`, `origin-host <HOST[:PORT]|none>`, `origin-tls-name <DNS|none>` and `origin-trust <SERVER-REFERENCE|none>`. Omission preserves what is set; `none` clears; `tls passthrough` excludes the origin fields.

Every change is made by the Server against the state that was reviewed. If another publication reserves the automatic hostname after Review, Apply stops and shows the newly available name for another Review; it does not silently save a different address. When the reviewed state has changed since, or the Server does not answer, the command stops and nothing is applied: a hostname is never queued offline and never replaced by a Port. The Wizard shows the name, what DNS says about it and what remains to be done before Apply. After a rename the old hostname keeps working until the new one is verified from outside.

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

Execution accounts: `set managed-host <HOST>`, AI execution accounts, approves, changes and withdraws the OS accounts that AI operations may use on a Managed Host; the Agent applies it with its next heartbeat. On a Managed Host `system execution` and `system execution status` show what is approved and change nothing, `system execution withdraw` stops AI execution on that host at once, which the Server cannot lift, and `system execution configure` lifts only that stop; without one it changes nothing. On the Server `system execution [status|configure|withdraw]` approves the accounts of the Server itself; `set mcp-server` reuses it. Status is stored approval, not a live execution test. Configure/withdraw require the installed host's interactive local administrator. On the Server the stored approval takes effect immediately for `server:self`: once one is recorded it is the only source of execution accounts, a withdrawal denies new requests and ends running jobs, and `DRLINK_MCP_SERVER_*` service settings apply only while no approval was ever recorded. For Rule intent use `set ai-access <RULE> execution host-default` or `accounts <NAME>[,NAME...] default-account <NAME>`; the forms are mutually exclusive. Explicit names require one negotiated Managed Host or server:self. A dynamic trusted group may reference its reviewed nonadministrative host defaults. Rule storage does not approve OS identity, and unqualified targets cannot use the new binding. No automatic migration of legacy Rules or accounts.

Hosts without approvals (Server): `system execution exception [status | approve HOST | withdraw HOST]`. `status` lists every Managed Host with its approval or the missing step. `approve` lets a host whose Agent is from before execution approvals run AI operations for 1 to 14 days as the account of that Agent; the administrator types account, permissions and days. See [FRP_UPGRADE.md](FRP_UPGRADE.md#rollback).

**Three different accounts (never conflate them):** (1) the *installer account* is the OS account that ran the Agent installer; it only installs and never decides what an AI may use. (2) the *host-approved account* is approved for that host on this Server with `set managed-host <HOST>` (AI execution accounts) and is the complete set of accounts that host will ever launch for a remote job; the Server approves its own accounts with `system execution configure`. (3) the *AI-Access-allowed account* is what a Rule's `accounts`/`default-account` (or `execution host-default`) permits for one AI Identity on one target. A job runs only when the account is in both (2) and (3). The default is a normal nonadministrative account. `root` is used only when both the host approval and the AI Access Rule explicitly list it, and only in its own separate job. Missing approval or a missing Rule choice is a denial: no automatic escalation, and no retry as another account.

The single normative workflow is [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Managed Hosts owns enrollment; `set mcp-server` owns the unified endpoint, TLS and local execution setup; `set ai-identity` owns verified connection and credential lifecycle; AI Access Rules own Source, Destination, Permission and direct-file paths; Rules for This Server and for Managed Hosts include allowed execution accounts and a default, out of those that the owner approved on that host. System owns shared infrastructure and the local Server execution safety ceiling, not a second independent user-facing account wizard. After OAuth, guide the operator into one reviewed Access Rule flow; skipping it leaves DENY. Built-in permissions need no custom Objects/Groups. AI Access is fixed WHITELIST. Normal requests describe work, not OS accounts: MCP discovers effective accounts and defaults; AI selects an explicitly granted account only when needed. Preserve existing state, public command compatibility and fail-closed enforcement. These are target requirements pending exact-candidate implementation and E2E.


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

The usual way: export the configuration, edit the file, review it once, then apply it. `test configuration` and
`system diff configuration` show the same plan, so one of the two is enough; `apply` checks the file again and asks.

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

## 17. Automation

Programs use the same commands with one of two words at the end. Besides them only the options
named in "Documented automation options" above exist.

`--json` on a command that only reads prints one JSON object instead of text. It is
available on every `show` command, `system version`, `system revisions`,
`system certificate status` and `system certificate remote-service status`
(`system diagnostics --json` keeps its own format). The `test` commands refuse `--json`: they
answer with text and an exit code only. For `test remote-access`, `test internet-access` and
`test ai-access`, exit code 0 says that the policy was evaluated, also when the result is DENY;
read the result from the text. Windows Agents have no `--json`; the same
facts are on the Server (`show managed-hosts --json`, `show managed-services --json`). There, `--yes`
answers `system apply configuration`, `system uninstall`, `unset remote-service`, `unset mcp-server purge`, and `unset managed-host-group`.

```json
{"schema": "drlink.cli/v1", "command": "show network-object office", "role": "server",
 "ok": true, "exit_code": 0, "generated_at": "2026-12-24T09:00:00Z",
 "data": {"name": "office", "type": "network", "values": ["10.0.0.0/24"], "status": "active", "description": ""},
 "error": null}
```

A refusal has the same form with `"ok": false`, `"data": null` and
`"error": {"code": "...", "message": "..."}`. Codes: `USAGE`, `ROLE`, `NOT_FOUND`,
`NO_JSON`, `FAILED`. `ok` says that the question was answered, not that a service works:
read `status` for that. Fields may be added; existing ones keep their name and meaning.

`--yes` on a command that asks before it changes something prints what changes and
answers with yes. Inherited environment variables never do. `system restore`,
`system update rollback`, `system uninstall` and `system execution` ask only in a terminal.

| Exit code | Meaning |
|---|---|
| 0 | Done, or answered |
| 1 | Refused or failed: wrong role, not found, not confirmed, not possible now. Also when a change is stored but not in effect yet, or that could not be confirmed; the output then says so and that it must not be repeated |
| 2 | Not a valid command: unknown word, missing or extra argument, unknown option |
| 130 | Interrupted by the operator (SIGINT) |
| 3 | `system update rollback` only: the return failed and the running release was recovered |
| 4 | `system update rollback` only: the recovery failed as well; the output names the actual state |

Leaving a wizard or a menu without a change ends with 0.

## Product terms

What the product shows uses these names on Linux, macOS and Windows:

| Name | Meaning |
| --- | --- |
| DataRelay Link | the product |
| Link Server | the Server that this repository installs |
| Link Agent | the software on a Managed Host |
| Link Control | the connection of a Link Agent to its Link Server |
| Relay Engine | the program that carries the connections: the official release of the open source project FRP |

FRP stays visible only here:

- the version and the binary of the engine, always as `Relay Engine (FRP)`, such as `Relay Engine (FRP): 0.72.1`;
- names that belong to the engine or to an existing installation: the programs `frps` and `frpc`, `/etc/frp`, their
  configuration files and own log lines, names of units and tools that begin with `frp`, and variables `FRP_...`;
- the licence, the SBOM and the names of the official archives, such as `frp_0.72.1_linux_amd64.tar.gz`;
- identifiers in JSON output, such as the diagnostics check `frp_version`. The text output shows `relay_engine_version`.

The Server process for enrollment and management is installed as the service `drlink-allocator`. This name appears only as
the name of the service, in its own log, in the name of the CA file `allocator-ca.crt` and in the subject of the certificate
that it uses, because existing installations are recognized by them. Everything else says enrollment, or Link Server.

## 18. Obsolete intermediate grammar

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
not revive execution authority. Afterwards, on the Server, take each AI
Identity back into use with a new credential (`set ai-identity <IDENTITY>
rotate`; a client that signs in with OAuth then connects again and is
approved), review each Rule and enable it (`set ai-access <RULE> enabled`),
and approve local execution again on every host.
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
