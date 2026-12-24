# Data Relay Link — Product Master

> **Document role:** Canonical product charter and product-level specification
> **Status:** Normative living document
> **Target release:** v2.4.0 development; stable qualification pending
> **Primary CLI:** `drlink`
> **CLI SSOT:** `docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`
> **Version governance:** `docs/VERSION_POLICY.md`

Current project version: **2.4.0**

Development builds must display an identity equivalent to `2.4.0-dev+g<shortsha>`
(with exact Source HEAD shown separately), not plain `2.4.0`.
Current pinned Relay Engine (FRP): **v0.71.0**


## Native Runtime architecture direction (expanded 2026-12-14)

The [NRA-0–6 roadmap](DATA_RELAY_ROADMAP.md) is the canonical design/implementation inventory. The first-batch development candidate `c1414072` contains native asynchronous Egress relay/accept and HTTP body I/O, existing Rust MCP front end/control transport and POSIX process/pipe helpers; it has reproducible Linux x86_64/ARM64 and macOS ARM64 assets, but is not an installed or release qualification.

The selected additional Rust source inventory (NRA-1A, NRA-2A, NRA-2B, NRA-4A and NRA-3A) is closed at the approved hybrid boundaries; integrated correctness, performance and installed qualification remain open. Retain the existing Installation Grant Relay and Windows executor this cycle; no blanket rewrite. Python retains sole CLI, configuration, identity, authorization, policy, durable job, nonce and SQLite/audit authority; official FRP remains Go, with existing Shell/PowerShell installation/recovery and Windows Job Objects. Maintain public endpoints, trust, account boundaries, existing rollback and supported platform contracts.

With the admitted source inventory implemented, reconcile the integrated candidate before consolidated qualification and measured tuning. Use focused compilation/contract/security tests and incremental commits; one integrated audit, asset/package refresh and qualification campaign after the selected paths are wired. Preserve the existing mandatory two same-HEAD Full Real E2E release gates. No runtime activation or release authorization is inferred.

## 1. Product definition

Data Relay Link is a lightweight secure connectivity gateway for isolated and restricted networks.

> **Secure Connectivity for Isolated Networks**

Core principle:

> **Do not connect entire networks. Relay only the connections that are actually needed.**

Product planes:

```text
Remote Access     outside → approved internal Remote Service
Internet Access   managed/protected source → approved outside destination
AI Access         authenticated AI Identity → approved target permissions
```

### Shared HTTPS ingress ownership

The product owns its generated frontend and product endpoint roles. Operator
applications may share the HTTPS frontend using the protected external vhost
manifest (structured vhosts or reviewed native HTTP includes). Install,
upgrade, certificate activation and restore must preserve registered external
authorities and reject unsupported/conflicting intent rather than silently
remove it. Verified external TLS and differential health are activation
requirements; external application lifecycle and certificate issuance remain
operator responsibilities. See `FRP_UPGRADE.md`.

## 2. Product family

```text
Data Relay
├── Data Relay Control
│   Control what data moves.
└── Data Relay Link
    Control what can connect.
```

This document covers Data Relay Link only.

## 3. v2.4 public foundation

The active v2.4 public model is frozen by the CLI Master.

```text
Managed Host / DRLink Agent

Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group

AI Identity
Remote Service

Remote Access      — BLACKLIST / WHITELIST
Internet Access    — WHITELIST only, deny-by-default
AI Access          — WHITELIST only, deny-by-default

ConfigurationBundle
```

Only the public model described here is supported; replaced designs remain in Git history.

Implementation storage or internal helper names must not redefine the public model.

## 4. Canonical product identity

```text
Product         Data Relay Link
CLI             drlink
Prompt          drlink>
Config          /etc/drlink/
State           /var/lib/drlink/
Upstream relay  official fatedier/frp
```

FRP is an internal/upstream relay-engine dependency, not the product identity.

Product version and Relay Engine version are independent.

## 5. Target scale

```text
1–5 hosts       extremely simple
10–30 hosts     comfortable CLI operation
30–50 hosts     reusable Objects/Groups are sufficient
100 hosts       MCP performance qualification target (not a proven support claim)
1000 hosts      not the current product target
```

Do not turn Data Relay Link into a large fleet-management or network-overlay platform merely to match competitor feature lists.

## 6. CLI execution contexts

### Server

The DRLink Server manages:

```text
Managed Hosts
Managed Services (read-only inventory)
Enrollments
Network Objects / Groups
Service Objects / Groups
Permission Objects / Groups
MCP Server Settings
AI Identities
Remote Access
Internet Access
AI Access
AI Access Log
Server ConfigurationBundle
revision/audit/backup/restore/system operations
```

### Agent Host

The Agent Host manages:

```text
Agent lifecycle
Remote Services owned by this Agent
Agent ConfigurationBundle
local diagnostics
```

Remote Service mutation is local to the Agent Host. Server inspection is read-only for Remote Service configuration. Live Agent↔Server catalog synchronization and endpoint allocation are authenticated with the enrolled Agent management identity.

## 7. Managed Host and Agent

A Managed Host is a real host managed through DRLink.

A DRLink Agent is the software installed on that Managed Host.

A Managed Host is usable as a Network Object selector where the policy context allows it, but Managed Host lifecycle remains under Managed Host commands.

`show managed-services` lists all non-released Server-managed mappings, ordered by public port: copy-ready public connection (SSH command, HTTP/HTTPS URL, RDP command or generic host:port), Managed Host, service name, target and recorded status. Pending FQDN reservations display their proposed scheme-qualified URL with PENDING_INGRESS, not an active endpoint. It does not mutate service state or prove end-to-end target reachability. `show managed-host-groups` lists groups and counts; `show managed-host-group <GROUP>` lists actual member IDs, names and hostnames, or an explicit empty result. Group membership changes preserve Agent identity, Remote Services and public ports. Managed Host Groups are distinct from Network Groups.

## 8. Network Objects

Normal user-created Network Object types:

```text
IP
CIDR
FQDN
```

Registered Managed Hosts also appear as Network Objects of type `Managed Host`.

Network Groups are flat reusable collections.

Internet Access source may use a Managed Host, but the source identity remains address-backed because Controlled Egress is agentless. The observed proxy peer IP must match an eligible active address reported for that Managed Host.

Internet Access is WHITELIST-only. If the observed proxy source cannot be proven to be the selected Managed Host, that source selector does not match and access is denied. NAT can therefore make a selective Managed Host source unusable; use an IP/CIDR Network Object representing the proxy-visible source when deterministic NAT-aware policy is required. Persisted unsupported BLACKLIST policy state is denied regardless of rule matches.

Internet Access destination must not use a Managed Host, directly or through a Network Group containing one.

## 9. Service Objects

Service Object types (schema):

```text
TCP
UDP
Fixed TCP
```

The normal public Service Object Wizard presents operator-facing presets:

```text
SSH, HTTP, HTTPS, RDP, Custom TCP, Fixed TCP
```

UDP is not offered in that Wizard. Remote Service remains TCP / Fixed TCP only.

Internet Access v2.4 uses a TCP/HTTP/HTTPS CONNECT datapath only. UDP Service
Objects (and Service Groups containing UDP) cannot be selected by Internet Access
rules; mutation paths reject them fail-closed.

Service Groups are flat reusable collections.

Fixed TCP is not a separate policy hierarchy. It is a Service Object subtype.

## 10. Permission Objects

Permission Objects group DRLink AI-operation permissions such as:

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

## 11. Remote Service

Remote Service represents real connectivity and is owned by an Agent Host.

```text
Agent Host
+ single destination
+ one Service Object
→ Remote Service
→ stable DRLink endpoint
```

Remote Service supports TCP and Fixed TCP Service Objects. UDP Remote Service is not supported.
The Remote Service wizards offer only supported (TCP/Fixed TCP) Service Objects and Groups and may create a missing Service Object inline. The Network Group wizard offers Network Objects only (no nested Group creation), and a wizard Apply that changes nothing writes no revision, audit record, or runtime change. The Windows Agent wizard uses free-text prompts without contextual choices; unsupported values are rejected at apply time.

### Web services by hostname

The administrator sets a publication domain, one wildcard DNS record and, once, an API token of the DNS provider. From then on a new Remote Service whose Service Object says HTTP or HTTPS gets its own address, such as `https://linux114-web.remote.example.com`, on the standard ports, on Linux, macOS and Windows Agents alike.

- An HTTPS target is published as `https://` and an HTTP target as `http://`; `public-scheme https` gives an HTTP target an encrypted address with the Server's certificate.
- The Server names the service after the Managed Host and the Remote Service. The operator sees the name before it is applied and may change it then or later. An assigned address never changes by itself.
- Changing a hostname, or moving a service from a Port to a hostname, keeps the old address in service until the new one was verified from outside: DNS, connection, certificate and answer.
- The product reads DNS but never changes an address record. With the provider's token it makes and removes only the TXT records that the certificate authority asks for.
- Rules, service identity, the Agent connection and the target do not depend on the name. A problem with one name affects no other service.
- Explicit Port services and TCP services other than HTTP and HTTPS stay as they are.

Contract: [CLI Master §32.1](DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md). Design: [Web publishing by hostname](CONTROL_PLANE_ARCHITECTURE.md#web-publishing-by-hostname).

### v2.4 Custom TCP half-close limitation

Custom TCP remains supported for ordinary bidirectional TCP application traffic and normal connection lifecycle behavior. v2.4 does **not** claim the TCP half-close pattern where a client performs a write-half-close, the target waits for EOF, and the target sends its response only after observing that EOF.

The pinned official Relay Engine, FRP 0.71.0, does not preserve that EOF-driven response through a plain TCP proxy, and Data Relay Link does not fork or patch upstream FRP for this release.

```text
CUSTOM_TCP_HALF_CLOSE=UNSUPPORTED_FRP_0_71_0
```

Protocols that require response-after-EOF half-close semantics are outside the v2.4 Custom TCP support contract. This limitation does not waive real bidirectional Custom TCP traffic, normal close, abrupt disconnect/recovery, endpoint stability, or other applicable release tests.

When destination is another host, the current Agent Host is the Relay Host.

A policy Rule never creates connectivity.

### Zero-Touch default and regression-prevention gate

**Windows RDP Zero-Touch (owner decision 2026-12-15).** The explicit Windows RDP preset offers Auto-enable Remote Desktop (default Yes); No preserves existing OS state. Carry this choice in the existing scoped registration response, not the short command or a generic TCP service. On the Agent, the verified PowerShell Bootstrap checks RDP host edition, elevation and effective policy; enables only the supported local Remote Desktop setting through Windows' policy-aware API without modifying firewall exceptions; starts TermService when permitted and verifies the configured loopback TCP listener owned by TermService before declaring installation complete. Default port 3389; a selected alternate port must already match the OS configuration. Unsupported edition, policy denial, disabled service or listener failure is an actionable incomplete installation, not successful RDP. Existing NLA, accounts, authentication, firewall and GPO stay unchanged. No automatic enforcement at ordinary upgrade or boot; Windows retains its setting, and existing Agent startup remains responsible for the relay. No extra Agent/module, installer command field, trust bypass or credential provisioning. Legacy enrollment responses without this option remain non-mutating. Persist explicit selection in existing protected enrollment recovery/state; do not re-redeem a ticket for recovery. Acceptance: actual Windows RDP login via assigned relay using existing authorized account, opt-out, unsupported edition/policy denial, idempotent retry, update/reboot, other services unaffected, unchanged hash-before-execute.

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-11-25).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. No preinstalled DataRelay software, inline configuration, separate enrollment ID, fingerprint, artifact hash, or installer body in the customer command. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code. See `docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for exact target templates, the automatic first-claim policy, the explicit initial-transport risk and actual acceptance status. This is a design target, not installed-product qualification.

Linux/macOS and Windows must share the fixed entry behavior; the later-stage installer integrity requirement remains. Signed Zero-Touch LAN destinations
must not be projected as Agent `this-host`; Server/Agent destination and
public endpoint must remain authoritative and stable. Unit/CI PASS alone
cannot qualify the installed product: see
`docs/ZERO_TOUCH_REGRESSION_CONTROL.md` for causes, negative tests, and
the real external operator/Agent E2E gates.


### Mandatory Server-mediated Agent installation and optional customer proxy (approved design, implementation pending qualification)

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

A customer should allow only the configured DRLink Server endpoints for Agent installation, management, update and Remote Access. Reuse the existing default-deny Controlled Egress engine to relay installer-requested HTTP/HTTPS downloads; no new proxy engine, reverse file relay, package catalog, dependency resolver, verification engine, mirror or cache. The existing installer and native package manager decide and resolve required packages; retain existing native and product verification. Agentless Internet Access remains unchanged. A separate, short-lived installation/update grant bound to authenticated Bootstrap/Enrollment or Agent identity is not a general Internet Access rule or a source-IP bypass. Limit destinations to approved installation repositories/ports; end the grant on completion, cancellation, revocation or expiry.

Optional customer HTTP CONNECT proxy settings belong to one Agent Host only, not Server-wide or OS-wide settings. No customer proxy is the default (not direct upstream Internet); initial Bootstrap download, later installation/update, management and FRP control all use the selected route; no silent direct fallback. Keep local target connections and unrelated apps unchanged. Use existing configured management/control endpoints in Direct and single-443, without new public ports; qualify the actual chained transport before implementation. The fixed short Zero-Touch entry remains the no-proxy default; an explicit proxy option is the only authorized command-form exception. Agent-only planned CLI: `set proxy <URL>`, `show proxy`, `unset proxy`; secrets must not appear in output, URL commands or exported configuration. Preserve Agent identity and Remote Service allocations.

Apply the same requirement to manual enrollment, partial repair, reinstall, product and Relay Engine update. No general Internet Access activation is required; use a narrowly authenticated grant and preserve existing customer Internet Access configuration. Server installation/self-update and unrelated OS/application downloads remain outside this Agent contract. macOS prerequisites and native Windows trust prerequisites remain as documented.

See the roadmap IE-1/2, AP-1/2 and IE/AP-TEST for planned scope and acceptance. This is not an installed feature claim.

## 12. Remote Service state and endpoint stability

States:

```text
HEALTHY
DEGRADED
DISABLED
```

Valid configuration plus temporary reachability/runtime failure results in `DEGRADED`, not deletion or configuration failure.

Endpoint reservation remains stable across:

```text
Agent restart
temporary disconnect
disable/enable
same pool-class edit
```

New valid Remote Service created while the Server is unavailable may remain `DEGRADED / Pending allocation` until reconnect.

Offline deletion synchronizes endpoint release after reconnect.

## 13. Fixed TCP

Fixed TCP Service Object defines the destination TCP service port.

When a Remote Service uses Fixed TCP, DRLink allocates the public endpoint from a separate Fixed TCP endpoint pool.

The operator does not choose the external port.

Normal TCP and Fixed TCP pool classes do not overlap, and an existing Remote Service cannot be edited in place across those classes.

## 14. Access Policy model

Three policy families:

```text
Remote Access
Internet Access
AI Access
```

The three planes intentionally do **not** share the same default-access semantics.

Remote Access preserves the publish-first compatibility model:

```text
Mode        BLACKLIST | WHITELIST
No Policy   ALLOW
Disabled    ALLOW ALL
```

Internet Access and AI Access are privileged/restricted planes and are fail-closed:

```text
Mode        WHITELIST only
No Policy   DENY
No Rules    DENY
No Match    DENY
Disabled    DENY ALL
Unknown/invalid mode DENY
```

For Internet Access and AI Access, authentication or network reachability alone never grants authorization; only an enabled matching WHITELIST Rule can ALLOW. Policy Reset removes Mode and Rules and therefore returns those planes to DENY.

There is no rule ordering and no per-rule ALLOW/DENY action. Remote Access retains its existing BLACKLIST/WHITELIST behavior for v2.4 compatibility.

## 15. MCP Server Settings and AI Access

MCP Server Settings (`set mcp-server`) owns endpoint/TLS and local Server execution setup. AI Identities (`set ai-identity`) own AI client connections and verified authentication. AI Access Rules (`set ai-access`) independently authorize target, capability and path scope. The CLI Master defines guided navigation and exact-candidate runtime verification remains required.

AI Access source is a verified AI Identity.

Interactive AI:

```text
OAuth Authorization Code
→ verification
→ binding
→ VERIFIED
```

Automation / Custom AI:

```text
OAuth Client Credentials
→ verification
→ binding
→ VERIFIED
```

A display name alone is never authentication.

Authentication and AI Access authorization are separate.

### MCP Server Settings and AI Access workflow

The single normative workflow is [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Managed Hosts owns enrollment; `set mcp-server` owns the unified endpoint, TLS and local execution setup; `set ai-identity` owns verified connection and credential lifecycle; AI Access Rules own Source, Destination, Permission and direct-file paths; UEI extends execution-account selection to qualified Managed Hosts: configure one existing host default locally, reuse AI Access for authorization, and optionally select another explicitly allowed account. The Linux UEI development source implements this model, including shared local setup and Rule CLI/Wizard/Bundle; exact-candidate installed qualification remains pending. System owns shared infrastructure and the host-local execution ceiling; reuse existing guided setup, not a separate policy system. After OAuth, guide the operator into one reviewed Access Rule flow; skipping it leaves DENY. Built-in permissions need no custom Objects/Groups. AI Access is fixed WHITELIST. Normal requests describe work, not OS accounts: MCP discovers effective accounts and defaults; AI selects an explicitly granted account only when needed. Preserve existing state, public command compatibility and fail-closed enforcement. Exact-candidate qualification and user E2E remain pending.

**v2.4.0 scope decision (current owner, 2026-10-16):** The v2.4.0 target includes the current Managed Host/Network Object/Service Object/Permission Object model, Remote Access, Controlled Internet Access, Zero-Touch enrollment, guided/direct CLI, ConfigurationBundle, revision/audit, product/Relay Engine lifecycle, multi-platform Agent, **AI Identity/AI Access and server-side MCP Bridge**. The MCP/AI-only exclusions in `CLI_ONLY_E2E_SCENARIOS.md` narrow **that test run only**. They are not an MCP deferral to 2.5.0 and do not relax the full v2.4.0 release gates. Record real implementation/candidate bytes and exact Source HEAD; documentation is not proof of feature completion.

For the v2.4.0 target, the server-side MCP Bridge is included as part of AI Access. MCP is an integration layer over this identity and permission model; it does not introduce a separate public `AI Principal` model.

**Execution-account model (owner direction 2026-12-16, P0 UEI):** one existing default OS account per qualified host, including Server-self and Managed Hosts, with optional explicitly authorized alternatives. AI Access, OAuth and the existing CLI/Wizard remain the public control model. Command, File, Process, Async Job and Restart Recovery share one identity contract. Link is not IAM, PAM or PEDM. No implicit root/SYSTEM inheritance or fallback; unconfigured or incompatible AI execution is denied, while network connectivity remains available. Existing OS authority and escalation rights are real; direct-file scopes do not sandbox a shell. The historical 2026-11-28 Server-self-only design is superseded; actual installed support remains subject to UEI-4 qualification.

Stable v2.4.0 qualification is blocked until real ChatGPT owner/UI authentication is proven end to end on a plan/surface that officially supports full MCP at evidence-capture time. The required owner/UI evidence is: OAuth Authorization Code/consent completes through the public MCP endpoint, ChatGPT discovers the exposed tools, one authorized operation succeeds, and one intentionally out-of-scope operation is denied by current AI Access policy. Machine-side SDK/HTTP conformance alone does not satisfy this gate. Because retained owner/UI JSON is external evidence, it is not terminal release authority by itself; stable attestation also requires the independently administered `stable-release-owner-ui` GitHub Environment approval gate.

**Owner-approved next MCP architecture (2026-11-30; candidate implemented on draft PR #332, not accepted):** one Rust Native Universal MCP Bridge & Server for ChatGPT Web, Claude Web, Claude Code and Codex only. Existing AI Identity, AI Access, durable state, audit, execution and Agent/FRP contracts remain authoritative. The candidate removes the Python public MCP server and redundant fallback paths; production cutover still requires parity, four-client real E2E and verified state-preserving upgrade/rollback. See [DL-9 Universal MCP WBS](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). This is a candidate, not a support or release claim.

## 16. Human, AI, and ConfigurationBundle convergence

Two public configuration input styles share the same semantics:

```text
Human Guided Wizard
ConfigurationBundle
```

All converge on one Change Plan.

An external tool may prepare ordinary public CLI input or a ConfigurationBundle. DRLink does not provide a separate AI configuration control plane.

Human Wizard draft/inline Objects remain non-authoritative until final Apply. Cancel leaves no partial state.

One-shot commands for a new resource must be complete. Missing dependencies are not silently created.

## 17. ConfigurationBundle

Use one-shot CLI for one independent resource.

Use ConfigurationBundle for multiple dependent resources.

Atomicity is local to the current CLI context:

```text
Server Bundle
Agent Bundle
```

There is no single distributed Server+multi-Agent transaction.

Bundle omission means unchanged. `state: absent` means explicit deletion/reset. Same desired state means `NO CHANGE`.

## 18. Runtime apply safety

Mutation pipeline:

```text
parse
validate
resolve
Change Plan
diff/security impact
confirmation
candidate authoritative transaction
runtime generation
activation
verification
success
```

Critical activation failure restores prior authoritative and runtime state where possible.

If restoration itself fails, output must truthfully report incomplete rollback and operator attention required.

A valid but unreachable Remote Service is a `DEGRADED` operational state and is not treated as critical configuration failure.

## 19. Reference protection

Referenced:

```text
Network Objects / Groups
Managed Hosts
Service Objects / Groups
Permission Objects / Groups
AI Identities
```

cannot be deleted while references remain.

The CLI lists references and applies no change.

## 20. Internet Access security boundary

Internet Access must never become an open proxy.

Required controls include:

- explicit source/destination/service authorization;
- FQDN normalization and safe DNS handling;
- DNS rebinding resistance;
- SSRF/private/local/metadata destination protection;
- validated exact-IP connection after resolution where applicable;
- safe protocol/port validation;
- fail-closed malformed security state;
- bounded resource/time-out behavior;
- safe audit logs.

These transport/security controls are independent of policy matching, and Internet Access itself is WHITELIST-only and deny-by-default.

## 21. Network responsibility boundary

Data Relay Link does not silently mutate external cloud security groups, customer firewalls, NAT/DNAT, DNS providers, SSH accounts, routes, or application certificates unless a separately approved product feature explicitly says so.

## 22. Backup and restore

Backup/restore must preserve all persistent product state required for recovery, including identity, Objects/Groups, policy, Remote Service reservation/inventory state that belongs on the Server, trust material, and release provenance.

Restore uses validation and the same mutation safety principles as normal Apply.

For UEI, backup preserves evidence, not a transferable execution grant.
Supported full recovery with readable quiescent current execution history
requires explicit reviewed withdrawal: recover network/enrollment and
configuration, retain the security floor, disable restored AI identities
and Rules, revoke historical AI credentials, and require fresh approval
and credential review. Automatic rollback must not resurrect prior
execution authority. A software rollback must preserve the current
approval generation. Missing/corrupt current execution history and an
interrupted UEI journal are RECOVERY_REQUIRED; preserve the journal,
snapshots and receipts, and use reviewed operator recovery, not automatic
authority reconstruction. Full loss of the current execution history
is outside the qualified automatic restore path; it is not a claimed
recovery success. Installed qualification remains mandatory.

## 23. CLI model

Server main menu:

```text
Managed Hosts
Network Objects
Service Objects
Remote Access
Internet Access
AI Access
System
Help
Exit
```

Agent Host main menu:

```text
Remote Services
Agent
Configuration
System
Help
Exit
```

Exact command grammar and Wizard/Bundle behavior are defined by the CLI Master and `CLI_REFERENCE.md`.

## 24. Version and release model

The product follows `docs/VERSION_POLICY.md`.

A stable version exists only after qualification of an immutable exact HEAD and creation/publication of the corresponding immutable release artifacts.

The CLI Master does not by itself change release-channel or MCP packaging decisions; those remain governed by the version/release documents and actual qualified build content.

## 25. Testing strategy

Minimum layers:

```text
static/unit
targeted regression
CLI/PTY
feature ↔ canonical CLI and ConfigurationBundle support ↔ operator-workflow reconciliation via `CLI_FEATURE_SCENARIO_RECONCILIATION.md` (runtime non-destructive product-surface audit)
integration
Agent lifecycle
offline/reconnect
runtime activation/rollback
real public CLI scenarios
multi-host Real E2E
double full Real E2E on the same exact HEAD before stable
```

The product-surface reconciliation is executed by `CLI_FEATURE_SCENARIO_RECONCILIATION.md` and is independent from Full User E2E. It inventories every supported feature from this Product Master, maps it to the canonical public CLI/menu lifecycle and ConfigurationBundle where applicable, reconciles Direct-user read-only discovery with catalog/parser/docs/isolated tests, and proves representative operator workflows are discoverable and coherent without legacy or duplicate paths. The reconciliation never changes assigned runtime product state; create/edit/delete/apply/rollback/restore/update/restart/reboot and real traffic belong to Full User E2E.

`FULL_USER_E2E_SCENARIOS.md` is the complementary real-user black-box quality contract. It validates that users who do not know the product or command set in advance can discover, configure, operate, troubleshoot, recover, upgrade, stress, and use the product through supported public UX and real traffic across the claimed platforms/topologies.

For v2.4 release closure, these two exhaustive contracts form the primary **product-quality convergence loop**. There is no fixed pass count and no candidate-freeze shortcut:

1. execute the complete CLI Feature/Scenario reconciliation and finish every safe/independent check before remediation;
2. batch-fix every actionable in-scope product, CLI, documentation, usability, or test-contract defect found by that run;
3. rerun the complete CLI Feature/Scenario reconciliation and repeat until it produces no new or unresolved in-scope defect;
4. execute the complete `FULL_USER_E2E` contract and finish every safe/independent scenario before remediation;
5. batch-fix every actionable in-scope defect found by that run;
6. rerun every exhaustive contract affected by those fixes, including the CLI reconciliation when product/CLI/docs changed, and continue the loop whenever a new defect appears.

A finding may be closed only by a verified fix, a deterministic proof that the finding is not a product defect, or an explicit out-of-scope disposition supported by the canonical product contract. Reclassifying a real defect to a lower severity does not satisfy convergence. P0/P1/P2 defects are always blocking; a P3 classified as a real product defect is also fixed before convergence rather than carried into release as known debt.

The convergence loop exits only when the latest complete runs of **both** exhaustive contracts establish all of the following:

```text
CLI_FEATURE_SCENARIO_RECONCILIATION=PASS
FULL_USER_E2E=PASS
NEW_IN_SCOPE_PRODUCT_DEFECTS=0
UNRESOLVED_IN_SCOPE_PRODUCT_DEFECTS=0
UNRESOLVED_ACTIONABLE_USABILITY_FINDINGS=0
PRODUCT_QUALITY_CLOSURE=PASS
NO_KNOWN_IN_SCOPE_PRODUCT_DEFECTS=YES
NO_FURTHER_PRODUCT_CHANGE_REQUIRED_BY_CURRENT_QUALITY_GATES=YES
```

Only after this convergence may the repository freeze the final candidate and spend release effort on exact-HEAD repetition, CI, SBOM, artifacts, provenance, governance, attestation, approval, tagging, and publication. Those release gates remain mandatory, but they do not take priority over finding and fixing product defects while the quality loop is still open.

Critical v2.4 CLI acceptance includes:

- Guided Wizard implementation and Cancel atomicity;
- plane-specific policy behavior: Remote Access BLACKLIST/WHITELIST, Internet Access and AI Access WHITELIST-only deny-by-default;
- Managed Host selector validation;
- Agent-local Remote Service ownership;
- Relay DEGRADED/reconnect behavior;
- Fixed TCP separate pool;
- UDP rejection;
- AI Identity verification;
- Server/Agent Bundle parity;
- runtime rollback and truthful rollback-failure path;
- role-aware help/error discovery.

## 26. Non-goals

Data Relay Link is not:

```text
VPN
full network overlay
SASE/SWG
DLP platform
large fleet orchestrator
Web-UI-first control plane
generic open proxy
transparent full-network bridge
```

## 26.1 Operator documentation set

The repository maintains task-oriented operator guides derived from the canonical specifications:

```text
DOCUMENTATION_INDEX.md
INSTALLATION.md
UPGRADE.md
REMOTE_ACCESS.md
AI_ACCESS_MCP.md
TROUBLESHOOTING.md
```

These guides make existing normative behavior easier to find. They do not override the Product Master, CLI Master, Version Policy, Security specification, or exact release qualification evidence.

## 27. Documentation ownership

```text
DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md
  authoritative CLI public behavior

Data Relay Link CLI Information Architecture.md
  derived menus/discovery/UX

CLI_REFERENCE.md
  derived direct command reference

CONFIGURATION_BUNDLE.md
  derived Bundle contract

CONTROL_PLANE_ARCHITECTURE.md
  internal architecture/schema history; public semantics must remain consistent with the Master

VERSION_POLICY.md / RELEASE_CHECKLIST.md / RELEASE_VALIDATION.md
  version and qualification governance
```

No other document may redefine the public CLI model independently.

## 28. Decision log

### 2026-09 — Final v2.4 CLI/AI model freeze

**Decision:** Adopt the Managed Host + Network/Service/Permission Object + AI Identity + Agent-local Remote Service model; Remote Access retains BLACKLIST/WHITELIST while Internet Access and AI Access are WHITELIST-only and deny-by-default.

**Authority:** the current public model and typed selectors above.

### 2026-09 — Fixed TCP

**Decision:** Fixed TCP is a Service Object subtype. External endpoint allocation occurs when a Remote Service uses it, from a separate Fixed TCP endpoint pool.

### 2026-09 — Context-local Bundle atomicity

**Decision:** ConfigurationBundle atomicity is scoped to the current Server or Agent CLI context, not distributed across contexts.

### 2026-10 — Managed Host Internet source identity under NAT

**Decision:** Keep Managed Host as an Internet Access source selector, but define it as address-backed because Controlled Egress remains agentless. Runtime identity exists only when the observed proxy peer IP matches an eligible active address reported for that Managed Host.

**Security consequence:** Internet Access is WHITELIST-only. When Managed Host source identity cannot be proven, the selector does not match and Data Relay Link denies fail-closed. Persisted unsupported BLACKLIST state is denied regardless of rule matches. NAT-aware deployments that need deterministic source policy should use the proxy-visible IP/CIDR.

**Reason:** Do not invent per-host cryptographic identity for an agentless proxy, and do not let source-identity ambiguity silently broaden access.

## 29. Master rule

Before adding a feature, ask:

> Does this make Data Relay Link better at safely and simply connecting only the services or destinations that are actually needed?

Then preserve:

> **Simple to deploy. Simple to understand. Safe to operate. Lightweight by design.**
