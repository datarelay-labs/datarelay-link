# Data Relay Link — Security Architecture

> **Document role:** Canonical security invariants and trust boundaries
> **Status:** v2.4.0 target architecture; implementation qualification pending
> **Public SSOT:** `PRODUCT_MASTER.md` + `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`

`Data Relay Link` **2.4.0**
Pinned FRP version: **0.72.1**


## Native Runtime trust boundary (expanded NRA architecture)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) changes runtime ownership, not security authority. Native Egress/MCP/Management/Agent/FRP Access transport and bounded File/Process Worker must preserve authenticated versioned private IPC, existing public endpoint/TLS/CA/SNI and proxy contracts, signed request/response MAC, fresh nonce/replay checks, exact validated peer, policy revision/revalidation, revocation and fail-closed state. Async held claims and completions must retain durable ownership and prevent duplicate attempts; disconnected waiters are not authority to cancel or replay jobs. Reuse one Python OAuth/AI Identity/AI Access/Remote Access/policy/SQLite/nonce/audit authority; no parallel policy, stale grants, weaker durability or permission changes. File/Process Worker retains selected OS account, path/symlink/traversal controls, bounded output and actual cleanup. No automatic fallback after authorization/transport failure. Grant Relay TLS and full Windows executor are conditional; no trust weakening or privilege expansion. Focused security/negative contracts during implementation, full applicable security verification after integrated freeze.

## 1. Security principle

Data Relay Link fails closed on invalid, ambiguous, or unsafe state. All three planes deny by default. Remote Access has a BLACKLIST and a WHITELIST mode; Internet Access and AI Access are WHITELIST-only.

Remote Access is open to everyone only after an administrator chose it (`set remote-access enforcement bypass`), and every status shows it. Any plane with no policy or that is stopped, and Internet Access and AI Access with an unsupported mode or no matching enabled Rule are DENY. AI authentication remains mandatory and is never sufficient authorization by itself.

The product has three policy planes:

```text
Remote Access     outside → inside
Internet Access   inside → outside
AI Access         authenticated AI Identity → approved target permissions
```

Each plane has separate semantics but shares durable identity, revisions, audit, and SQLite transaction infrastructure.

## 2. Authoritative state

The v2.4.0 target authoritative control-plane state is:

```text
/var/lib/drlink/drlink.db
```

Legacy `registry.json`, `access-control.json`, and `egress-control.json` are not authoritative target state.

Runtime artifacts are derived from a specific DB revision.

## 3. SQLite hardening

Required baseline:

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;
PRAGMA trusted_schema = OFF;
```

Database and secret files are root-owned with restrictive modes appropriate to their contents.

An unsupported newer schema, failed integrity check, or corruption that prevents safe interpretation fails closed.

## 4. Runtime generation integrity

Policy runtime state is compiled from the DB and activated atomically.

Every active plane records the source revision.

Example:

```text
DB Revision       : 42
Remote Policy     : 42 active
Internet Policy   : 42 active
AI Policy         : 42 active
```

A generation mismatch is surfaced and must not be treated as normal healthy enforcement.

## 5. Transaction boundary

Security-relevant mutations use a common sequence:

```text
validate
→ resolve references
→ calculate impact
→ confirm broadening where required
→ BEGIN IMMEDIATE
→ optimistic-concurrency recheck
→ write authoritative state
→ revision + audit
→ COMMIT
→ compile
→ validate
→ atomic activate/reload
→ verify active generation
```

Partial writes are not accepted as successful mutations.

## 6. Durable identity

Names are display identities. Durable references use immutable internal IDs.

This prevents rename operations from silently detaching policy.

Managed Host identity is tied to the enrolled Agent/machine identity, not label, hostname, or observed public/NAT IP.

## 7. Reference protection

Policy dependencies are not cascade-deleted.

Deletion of a referenced Network Object/Group, Service Object/Group, Permission Object/Group, AI Identity, Managed Host, or other durable policy entity fails and lists references.

A removed Managed Host reference must not silently rebind to a different Agent/machine identity.

## 8. Optimistic concurrency

Interactive editing must detect stale state using `row_version` or equivalent.

Lost updates fail with no applied change.

SQLite writer serialization alone is not considered sufficient protection against stale wizard state.

## 9. Remote Access boundary

Remote Service reachability and Remote Access authorization are separate requirements.

```text
enabled Remote Service
+
reachable connector/target
+
Remote Access policy permits the flow
(or no policy is configured)
=
effective access
```

A Network Object match alone does not create or expose connectivity. A Remote Service is owned by an Agent Host, binds one destination and one Service Object, and may use the Agent Host as a Relay Host when forwarding to another destination.

## 10. Remote Access rule semantics

```text
Mode        BLACKLIST | WHITELIST
Access      ON | STOPPED
Enforcement ENABLED | BYPASSED
Rules       enabled / disabled
```

BLACKLIST: matching enabled Rule → DENY; no match → ALLOW.
WHITELIST: matching enabled Rule → ALLOW; no match → DENY.
No Policy / No Rules → effective DENY ALL.
Rules are not ordered and do not carry per-rule ALLOW/DENY actions.
Stopping Remote Access (`disabled`) preserves Mode/Rules and is effective DENY ALL. Bypassing its Rules (`enforcement bypass`) preserves Mode/Rules and is effective ALLOW ALL.

A policy change applies at once to new connections. An open connection that it no longer allows is ended; the others are not touched. This holds for a changed, disabled or removed Rule, object or group, for changed enforcement, for a disabled Remote Service and for a removed Managed Host. The end of a rule's validity alone ends no connection.

| Way | Open connection that the new policy does not allow |
| --- | --- |
| Internet Access, Fixed TCP | ended (`POLICY_REVOKED`): each open connection is authorized again every 2 seconds |
| Remote Service published by hostname | ended: the web relay gets the new policy when the change is stored. A browser's TLS connection may stay open, but every request in it is decided again |
| Remote Service on a public port | ended (`POLICY_REVOKED`), normally within 2 seconds |
| AI jobs | a job on the Server is stopped within about a second; a long job on a Managed Host when its lease of at most 8 seconds is not renewed; an older Agent's job when the check every 30 seconds reaches it. A short operation that has already started runs to its end or its time limit |

The official FRP server asks once, when a connection to a public port arrives, and has no way to end one connection. The access service `drlink-access` therefore compares the open connections of the FRP server with the policy after each change and lets the kernel reset the withdrawn ones (`SOCK_DESTROY`, the function behind `ss -K`). For this alone it holds `CAP_NET_ADMIN`; it runs as the account `drlink-access` and listens on loopback only. Where the kernel lacks this function (built without `CONFIG_INET_DIAG_DESTROY`, or older than 4.5) or systemd cannot grant the capability (before 229), open port connections stay until one side closes them. The command that withdrew the access then reports an error, `system diagnostics` warns, and `revocation` in the `/healthz` answer of `drlink-access` names the reason. If the policy cannot be read, no port connection is ended and the comparison is repeated; new ones are refused.

## 11. Internet Access boundary

Internet Access must never operate as an open proxy.

Required controls:

```text
source authorization according to policy mode
destination authorization according to policy mode
explicit protocol/port
fail-closed unsafe-destination checks
server-side DNS where applicable
FQDN canonicalization
DNS rebinding resistance
validated exact-IP connection
private/local/link-local/metadata protection
safe IP-literal semantics
CONNECT/SNI binding where applicable
ECH-safe behavior
resource/time limits
safe logs
```

Ambiguous parsing or unsafe resolution fails closed.

Internet Access does not turn Managed Host enrollment identity into a proxy authentication credential. A Managed Host used as an Internet Access source remains an address-backed selector: the observed proxy peer IP must match an eligible active address reported for that Managed Host. Internet Access is WHITELIST-only, so inability to prove the source identity is simply a failed match and therefore DENY. This preserves the separate durable Managed Host identity model while refusing to invent per-host identity across NAT.

### 11.1 Mandatory installation-only Egress grant (target, both modes)

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

The ordinary agentless Internet Access source model above is unchanged. The installer-specific exception is a separate authenticated, expiring grant bound to valid Bootstrap/Enrollment (before Agent exists) or existing authenticated Agent update; not an enrollment credential usable as a general Internet Access login. Default DENY for invalid/expired/revoked grants, non-approved repository destinations, private/special addresses and arbitrary Internet requests. Preserve existing DNS, exact-IP, SNI/CONNECT, redirect destination checks, resource limits and audit; close active install access on completion/cancellation/revocation/expiry. No reliance on a shared NAT or customer Proxy IP. Authenticate the actual download session and bind it to the grant holder, not only issuance; validate requested repositories against server-authorized installation scope and deny unapproved destinations. No source-IP-only temporary allow rule may satisfy this contract. Ordinary user Internet Access configuration and mode remain unchanged; no enablement prerequisite. Close active granted sessions on expiry/revoke/completion. Native package-manager verification and current product artifact trust remain; no new package verification engine. HTTPS CONNECT cannot enforce package-level purpose, so scope is repository FQDN/port plus short-lived authorization. Do not forward customer proxy credentials to upstream repositories or expose them in generated commands, URLs, logs, support bundles or config exports. Store credentials only in the Agent's protected local secret storage; use safe local input for first download authentication. No global OS proxy mutation or silent direct fallback. Existing unauthenticated Stage-0 risk is not waived; do not send grant secrets over an unauthenticated management channel. See Zero-Touch contract and roadmap IE/AP. Source implementation is integrated; installed qualification remains open.

## 12. Object context validation

Objects are neutral but context validation is mandatory.

An Object Group assignment fails as a whole if any member is invalid in the selected policy field.

Silently ignoring invalid members is prohibited.

Nested Object Group cycles are prohibited.

## 13. Policy-impact analysis

Security changes are not limited to Rule edits.

Impact analysis covers:

```text
Network/Service/Permission Object value changes
Group membership
Rule content/enablement
Policy Mode / Enforcement changes
Remote Service destination/Service Object changes
Managed Host address membership changes
AI target/permission/path/exec constraints
```

At minimum calculate access broadened/narrowed, affected active rules, shadowing changes, and effective-action changes.

Interactive broadening defaults to No.

## 14. Secrets

The SQLite control plane does not require raw secret material to live in tables.

Root-owned secret storage may contain:

```text
CA private key
TLS private key
FRP/upstream raw transport token
bootstrap/enrollment verifier/hash and lifecycle metadata
MCP/OAuth client or signing secret where required
```

The DB may store references, hashes, IDs, status, and rotation metadata.

Secrets must not appear in:

```text
normal show output
help
Tab completion
audit records
public metadata
support bundles without deliberate protected handling
logs
ConfigurationBundle export/input generated for review
AI-generated configuration blocks
```

For the eight-character entry target, issuance grants a sensitive, expiring bearer capability for one automatic first-claim registration. Keep the separate high-entropy single-use enrollment credential out of the entry file, release it only after signed key binding and challenge proof, and require signed enrollment. Anyone who obtains or guesses the locator can attempt first claim; key possession does not independently authenticate the intended Agent. Preserve expiry, rate limiting, atomic binding, revocation, retry identity and existing-key protection. This owner-selected tradeoff is not independent identity authentication or a security qualification PASS. The first download verifies the Server certificate, or its public key given in the command, and the SHA-256 of the script before it runs. See `ZERO_TOUCH_REGRESSION_CONTROL.md`; retain downstream trust, artifact and enrollment controls.

An Enrollment Code is a one-time authorization credential. Once consumed, it must fail fresh-install/re-enrollment preflight and cannot be used again after uninstall/reinstall. The only exception is crash/lost-response recovery for the **same enrollment transaction**: current clients persist a random 128-bit `operation_id` in protected pending-enrollment state before `/enroll`; the Server binds the successful Enrollment record to that operation ID and permits replay only when the same operation ID, management identity, and service set are presented. A new operation ID is a new transaction and requires a new Enrollment Code. Legacy pending transactions without an operation ID retain only the older same-key/same-services replay compatibility path.

ConfigurationBundle is never a secret-distribution channel. Applying a bundle that attempts to embed a raw enrollment ticket, install credential, private key, OAuth/static bearer secret, or equivalent protected value fails validation before mutation.

## 15. PKI and management identity

Remote transport authentication and Data Relay Link management identity remain separate trust concepts.

Management paths use authenticated encrypted transport and persistent endpoint identity. Existing secure enrollment/CA fingerprint principles are retained unless superseded by a stronger explicit design.

Agent↔Server management operations (`/v1/catalog`, `/v1/remote-services`) reuse the enrolled Agent ECDSA P-256 management identity, with timestamp, nonce, operation binding, and replay protection. TLS certificate verification is enabled by default using the enrollment allocator CA. `DRLINK_MGMT_INSECURE` is an explicit lab/test-only override and is never applied automatically when validation fails.

Do not reuse an upstream FRP token as a general management or MCP credential.

## 16. MCP Bridge trust boundary

The public MCP listener is the [Rust Native Universal MCP Bridge & Server](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30) for ChatGPT Web, Claude Web, Claude Code and Codex. Use one authorization/state authority; no direct alternate DB writer, duplicate policy engine, trusted client-name shortcut, automatic consent or permission widening. Native loopback flexibility is restricted to port changes for an otherwise matching callback at authorization; bind token exchange to the actual authorized URI. Validate issuer/resource, PKCE, client metadata and SSRF defenses. Existing grants, revocation and audit remain authoritative. The listener is integrated in the source; that alone does not establish installed runtime compliance.

MCP is included in the v2.4.0 target.

Stable v2.4.0 qualification is blocked until real ChatGPT owner/UI user authentication is proven end to end through the public MCP endpoint on a plan/surface that officially supports full MCP at evidence-capture time: OAuth Authorization Code/consent must complete, expected tools must be discovered, one policy-allowed operation must succeed, and one intentionally out-of-scope operation must be denied. Machine-side OAuth/MCP protocol conformance is required evidence but does not clear this real-user authentication gate by itself.

Remote MCP calls terminate at a Data Relay Link server-side bridge. Internal endpoints do not expose independent MCP servers by default.

```text
MCP host
→ authenticated HTTPS https://<MCP hostname>/mcp   (a name of its own, not the management address)
→ loopback MCP Bridge 127.0.0.1:6103
→ AI Identity (OAuth-bound or supported authenticated credential)
→ AI Access authorization
→ complete rule grant (native Server also checks local account eligibility)
→ native Server executor or authenticated Agent control path
→ target OS boundary
```

The bridge does not bypass Managed Host/Agent identity, AI Access policy, or target OS permissions. Authorized operations are dispatched through a dedicated authenticated Data Relay Link Agent management/RPC path; Remote Services and exposed SSH are not prerequisites for MCP operation.

## 17. MCP protocol baseline

Implementation must use the then-current official MCP specification and supported SDK behavior.

At the September 2026 architecture freeze, the modern remote direction is HTTP-native Streamable HTTP with the `2026-07-28` protocol revision available. Legacy SSE-first transport is not the new design target.

Exact authorization/transport mechanics are re-verified immediately before implementation and Real E2E.

## 18. AI Identity authentication

Every privileged MCP operation has an authenticated AI Identity.

Requirements:

```text
strong binding to credential/subject
revocation
rotation
no anonymous privileged tool call
server-side authorization every invocation
least privilege
rate/resource controls
audit attribution
```

Do not assume that a network source IP is sufficient AI identity.

## 19. AI capability authorization

Capabilities are explicit grants.

Initial required surface includes:

```text
exec
read_file
write_file
upload_file
download_file
```

Unknown or ungranted tools are denied.

Each tool invocation is authorized using the current AI Access policy; native Server operations additionally check selected account and Server-local eligibility as specified in [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract). No capability/account/path union across rules. Native Server root requires explicit local and AI-rule approval. A Managed Host runs commands only as an account that its owner approved there with `system execution configure` and that the rule names (or the host default). Root can alter the target, including DRLink itself; do not claim isolation from approved root. Authentication remains mandatory but never grants capability access by itself. AI Access is WHITELIST-only: no policy, disabled enforcement, unsupported mode, or no matching enabled Rule is DENY.

## 20. Read-only AI semantics

`exec` is powerful enough to mutate files/system state through the shell.

Therefore:

```text
true read-only role => exec=false
```

If `exec=true`, the effective security boundary also includes:

```text
target OS user
filesystem permissions
sudo policy
shell/environment restrictions
timeout/process controls
optional sandbox/isolation if implemented
```

Do not market a role as read-only merely because direct `write_file` is denied. For native Server operations the AI may select only an explicitly approved account; omission uses the unique authorized default. On a Managed Host the same holds for the accounts approved on that host. No implicit root or automatic retry with elevated privileges. Existing OS-level sudo rights are part of real account authority, and direct-file/cwd scopes do not sandbox a general shell.

## 21. AI path scopes

Direct file operations enforce configured path scopes after safe canonical path resolution.

Implementation must defend against traversal/symlink/path-normalization bypasses appropriate to the supported OS.

A path that cannot be proven inside the allowed scope is denied.

## 22. AI upload/download

Transfers enforce:

```text
principal authorization
target authorization
capability authorization
path scope
size/resource limits
safe temporary-file handling
atomic destination semantics where appropriate
audit metadata
```

Do not persist file contents in the audit database.

## 23. AI exec

`exec` enforcement includes:

```text
principal + target authorization
explicit exec capability
timeout
bounded output handling
process lifecycle management
safe environment construction
OS-account privilege boundary
audit attribution
```

Command allowlists/denylists may be added, but must not be represented as a complete sandbox when the OS account remains broadly privileged.

## 24. AI audit

Record bounded metadata:

```text
timestamp
principal
target endpoint
tool
matched rule
result
duration
revision
```

For exec, store a sanitized command summary/fingerprint and exit code as appropriate; avoid unrestricted sensitive output.

For file operations, store path, byte count/direction, result, and rule attribution; not file content.

## 25. Policy timing for AI

> **Policy changes apply immediately to new operations.**

A new MCP tool call sees current policy.

A previously authorized operation is not terminated solely by an unrelated policy edit. For tracked native Server jobs, loss of the effective grant or account eligibility requires cancellation and denies subsequent input/poll/stop access under the current native execution contract (see [SERVER_NATIVE_MCP.md](SERVER_NATIVE_MCP.md)); explicit cancellation and the existing Managed Host lifecycle remain distinct. Never reuse a stale authorization decision for a new invocation.

## 26. Audit integrity

Configuration audit and AI activity are durable metadata in the control plane.

Audit writes must not be able to convert a denied operation into an allowed operation if audit persistence fails; fail behavior should preserve security and report loss of audit guarantees clearly.

## 27. Backup security

A live WAL DB is backed up with SQLite Online Backup or equivalent.

Backup archives may contain security-sensitive control state and trust material. They require restrictive ownership/permissions and validation before restore.

Restore performs schema, integrity, foreign-key, ownership/mode, and runtime-generation validation.

## 28. Database migration security

Upgrade sequence:

```text
consistent pre-upgrade backup
→ compatibility check
→ BEGIN IMMEDIATE
→ migrations
→ foreign_key_check
→ integrity validation
→ migration ledger update
→ COMMIT
→ policy compile
→ runtime activate
→ generation verify
```

Old binaries facing unsupported newer schema fail closed.

## 29. Support bundle

Support bundles must redact or omit:

```text
raw secrets
private keys
bootstrap tickets
MCP/OAuth tokens
sensitive command/file payloads
private customer data not required for diagnosis
```

They may include bounded schema/version/revision/generation metadata and safe health evidence.

## 30. Public endpoint separation

Preserve the product contract:

```text
public_ip / public_host
  control/allocator identity

public_hostname
  optional published-service alias

bootstrap_hostname
  bootstrap entrypoint
```

Do not silently mix these identities during installer/config generation.

## 31. External infrastructure boundary

Data Relay Link does not silently modify cloud security groups, external firewalls, NAT/DNAT, DNS, SSH accounts, or application TLS certificates.

Incorrect external infrastructure is classified as an environment/configuration issue rather than bypassed by weakening product security.

## 32. Fail-closed examples

The following must deny or stop affected enforcement safely:

```text
corrupt DB
unsupported DB schema
missing required durable reference
Object Group cycle
context-invalid group assignment
unsafe DNS answer
runtime generation cannot be verified
MCP auth failure
unknown AI Identity
unknown capability
path-scope violation
malformed tool request
```

No fallback to legacy JSON authority is permitted in the stable target.

## 33. Release security gates

v2.4.0 stable requires evidence for:

```text
SQLITE_INTEGRITY=PASS
DB_CORRUPTION_FAIL_CLOSED=PASS
REFERENCE_INTEGRITY=PASS
OPTIMISTIC_CONCURRENCY=PASS
POLICY_IMPACT_ANALYSIS=PASS
RUNTIME_GENERATION_CONSISTENCY=PASS
BACKUP_RESTORE=PASS
REMOTE_ACCESS_SECURITY_REGRESSION=PASS
INTERNET_ACCESS_SECURITY_REGRESSION=PASS
MCP_AUTH=PASS
MCP_CAPABILITY_ENFORCEMENT=PASS
MCP_FILE_SCOPE=PASS
MCP_AUDIT=PASS
MCP_REAL_E2E=PASS
CONFIGURATION_BUNDLE_SECRET_EXCLUSION=PASS
CONFIGURATION_REDACTED_EXPORT=PASS
CONFIGURATION_ATOMICITY=PASS
CONFIGURATION_REVISION_CONFLICT=PASS
ZERO_TOUCH_MAX_10_PER_REQUEST=PASS
ZERO_TOUCH_MAX_10_ACTIVE_UNUSED=PASS
ZERO_TOUCH_SINGLE_USE=PASS
ZERO_TOUCH_DOUBLE_USE_ATOMIC_DENY=PASS
ZERO_TOUCH_RAW_SECRET_NOT_STORED=PASS
SECRET_SCAN=PASS
PUBLIC_METADATA_SCAN=PASS
```

For the v2.4 stable target, Zero-Touch enrollment credentials are unique and single-use, separate from the eight-character Bootstrap filename and never included in the public entry file. Server-side persistent state stores a verifier/hash plus lifecycle metadata rather than a redisplayable raw ticket. Post-success reuse is classified as `BOOTSTRAP_TICKET_USED`, and concurrent double-use must have exactly one successful consumer.

Manual Enrollment Codes are likewise not reusable as fresh-install credentials after a successful enrollment. Current clients bind crash-safe enrollment recovery to the original per-install operation plus the established management identity and service set; a new install/reinstall operation must use a newly issued Enrollment Code. The local pending-enrollment record may replay only the original request after a lost response or interruption, preserving idempotent recovery without reopening a consumed Code as authorization.

### Explicit dynamic Managed Host scope

An AI Access Rule with destination managed-hosts:trusted matches only a current active managed endpoint linked to a trusted enrolled Agent. The rule includes future trusted Agent enrollments only when the operator explicitly selects this destination; no automatic authorization follows OAuth. Native server:self, unknown endpoints, unrelated Network Objects and untrusted or inactive hosts are excluded. All rule permission, path, Identity and target OS boundaries still apply. Existing named groups remain separate.

Managed Host Group AI Access uses the current authoritative server inventory and a stable group ID, not a Network Group or a mutable name. Only active trusted managed endpoints whose client IDs are current members qualify. Group membership changes change the applicable access; review group membership as a security operation. Missing/corrupt inventory, deleted group, and revoked or removed hosts fail closed for the group rule. Recreating a group with the same name does not restore a prior rule. ConfigurationBundle exports the immutable group selector; the group must exist at import. Existing identity, permission, path and target OS checks still apply.

## UEI threat model (target; qualification pending)

Separate authenticated AI identity, approved execution account and Agent management identity. A complete AI Access rule and current host-local eligibility are jointly necessary; fail closed on missing/default ambiguity, replay, account replacement/group drift, revocation, local expiry and incompatible peers. Protect management keys/state from ordinary account processes, sanitize environment and inherited descriptors, revalidate the exact account before every operation and native launch. Contain tracked descendants across disconnect/restart using verified native OS facilities; process-group-only cleanup is not proof for detached children. An explicitly approved administrator or OS-granted escalation can control the host and Link itself: no claim of isolation from OS administrators. Direct-file restrictions do not constrain general shell. Preserve deny on incompatible restore/downgrade; do not widen old root grants. [Architecture](CONTROL_PLANE_ARCHITECTURE.md#unified-execution-identity-uei-target) is a design candidate, not a qualified security boundary.

UEI selects the existing privileged management owner with an account-scoped native launch boundary, not a new cross-UID privileged RPC service. Existing same-UID IPC remains private. Protect owner-owned job and terminal receipt state from selected account code; fail closed on lost authority or unsupported lifecycle. Linux process-group-only termination is insufficient for detached children; the selected target is native nondelegated cgroup containment plus local grant expiry and owner failure watchdog. These primitives were tested in isolated native fixtures, not the installed UEI implementation. POSIX identity continuity is limited by observable OS/provider evidence; uncertain identity requires reapproval. Actual OS administrators can control Link; no guarantee against OS-authorized escalation.

## Accounts of the Server and Agent services

A program that reads what the network sends does not run as root:

| Program | Account | May read | May write |
|---|---|---|---|
| FRPS (`drlink-server`) | `drlink-frps` | its own copy of `frps.toml` and token | nothing |
| Access plugin (`drlink-access`) | `drlink-access` | configuration, Control DB | its connection log |
| Internet gateways | `drlink-egress` | configuration, Control DB | its connection log |
| MCP server (network part) | `drlink-mcp-net` | the local control socket | nothing |
| nginx workers with web publishing | `drlink-frontend` | nothing | its sockets |
| `drlink-relay`, `drlink-web-authority`, `drlink-web-lane@ID` | one each | see [Web publishing](CONTROL_PLANE_ARCHITECTURE.md#web-publishing-by-hostname) | the relay its connection log |
| Agent frpc, `drlink-web-client` | `drlink-frpc`, `drlink-web`; on macOS the web connection is `_drlinkweb`, on Windows LOCAL SERVICE | their own configuration | nothing |

Group `drlink-state` gives read access to the configuration and the Control DB. Nothing is writable through it. Group `drlink-run` lets the services without root read the installed program files; other accounts have no access to that directory.

These keep the root identity, because their work needs it: the allocator (it shares the Control DB with root's own
commands; its capabilities are limited to file ownership and access), the web manager, the MCP control authority and
the Agent workers that run approved commands as the approved accounts. None of them except the allocator accepts a
network connection. With the single-443 frontend the allocator listens on `127.0.0.1` and is reached through nginx only;
in Direct mode it listens on the public management ports itself (443 and 6099 by default) and ends TLS there.

Systemd before 232 (Amazon Linux 2) has no file system protection for services. The accounts above apply there too;
the capability to bind TCP/443 is then given to the FRPS program file.

### DNS provider token

The token for the automatic wildcard certificate can write DNS records, so it deserves its own limits:

- Make a token for this one zone, with **Zone > Zone > Read** and **Zone > DNS > Edit** only. The product says so when a
  token can see more than one zone. Do not use a global API key.
- It is entered without echo or through standard input, stored in a file that only root can read, and never shown again.
- The product writes TXT records whose names begin with `_acme-challenge` and removes only records that it made. When
  the challenge name is an alias of another name, or is delegated to other name servers, it stops with that reason.
- To replace a token, run `system certificate remote-service wildcard set cloudflare` again. To withdraw it, run
  `wildcard remove` and delete the token at Cloudflare. Withdrawing it at Cloudflare alone keeps the present
  certificate in use; the next renewal fails and `wildcard status` says why.
