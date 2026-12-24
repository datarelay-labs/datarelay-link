# Data Relay Link — Security Architecture

> **Document role:** Canonical security invariants and trust boundaries
> **Status:** v3.0.0 target architecture; implementation qualification pending
> **Public SSOT:** `PRODUCT_MASTER.md` + `DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md`

`Data Relay Link` **3.0.0**
Pinned FRP version: **0.71.0**

## 1. Security principle

Data Relay Link fails closed on invalid, ambiguous, or unsafe state; policy behavior follows the v2.4 BLACKLIST / WHITELIST model.

With no policy configured, effective access is ALLOW. BLACKLIST denies matching enabled Rules and otherwise allows; WHITELIST allows matching enabled Rules and otherwise denies. AI authentication remains mandatory regardless of AI Access policy enforcement.

The product has three policy planes:

```text
Remote Access     outside → inside
Internet Access   inside → outside
AI Access         authenticated AI Identity → approved target permissions
```

Each plane has separate semantics but shares durable identity, revisions, audit, and SQLite transaction infrastructure.

## 2. Authoritative state

The 3.0.0 authoritative control-plane state remains:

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
Of the service accounts, only `drlink-egress` may read the database, and only read it: the
gateway decides each connection from it. `drlink-console` cannot read it and asks the Console
Core over its socket.

An unsupported newer schema, failed integrity check, or corruption that prevents safe interpretation fails closed.

A full integrity check reads the whole file, so it is not part of each request. A service
checks the database when it starts, when the file is replaced, and once an hour in the
background. A command relies on a check of the last 24 hours. Diagnostics, backup and restore
always check in full. After a failed check nothing is allowed until a check passes.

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
Enforcement ENABLED | DISABLED
Rules       enabled / disabled
```

BLACKLIST: matching enabled Rule → DENY; no match → ALLOW.
WHITELIST: matching enabled Rule → ALLOW; no match → DENY.
No Policy / No Rules → effective ALLOW.
Rules are not ordered and do not carry per-rule ALLOW/DENY actions.
Disabling enforcement preserves Mode/Rules but makes policy effective ALLOW ALL.

Policy changes apply immediately to new connections. Established connections are not implicitly terminated by a policy edit.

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

Internet Access does not turn Managed Host enrollment identity into a proxy authentication credential. A Managed Host used as an Internet Access source remains an address-backed selector: the observed proxy peer IP must match an eligible active address reported for that Managed Host. If a BLACKLIST rule otherwise matches destination/service but that source identity cannot be proven, the request is denied fail-closed rather than treated as unmatched/ALLOW. This preserves the separate durable Managed Host identity model while refusing to invent per-host identity across NAT.

### 11.1 Proxy User credentials (3.0)

```text
credentials accepted only on the TLS proxy port
valid user AND source AND destination AND service
no DNS, connect or upstream I/O before sign-in succeeds
missing, corrupt or empty identity state denies
salted slow verifier; no cleartext at rest, in export, logs or audit
bounded verification, failure limits per source+name and per source
separate TLS key; the gateway account cannot read the project CA key
```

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

For v2.4 stable Zero-Touch, raw ticket/install URL material is returned only at issuance time. The server stores the verifier/hash required for validation, plus non-secret lifecycle metadata; it does not retain a redisplayable raw ticket.

An Enrollment Code is a one-time authorization credential. Once consumed, it must fail fresh-install/re-enrollment preflight and cannot be used again after uninstall/reinstall. The only exception is crash/lost-response recovery for the **same enrollment transaction**: current clients persist a random 128-bit `operation_id` in protected pending-enrollment state before `/enroll`; the Server binds the successful Enrollment record to that operation ID and permits replay only when the same operation ID, management identity, and service set are presented. A new operation ID is a new transaction and requires a new Enrollment Code. Legacy pending transactions without an operation ID retain only the older same-key/same-services replay compatibility path.

ConfigurationBundle and AI-assisted configuration are never secret-distribution channels. Applying a bundle that attempts to embed a raw enrollment ticket, install credential, private key, OAuth/static bearer secret, or equivalent protected value fails validation before mutation.

## 15. PKI and management identity

Remote transport authentication and Data Relay Link management identity remain separate trust concepts.

Management paths use authenticated encrypted transport and persistent endpoint identity. Existing secure enrollment/CA fingerprint principles are retained unless superseded by a stronger explicit design.

Agent↔Server management operations (`/v1/catalog`, `/v1/remote-services`) reuse the enrolled Agent ECDSA P-256 management identity, with timestamp, nonce, operation binding, and replay protection. TLS certificate verification is enabled by default using the enrollment allocator CA. `DRLINK_MGMT_INSECURE` is an explicit lab/test-only override and is never applied automatically when validation fails.

Do not reuse an upstream FRP token as a general management or MCP credential.

## 16. MCP Bridge trust boundary

MCP is included in the v2.4.0 target.

Stable v2.4.0 qualification is blocked until real ChatGPT Plus owner/UI user authentication is proven end to end through the public MCP endpoint: OAuth Authorization Code/consent must complete, expected tools must be discovered, one policy-allowed operation must succeed, and one intentionally out-of-scope operation must be denied. Machine-side OAuth/MCP protocol conformance is required evidence but does not clear this real-user authentication gate by itself.

Remote MCP calls terminate at a Data Relay Link server-side bridge. Internal endpoints do not expose independent MCP servers by default.

```text
MCP host
→ authenticated HTTPS https://<control-host>/mcp
→ loopback MCP Bridge 127.0.0.1:6103
→ AI Identity (OAuth-bound or supported authenticated credential)
→ AI Access authorization
→ managed client control path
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

### 18.1 MCP accounts and connections (3.0)

```text
a shared MCP client registration never selects an identity
an Admin names the identity for every new sign-in
client-supplied names, e-mail addresses and subjects are not identity
one sign-in = one connection = its own access and refresh tokens
refresh rotation and revocation stay inside the connection
identity disabled, expired or revoked, or connection closed → next request denied
MCP accounts are denied unless an AI Access WHITELIST rule names them
tokens and codes are stored as hashes and never listed, logged or exported
```

The MCP Bridge serves all identities from one process and one database connection.
Every use of that connection takes one lock, so concurrent requests cannot see each
other's rows.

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

Each tool invocation is authorized using the current AI Access policy. Authentication remains mandatory; policy evaluation follows BLACKLIST / WHITELIST Mode and Enforcement semantics with no rule ordering and no per-rule ALLOW/DENY action.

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

Do not market a role as read-only merely because direct `write_file` is denied. Execution identity and privilege elevation should be explicit constraints; granting `exec` alone never implies permission to elevate privileges.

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

A command already running is not implicitly killed by a later policy edit unless the operator invokes an explicit cancellation mechanism.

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

3.0.0 stable inherits the v2.4 security baseline and requires evidence for:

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

MANAGEMENT_SURFACE_CONTRACT=PASS
MCP_CORE_SEMANTIC_PARITY=PASS
PLUGIN_WEB_API_DEPENDENCY=NO
TARGET_OS_PERMISSION_IMPLIES_MANAGEMENT_PERMISSION=NO
WEB_AUTH_RBAC=PASS
WEB_LOCAL_MFA=PASS
WEB_LOCAL_RECOVERY=PASS
WEB_SESSION_TIMEOUT_REVOCATION=PASS
WEB_SSO_IDP_DEPENDENCY=NO
WEB_FAILURE_ISOLATION=PASS
AUDIT_CONTROL_TXN_ATOMICITY=PASS
AUDIT_ACCESS_DURABLE_ENQUEUE=PASS
AUDIT_INGEST_DEDUP_CHECKPOINT=PASS
AUDIT_SPOOL_BACKPRESSURE=PASS
AUDIT_PENDING_SPOOL_BACKUP_RESTORE=PASS
EGRESS_SQLITE_WRITE_ACCESS=NO
BACKUP_RESTORE_3_0=PASS
SECURITY_REVIEW=PASS
```

`SECURITY_REVIEW=PASS` is a release-review disposition, not a substitute for the individual
gates above. It may be recorded only after the exact candidate's deterministic security
regressions, artifact/provenance checks, and applicable real E2E gates have been reviewed
with no unresolved P0/P1 or user-blocking P2 finding.

For the 3.0 stable target, Zero-Touch bootstrap tickets remain unique single-use credentials whose raw value is displayed only at issuance. Server-side persistent state stores a verifier/hash plus lifecycle metadata rather than a redisplayable raw ticket. Post-success reuse is classified as `BOOTSTRAP_TICKET_USED`, and concurrent double-use must have exactly one successful consumer.

Manual Enrollment Codes are likewise not reusable as fresh-install credentials after a successful enrollment. Current clients bind crash-safe enrollment recovery to the original per-install operation plus the established management identity and service set; a new install/reinstall operation must use a newly issued Enrollment Code. The local pending-enrollment record may replay only the original request after a lost response or interruption, preserving idempotent recovery without reopening a consumed Code as authorization.
