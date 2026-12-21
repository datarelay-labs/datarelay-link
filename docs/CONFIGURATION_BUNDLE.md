# Data Relay Link v2.4.0 — ConfigurationBundle

> **Document role:** Canonical operator/developer reference for ConfigurationBundle ingestion
> **Status:** v2.4 active
> **Authority:** `PRODUCT_MASTER.md` and `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md` define public behavior. This document must not redefine those semantics.
> **Implementation:** `lib/drlink_v24_bundle.py`

## 1. Purpose

ConfigurationBundle is the multi-resource configuration input for Data Relay Link.

Use it when several dependent resources must be validated and applied together.

```text
one independent resource
→ canonical public drlink command

multiple dependent resources
→ ConfigurationBundle
→ test / diff / apply
```

ConfigurationBundle is not a second configuration database or policy engine. It converges on the same Data Relay Link control-plane semantics as the guided CLI.

## 2. Canonical document shape

The canonical v2.4 schema starts with:

```yaml
configurationBundle:
  context: server
```

or:

```yaml
configurationBundle:
  context: agent
```

Only the canonical top-level `configurationBundle` mapping is accepted. Unsupported schemas fail before planning; no partial mutation.

## 3. Canonical CLI surface

From the `drlink>` prompt:

```text
test configuration <FILE|->
system diff configuration <FILE|->
system apply configuration <FILE|->
system export configuration <FILE>
```

From a shell, prefix the same command with `drlink` or `sudo drlink` as appropriate.

There is no top-level public `apply` command.

Each of `test`, `diff`, and `apply` independently parses and validates the supplied document. A previous successful test or diff is never an authorization token for a later apply.

## 4. Server ConfigurationBundle

A Server bundle may contain any subset of these canonical sections:

```text
networkObjects
networkGroups
serviceObjects
serviceGroups
permissionObjects
permissionGroups
remoteAccess
internetAccess
aiAccess
```

Example:

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: office-admin
      type: ip
      value: 203.0.113.10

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
        source: office-admin
        destination: github
        service: https
        enabled: true
```

Managed Hosts and verified AI Identities may be referenced by public name where the selected policy field permits them. They are not created merely by declaring a name in a Server ConfigurationBundle.

Enrollment and AI authentication remain lifecycle workflows.

## 5. Agent ConfigurationBundle

An Agent bundle manages Remote Services owned by the current Agent Host.

Canonical section:

```text
remoteServices
```

Example:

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
      publicHostname: db.example.net
```

The current Agent Host is the implicit owner. When destination is not `this-host`, the current Agent Host acts as the Relay Host.

A Server bundle cannot contain `remoteServices`.

An Agent bundle cannot contain Server-owned Object, Group, Permission, or Access Policy sections.

Context mismatch is rejected before authoritative mutation.

## 6. Resource semantics

General rules:

```text
resource omitted
→ UNCHANGED

field omitted on an existing resource
→ UNCHANGED

state omitted
→ present/create-or-update semantics

state: absent
→ explicit deletion/reset request

same desired state
→ NO CHANGE
```

A ConfigurationBundle is a patch/desired-change document. It does not take ownership of every Data Relay Link resource.

Repeated YAML mapping keys are invalid and rejected before planning changes.
This includes repeated context, resource sections, and nested fields such as
value or port. They must not silently overwrite earlier values. Normal
YAML merge aliases with explicit field overrides remain supported.
Duplicate-key errors report a line number without echoing supplied values.


A resource with `state: absent` cannot also describe desired present-state fields.

For Agent Remote Services, an optional `publication: fqdn` or `publication: port`
identifies the kind to remove; it does not request a migration. For example,
`name: portal`, `state: absent`, and `publication: fqdn` cancel only the exact
reviewed pending hostname, never a Port publication with the same name. FQDN
absence requires a fresh authenticated catalog, including when it is already
absent. Generated Linux Agent rollback Bundles pin the original kind of each
extra service they remove. Historical Bundles without the mode are still valid.

Rollback pins the local revision from the same database snapshot as the
configuration it compares. If that revision changes during review, start the
rollback review again; nothing is applied and the CLI does not report a no-op
from the stale review. A normal export may include last-observed FQDNs when the
Server is offline, but rollback with known pending FQDNs requires the live
authenticated catalog.
When the Server advertises pending-FQDN support, rollback also compares the
Agent's complete signed pending-FQDN inventory across review and apply, even
if the first inventory was empty. A concurrent Server-side addition, withdrawal
or edit outside the rollback batch requires a fresh review. When a late
conflict follows an acknowledged write, existing compensation restores only
the rollback's own verified effects; it does not remove the concurrent edit.
Port writes in the same protected rollback require the existing signed Port
review and an acknowledged prior binding for exact compensation.





Invalid example:

```yaml
configurationBundle:
  context: server

  networkObjects:
    - name: old-network
      state: absent
      type: cidr
      value: 10.0.0.0/8
```

This fails validation and applies no change.

### 6.1 Input types, null and size bounds

A malformed Bundle is refused whole with the canonical `No changes were applied.` error. Nothing is coerced or partially read.

- List sections (`networkObjects`, `networkGroups`, `serviceObjects`, `serviceGroups`, `permissionObjects`, `permissionGroups`, `remoteServices`) must be lists of mappings. Access sections (`remoteAccess`, `internetAccess`, `aiAccess`) must be mappings. A boolean, number or text value is rejected.
- `null` or an omitted section means "not declared" and leaves that part of the configuration unchanged. Only `state: absent` removes a resource or resets a policy.
- Access `mode: null` and `enforcement: null` mean "not declared", never a value. `expires: null` and `paths: null` keep their documented meaning (clear the expiry, clear the path scopes); the plan reports them as a security impact.
- `state` accepts only `present` or `absent`, case-insensitive. Any other value is rejected.
- A service `port` is an integer from 1 to 65535. A quoted decimal integer is accepted. Booleans, floats and other text are rejected instead of being truncated.
- Field names must be text.
- Input is limited to 1 MiB (file, standard input and parser) and to a bounded nesting depth.

## 7. Exact-list fields

When these list fields are supplied, they represent the exact desired list for that resource:

```text
Network Group.members
Service Group.members
Permission Group.members
Permission Object.permissions
AI Access Rule.paths
```

Example:

```yaml
configurationBundle:
  context: server

  networkGroups:
    - name: approved-admins
      members:
        - office-admin
        - vpn-admin

  aiAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: allow-read
        source: automation-ai
        destination: ubuntu-prod
        permission: read-only
        paths:
          - /var/lib/vendor/**
        enabled: true
```

The target account binding defined in [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract) must round-trip with the rule in CLI and ConfigurationBundle. Canonical YAML field for server:self account-bearing permissions (implemented storage and round-trip; target executor qualification remains required): `execution: {default: aella, accounts: [aella, ubuntu, root]}`. Root is explicit in the account list and independently locally approved; importing a Bundle never silently grants local root eligibility. Omitted `execution` on an existing rule preserves the existing binding; invalid or ambiguous defaults fail closed. This field is implemented in the candidate schema and CLI round-trip. It is not proof that the target executor can use the account. Read-only has no selectable shell account. Historical Server-self-only schema is not the UEI target. UEI requires one versioned rule representation for qualified Managed Hosts and Server-self, including a host-default reference and optional explicit account restrictions. Bundle test/diff/apply/export must distinguish stored intent from host-local verified eligibility. Unsupported or restored old execution models fail closed; never auto-approve root/SYSTEM or import credentials. The Linux UEI development source implements the explicit and host-default forms in the existing schema and grammar; installed candidate qualification remains pending.

If `paths` is omitted on an existing AI Access rule, existing path scopes are preserved. An explicit empty `paths: []` clears scopes. Missing scopes remain fail-closed for file capabilities.

If `members` is omitted on an existing group, its membership remains unchanged.

## 8. Access Policy semantics

ConfigurationBundle uses the same Remote Access, Internet Access, and AI Access model as the canonical CLI.

```text
Mode:
  BLACKLIST
  WHITELIST

Enforcement:
  ENABLED
  DISABLED
```

There is no rule ordering and no per-rule ALLOW/DENY action.

For an unconfigured Remote Access or Internet Access policy, creation of the first rule requires `mode`. AI Access is WHITELIST-only and initializes atomically on the first reviewed rule; no user mode selection is required and disabled AI Access is DENY ALL.

For an already configured policy:

```text
mode omitted
→ existing mode retained

enforcement omitted
→ existing enforcement retained

rules omitted
→ existing rules retained

rule omitted from rules[]
→ existing rule retained

rule with state: absent
→ that rule is deleted
```

A conflicting mode is rejected.

Whole-policy reset is explicit:

```yaml
configurationBundle:
  context: server

  remoteAccess:
    state: absent
```

Equivalent reset semantics apply to `internetAccess` and `aiAccess`.

### 8.1 Optional Rule expiry

`expires` is an optional field of an access rule in `remoteAccess`, `internetAccess` and `aiAccess`
(WHITELIST allow Rules only). It takes the same values as the one-shot field: a duration such as `24h`, an
RFC3339 timestamp with an offset, or `never` (also `null`).

- Omitted: a new rule is permanent and an existing rule keeps its stored expiry (reported as `NO_CHANGE`).
- `never` / `null`: clears the expiry.
- An absolute value is stored in UTC and is exported back as a UTC absolute time, so export then import
  round-trips unchanged. A relative duration is resolved once when the apply commits and is never
  replayed. Import of an already-past absolute time is accepted so a backup or export can be restored;
  the rule then simply stays expired until it is extended.
- A rule that is not a WHITELIST allow Rule, or an unparseable value, is rejected before anything changes.

## 9. Reference and context validation

The whole document is parsed before mutation.

```text
parse complete document
→ validate schema and fields
→ resolve references
→ validate context-specific selectors
→ build Change Plan
→ calculate diff and security impact
```

Declaration order does not control dependency resolution.

A rule may reference an Object created elsewhere in the same bundle.

A missing reference, duplicate public selector, invalid group member, unsupported transport, or wrong CLI context rejects the complete change set.

Agent Test and Diff validate against the current local synchronized catalog and
desired state using the same dependency checks as Apply. They never contact the
Server or activate runtime state. Server availability, current allocations and
concurrent changes are checked again during Apply; VALID does not promise that
those external conditions will remain unchanged.

Signed management replay storage is bounded per Agent. Its protected-window
budget covers both default 100-endpoint pools, eight management requests per
endpoint including inverse-state compensation, background AI polling every two
seconds, lifecycle polling every five seconds, and 64 additional requests.
Existing unexpired nonces remain replay-blocking; signature checks, clock skew
and expiry do not change. Exhaustion beyond that finite budget still rejects
new requests. This capacity correction changes no stored nonce format and
requires no identity reset or migration.

## 10. Internet Access selector rules

Internet Access source may use:

```text
IP
CIDR
FQDN
Managed Host
Network Group containing valid source members
```

Internet Access destination may use:

```text
IP
CIDR
FQDN
Network Group containing only valid destination Network Objects
```

Managed Host is not a valid Internet Access destination, directly or through a destination Network Group.

Internet Access v2.4 is TCP/HTTP/HTTPS-oriented. Unsupported UDP selections fail validation.

## 11. Remote Service rules

Agent `remoteServices` use exactly one Service Object.

An optional `publicHostname` is a canonical fully qualified DNS name. It must
be unique among active Server Remote Services; DNS and the backend TLS
certificate are operator-managed. The Server allocated port remains in use.
Omitting the field preserves an existing assignment; set it to `null` to clear
it (an empty string is the legacy equivalent). Ordinary merge omission remains
a no-op. Exact Agent revision rollback materializes an unset alias from a
canonical historical snapshot as an explicit clear.

Supported:

```text
TCP
Fixed TCP
```

Rejected:

```text
UDP
Service Group
CIDR or multi-target Network Group destination
```

Fixed TCP defines the destination TCP port in the Service Object. The public endpoint port is allocated separately from the Fixed TCP endpoint pool.

An existing Remote Service cannot be edited in-place between normal TCP and Fixed TCP endpoint-pool classes.

**Development checkpoint:** optional Service Object `application: tcp|http|https` is implemented for ordinary TCP in Server Bundle validation, Change Plan, apply and export. Omitted metadata remains unchanged; old rows remain unclassified. Python and Windows Agent pending FQDN Bundle fields below are implemented in development source; integrated qualification remains open.

### HSI-5..9 Bundle reconciliation

Target fields, pending implementation and schema validation: optional Service Object application metadata (tcp/http/https, ordinary TCP only) and per-Remote-Service publication, hostname intent, public scheme, TLS mode, optional origin Host/TLS name/Server trust reference. The shared parser/Change Plan must enforce the same combinations/defaults as CLI Master §32.1; no parallel state store. Current Bundle version remains authoritative until schema reconciliation. Existing omitted fields preserve state; new confirmed web service defaults to FQDN, explicit port mode preserves old behavior. Preserve existing publicHostname omission and null-clear semantics; distinguish automatic allocation from explicit clear, export the assigned name and stable intent without reallocation on roundtrip. Old bundles and Agents must not silently broaden exposure or discard new intent. Publication domain and certificate material remain Server infrastructure; no private key/ACME secret in Bundle, and no cross-role atomicity promise. Test/diff is read-only and shows proposed endpoint vs actual reservation; Cancel/no-op causes no change. The field mapping below is the target contract. Python and Windows Agent pending FQDN source now supports explicit `publication: fqdn`, `application`, `hostnameIntent: auto|explicit`, `publicHostname`, `publicScheme`, and `tlsMode`. Existing port behavior is preserved. Pending origin overrides are implemented in Python and Windows source with originHost, originTlsName and originTrustRef. The Server validates newly selected named trust references at reservation; omitted values preserve intent, explicit null clears, and passthrough rejects overrides. Default-new-web and active ingress remain unimplemented; none of these additions is qualified by native execution yet. Windows native qualification remains open.

| Resource | CLI field | Bundle field | Value contract |
|---|---|---|---|
| Service Object | application | application | tcp/http/https; ordinary TCP only; omitted legacy metadata remains unspecified |
| Remote Service | application | application | tcp/http/https; explicit override, persisted effective intent |
| Remote Service | publication | publication | fqdn/port |
| Remote Service | hostname | hostnameIntent, publicHostname | auto/explicit/none plus assigned canonical FQDN; existing publicHostname-only form remains legacy alias edit |
| Remote Service | public-scheme | publicScheme | http/https, for FQDN web publications |
| Remote Service | tls | tlsMode | server/passthrough; no TLS mode for HTTP or legacy port-only semantics |
| Remote Service | origin-host | originHost | optional validated origin HTTP Host |
| Remote Service | origin-tls-name | originTlsName | optional verified origin TLS DNS name |
| Remote Service | origin-trust | originTrustRef | optional Server-owned trust reference, not certificate/key bytes |

Omitted fields preserve existing state on a merge; new services resolve defaults only after explicit or verified application intent. `hostnameIntent: auto` without a hostname requests allocation; with an assigned hostname in canonical export/restore, retain that exact reservation or fail on conflict. An explicit hostname must be a canonical FQDN; `hostnameIntent: none` or existing `publicHostname: null` clears the alias only where valid (not an active FQDN-only publication). Optional origin overrides clear with explicit null (CLI none). An explicit mode/scheme transition must materialize compatible dependent fields in a single reviewed Change Plan; never silently retain contradictory fields or expose a fallback endpoint. Reject unknown fields, conflicting intent, invalid enum/types, references to unapproved trust, and unsupported Agent schema before committing.

Pending FQDN development example (Python and Windows Agents):

```yaml
configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      destination: this-host
      service: https
      application: https
      hostnameIntent: auto
      publicScheme: https
      tlsMode: passthrough
      enabled: true
```

Test/diff reads the authenticated owner catalog without reserving a hostname or exposing a port. Apply rechecks the reviewed Server epoch and publication identity/generation; it rejects a changed review or unsupported Server. Export records the assigned canonical `publicHostname` together with its intent. The explicit export reads the live catalog when reachable; cached/revision snapshots represent last-observed reservations. Exact rollback restores desired intent and the assigned automatic hostname or fails on conflict; restoring a cancelled reservation creates a new publication identity. Acknowledged writes are compensated only under their reviewed post-write CAS; unknown outcomes or conflicts require recovery review, never an unverified success claim. Pending-only Bundle apply must not activate the Agent runtime. No cross-role atomicity or active HTTP/HTTPS route is claimed. Windows uses the same fields and explicit snapshot re-apply for restore; its existing Agent surface does not implement a local revision counter. In mixed Python and Windows Bundles, the signed catalog must advertise portPublicationEpochCAS and portPublicationSelectorCAS. Port writes are epoch/version/selector-fenced; acknowledged receipts are captured before local projection. Restoring a released port requires that exact port rather than an automatic substitute. Mixed Bundles cannot fall back to legacy offline port intent; unknown effects are not compensated as owned. Effective destination bindings are checked across pending FQDN, port and queued managed services in the Server transaction. A lost acknowledgment is not proof of ownership; compensation skips unknown effects and reports RECOVERY_REQUIRED. The compensation journal is scoped to the running apply operation, not a crash-recovery log. The negotiated pendingWebSelectorCAS contract binds Service Object identity, generation, port and application plus destination object identity/generation and resolved target to the reservation transaction. New CLI/Wizard/Bundle clients refuse a Server lacking that capability; legacy direct wire requests remain compatible. Compensation also checks the prior selector before restoring it. Existing pending FQDN Bundle replacements and cancellations additionally require pendingWebPriorSelectorCAS, preserving the original prior selector from Plan through the Server write transaction. A changed prior dependency cannot be silently adopted at Apply. Functional regression execution, native Windows acceptance and Catalog scaling measurement remain open.

Canonical Python and Windows Agent exports explicitly include `publication: port` for existing Port services, including application-classified TCP objects, and `publication: fqdn` for pending FQDN reservations. A reviewed Port plan preserves its explicit mode. Historical omitted-mode Port snapshots remain readable; the new export must not be reinterpreted by a future FQDN creation default. No implicit Port/FQDN migration is authorized by export or reapply.

The existing `publicHostname` field is now implemented in the Python and Windows Bundle paths, with explicit clear, omission preservation, export and affected rollback regressions. Windows persists the Server's canonical hostname, and its reconnect Catalog carries the authoritative hostname and generation. A new Unicode hostname requires live Server IDNA validation on Windows; offline Unicode intent is not silently rewritten. Existing ASCII hostname changes retain the offline publication CAS contract. Native Windows acceptance and the planned HSI-5..9 publication fields remain unqualified.

## 12. Agent operation while the Server is unavailable

Temporary Agent-to-Server disconnection does not automatically invalidate a locally valid Remote Service change when required synchronized metadata is available.

Existing Remote Service:

```text
edit locally
→ preserve existing endpoint reservation
→ DEGRADED while synchronization/runtime activation is unavailable
→ reconnect
→ synchronize
→ HEALTHY when runtime conditions recover
```

New Remote Service:

```text
valid local configuration
→ save
→ DEGRADED
→ Endpoint: Pending allocation
→ reconnect
→ allocate endpoint
→ activate
```

If a required dependency cannot be resolved from synchronized metadata, validation fails and no change is saved.

## 13. Test

`test configuration` is read-only.

It validates at least:

```text
YAML structure
configurationBundle.context
known section names
required fields
public-name validity
resource field validity
reference resolution
group membership
policy semantics
Server/Agent context
Remote Service transport/destination constraints
Internet Access selector constraints
explicit deletion/reference protection
```

Success does not mutate authoritative state.

## 14. Diff

`system diff configuration` is read-only.

It reports the current-state comparison using operations such as:

```text
CREATE
UPDATE
DELETE
NO CHANGE
```

It also reports security impact where applicable.

The diff is advisory evidence for that invocation only. Apply re-reads the current authoritative state.

## 15. Apply

`system apply configuration` performs the complete safety pipeline again:

```text
parse
→ validate
→ resolve
→ calculate Change Plan
→ recalculate current-state diff
→ calculate security impact
→ confirmation when required
→ authoritative transaction
→ runtime generation
→ activation
→ verification
```

Critical runtime activation or verification failure restores the previous authoritative/runtime state when rollback succeeds.

If rollback itself is incomplete, Data Relay Link must state that operator attention is required; it must not falsely say that no change occurred.

A valid-but-unreachable Remote Service is an operational `DEGRADED` state, not a configuration-transaction failure.

## 16. Concurrency

Apply evaluates the authoritative state that exists at execution time.

If state changed after an earlier test or diff, apply recalculates references, diff, and security impact.

The implementation must not blindly commit a stale previously displayed plan.

## 17. Idempotency

Applying the same desired state again produces:

```text
NO CHANGE
Configuration already matches the requested state.
```

A no-change reapply must not recreate resources, reallocate Remote Service/Fixed TCP endpoints, or restart runtime components unnecessarily.

## 18. Standard-input copy/paste

Use `-` for stdin:

```text
test configuration -
system diff configuration -
system apply configuration -
```

Interactive paste mode announces:

```text
Paste ConfigurationBundle YAML below.
Finish with a line containing only:
:end
```

`:end` is the CLI terminator and is not part of YAML.

Input intended for direct paste should contain raw YAML only.

Markdown fences or explanatory prose inside the pasted input must fail safely rather than causing partial application.

## 19. Export and secrets

Stored Access Rules imported from supported prior state may contain multiple source, destination, or Service selectors. Export preserves their union through ordinary Network Groups or Service Groups in the document. Generated `export-*-union-*` names avoid existing operator names; exporting does not create or change live resources. Importing the document preserves all selectors rather than keeping only the first.

`system export configuration <FILE>` emits the canonical schema for the current CLI context:

```text
Server CLI
→ context: server

Agent CLI
→ context: agent
```

Export contains desired configuration, not transient health/reachability state.

Export must not disclose:

```text
OAuth tokens
Bearer tokens
Enrollment/Zero-Touch raw tickets
private keys
credentials
other protected secret material
```

Omitted secret material leaves existing secrets unchanged when a configuration is re-applied.

A display placeholder such as `REDACTED` is never interpreted as a new secret.

### Planned Agent-local transport settings boundary

The IE/AP customer proxy is an Agent-local lifecycle/connection setting, not an Internet Access rule, remote service, or exported shared ConfigurationBundle resource. Do not serialize its credentials in export/diff/support bundle or AI inputs. Configuration apply/synchronize must preserve local proxy selection and existing identity/ports. Older state defaults to direct. No new bundle schema in minimum scope; see CLI Reference (planned).

## 20. Zero-Touch boundary

Zero-Touch enrollment is a lifecycle workflow, not a canonical ConfigurationBundle section in v2.4.

Use the Server CLI enrollment workflow:

```text
set enrollment zero-touch
set enrollment manual
set enrollment bulk
```

Enrollment ticket rules remain server-enforced:

```text
maximum per issuance request     10
maximum active unused tickets   10
default TTL                     1 hour
maximum TTL                     24 hours
use count                       1
raw enrollment credential       confidential; separate from entry filename
persistent credential           verifier/hash only
```

ConfigurationBundle must not be used as a channel for raw enrollment secrets.

## 21. Public interface boundary

ConfigurationBundle is a public input format, not a separate control plane.

For one resource, use a complete canonical one-shot command.

Example:

```text
set internet-access github-https mode whitelist source ubuntu-prod destination github service https enabled
```

For several dependent resources, use a ConfigurationBundle.

Use public names and canonical resource nouns. Do not use direct SQLite edits, internal helper commands, runtime JSON mutations, hidden IDs, or secret-bearing configuration.

## 22. Acceptance contract

ConfigurationBundle is conformant only when all of the following hold:

```text
CANONICAL_TOP_LEVEL=configurationBundle
CONTEXT_REQUIRED=server|agent
SERVER_AGENT_CONTEXT_SEPARATION=PASS
SERVER_SECTIONS_MATCH_CANONICAL_V2_4_MODEL=PASS
AGENT_REMOTE_SERVICES_ONLY=PASS
EXPLICIT_DELETE_ONLY=PASS
OMITTED_RESOURCE_UNCHANGED=PASS
OMITTED_EXISTING_FIELD_UNCHANGED=PASS
EXACT_LIST_FIELD_SEMANTICS=PASS
REFERENCE_RESOLUTION_WHOLE_DOCUMENT=PASS
INVALID_FINAL_RESOURCE_CAUSES_ZERO_PARTIAL_MUTATION=PASS
TEST_NON_MUTATING=PASS
DIFF_NON_MUTATING=PASS
APPLY_REVALIDATES_CURRENT_STATE=PASS
SECURITY_IMPACT_RECALCULATED=PASS
IDEMPOTENT_REAPPLY_NO_CHANGE=PASS
EXPORT_REDACTS_SECRETS=PASS
STDIN_END_MARKER=:end
RUNTIME_FAILURE_ROLLBACK=PASS
TRUTHFUL_INCOMPLETE_ROLLBACK_ERROR=PASS
```

## 23. Non-goals

ConfigurationBundle does not introduce:

```text
a second SSOT
a second policy engine
cross-Server-and-Agent distributed atomic transactions
remote mutation of an Agent-local Remote Service from the Server CLI
automatic enrollment/authentication identity creation
raw secret distribution
direct database editing
direct runtime JSON editing
```

## 24. Authority rule

When this document conflicts with the current CLI Master or actual canonical v2.4 parser contract, the conflict must be fixed here. Do not revive legacy development schemas or intermediate public nouns as an alternate supported ConfigurationBundle format.

## UEI target account-binding shape (design, not current Bundle input)

Preserve the existing `execution: {default: NAME, accounts: [...]}` representation for explicit target-account choices. A new explicit `execution: {mode: host-default}` form is the selected design for a rule referencing the reviewed nonadministrative host default. It is distinct from a missing legacy field and cannot authorize an alternate or administrator. These two forms are mutually exclusive; reject unknown keys, null, ambiguous defaults and mixed shapes. Each target resolves its own approved default; explicit target account names do not become cross-host identities. Existing rule edits preserve omitted execution intent only if destination and authority stay valid; retargeting needs a complete review. Export, test, diff and apply must round-trip the selected representation and report verified readiness separately from stored intent. Import or restore never creates local OS eligibility. The UEI development source now implements this shape in strict validation, plan/apply and export; the installed candidate and global migration/restore floor remain unqualified. Explicit names require server:self or one negotiated Managed Host with a reported approved profile; host-default intent never grants a local account. No local approval records or credentials are imported.
