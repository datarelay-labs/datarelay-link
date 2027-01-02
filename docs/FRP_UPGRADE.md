# Future upstream FRP upgrades

> **Scope:** Internal Relay Engine qualification and compatibility guide. Public Data Relay Link operators use the `drlink` update commands documented in `UPGRADE.md`. Legacy `FRP_*` environment variables or `frp-*` helper names in this file are engineering/compatibility mechanisms, not canonical public CLI vocabulary.

Data Relay Link pins a **tested** FRP version. It never installs GitHub
`latest` automatically.

Current pin: see `VERSION` (`FRP_VERSION`) and `lib/frp-common.sh`
(`FRP_SHA256_AMD64`, `FRP_SHA256_ARM64`, `FRP_WEBSOCKET_PATH=/~!frp`).
`release-manifest.json` records the same pin under `supported_frp_versions`.

The offline Server installer holds the archives of all four platforms. The build stops when it passes 100 MiB, the largest file
that GitHub accepts in a repository.


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) retains official Go FRP and existing engine/update transaction. Native FRP Access callback transport and Egress/Management/Agent changes are not FRP replacement. Preserve engine pinning, verified artifacts, active service continuity, identity and rollback; qualify on the final integrated candidate, not first-batch c1414072.

## When NOT to upgrade

- A new FRP release exists but this project has not run the compatibility gate.
- The candidate changes `FrpWebsocketPath` away from `/~!frp`.
- Config verify, token file auth, allowPorts, Direct mode, or single443 WSS fails.
- You only want "whatever is newest".

## When to consider upgrading

- The pinned version has a security fix that affects this deployment.
- A required protocol or bugfix is only in a newer tested release.
- You can run the full automated suite plus OCI acceptance afterward.

## How to test a new upstream version

```bash
./scripts/check-frp-compatibility.sh 0.xx.x
```

The script:

1. downloads linux amd64 and arm64 release archives (HTTPS)
2. records SHA256
3. fetches `pkg/util/net/websocket.go` from the same tag
4. **fails** if `/~!frp` is missing
5. runs `frps verify` when a candidate binary is present

It does **not** change production version numbers.

Minimum checks before `--apply`:

- frps/frpc config verify
- token file authentication
- allowPorts
- TLS / Direct / single443 / WSS `/~!frp`
- proxy registration, SSH TCP, multiple services
- zero-service client behavior
- reconnect

## How to update checksums and the pin

```bash
export FRP_NEW_SHA256_AMD64=...
export FRP_NEW_SHA256_ARM64=...
./scripts/bump-frp-version.sh 0.xx.x --apply
./tests/run-all.sh
./scripts/build-bundles.sh
./scripts/update-sha256sums.sh
./scripts/verify-sha256sums.sh
./scripts/secret-scan.sh
```

Install on a server only with `sudo drlink system update engine`, which installs the
**pinned** version, never upstream latest.

Informational check:

```bash
sudo drlink system update check-engine
# implementation tool: frp-upstream
```

## How to perform OCI E2E

Follow `docs/FULL_USER_E2E_SCENARIOS.md` and `docs/RELEASE_VALIDATION.md`. Do not claim production-ready until the required exact-candidate OCI operator cycle passes.

## How to publish a new project release

Follow `docs/RELEASE_CHECKLIST.md` and `docs/RELEASE_VALIDATION.md`.
Do not move or rewrite the frozen `v2.1.0` or `v2.1.1` tags.

## Product upgrade (Data Relay Link)

Product upgrade is separate from upstream FRP binary upgrade.

### Supported upgrade order

```text
1. Upgrade the server first
2. Then upgrade clients
```

- **Server N + Client N-1** is supported during the upgrade window (existing
  tunnels, ports, and management identity remain).
- **Client N + Server N-1** is blocked before mutation with
  `SERVER_VERSION_TOO_OLD`. Clients must not race ahead of the server.

### State preservation contract

A normal project upgrade must preserve:

- CLIENT IDs, service IDs, public ports
- labels / notes / tags / public_hostname
- FRP token, private CA, management identities
- enrollment / bootstrap / audit operational state
- release channel metadata

Update is never re-enrollment.

An immutable local-source upgrade preserves the installed release channel by
default. A prior stable installation therefore rejects a development candidate;
retrying does not change that selection. For an owner-approved development
test transition, select `FRP_RELEASE_CHANNEL=development` together with the
canonical installer's `--upgrade --source DIR` and immutable full-SHA source
expectations. This is an engineering test path, not an implicit channel change
in `drlink system update product`. Public updates require the verified artifact
and checksum metadata to exist for their resolved channel and source ref.

The generated Windows installer binds its actual outer file SHA256 to the
Server's qualified Windows Agent manifest through the pinned allocator CA and
hostname check before redeeming a ticket. Permanent version metadata separates
the exact installed Source HEAD from the embedded content Source HEAD. Engine
updates retain that provenance. A different, unverified local source tree reports
UNKNOWN rather than inheriting the previous candidate's Source HEAD.

Enrollment presets must preserve the actual target port during v2.4 migration.
For a non-default target, migration creates a canonical TCP Service Object such
as `enrolled-ssh-4022` on Server and Agent, preserving the existing public port.
It never rewrites an existing operator definition or silently substitutes the
SSH template's port 22. A conflicting generated name fails closed. The Agent
records enrollment origin in its canonical Remote Service row, so rebuilding
client runtime artifacts does not lose origin or cause endpoint reallocation.
An explicit Remote Service change supersedes that seed; subsequent reconnect
processing uses the operator's desired state and Server Service Object catalog.

Confirmed Managed Host retirement removes the host's allocator identity and
owned reservations as well as canonical inventory and AI executor credentials.
The allocator's native registry lock covers the database mutation and
activation, with exact previous registry bytes restored on failure. Other
hosts, their reservations, and Managed Host Group definitions remain intact.
Fresh enrollment on the same physical Machine ID starts from its newly issued
identity and label; ordinary reconnect does not retire or reset an identity.

Pre-enrollment keys left by a rejected Bootstrap Ticket are retained for a
retry with a fresh Server-issued command. Keys alone do not constitute a
partial installed Agent. Committed configuration/state, installed CLI or
service definitions still use the guarded partial-install recovery path;
pending redeemed enrollment retains its existing crash-safe resume contract.
That recovery restores software for the Server the Agent is already enrolled
to. When a supplied command carries a Server CA fingerprint that differs from
the installed allocator CA, recovery is refused with `RECOVERY_REQUIRED`: the
Bootstrap Ticket is not used and identity and configuration are unchanged.
Without an installed CA or a usable supplied fingerprint nothing can be
compared and recovery proceeds as before.

Runtime policy readers reopen the canonical database when restore replaces its
file identity. Agent activation requires connection and proxy-success evidence
after the native Linux journal/macOS log cursor captured before restart;
missing logs cannot establish HEALTHY. A successful full apply refreshes all
included service verification, while explicit unreachable dependencies remain
degraded. On Linux, unchanged runtime artifacts with a verified current process
and connection epoch preserve existing sessions instead of restarting FRPC.
The Agent-facing state for paused Remote Services is `PAUSED`; the internal
stored health may remain `DEGRADED` with an Agent-paused reason;
management reachability alone does not establish an Agent transport connection. Unknown/transitional Doctor checks
remain visible and prevent a clean all-green diagnostic result.

### Backup / restore version policy

```text
same-version restore = SUPPORTED
v2.3.0 backup into v2.4 = SUPPORTED (see UPGRADE.md)
any other cross-version restore = FAIL CLOSED
```

Audit logs (`audit.jsonl` and rotated companions) are part of server
operational state and are included in backup/restore.

### Transaction model

```text
PRECHECK → DOWNLOAD → VERIFY → SNAPSHOT → STAGE → COMMIT → RESTART → HEALTH → SUCCESS
```

Failure after mutation triggers rollback. If rollback fails, the operator
sees an explicit `RECOVERY_REQUIRED` marker. The Unix engine update retains
the commit journal until restart and health checks succeed or rollback is
verified; a partial dual-role binary commit rolls back both engines.
On an explicit `drlink system update engine` retry, a committed Unix
engine journal binds the original protected backup directory, engine role
and SHA-256 receipt. Verify the receipt and engine bytes before executing
or restoring them; validate the old engine against current configuration.
A retry performs recovery only, not another update. A recorded uncommitted
stage can be abandoned after checking the prior versions. Missing receipt
or role, malformed or conflicting transaction, and legacy commit without
integrity evidence require operator review without replacing the journal.
Product update cannot consume an engine journal. An inactive Agent remains
inactive; file recovery is not evidence of live relay health. An active
Agent with paused intent is inconsistent and requires review before update.


The Unix Agent runtime projection rejects explicit unknown client-state
schemas with `STATE_SCHEMA_UNSUPPORTED` before rewriting state or relay
configuration. Preserve the file and use a compatible product; do not
re-enroll to bypass a schema incompatibility. Historical unversioned Python
projections remain readable.
Runtime reconciliation may restore previous artifacts only if all previously
enabled endpoints are still authorized. On restrictive failure (deletion,
disable or changed endpoint), it stops/disables the Agent runtime and retains
only unchanged authorized prior endpoints. Explicit recovery is required;
a failed stop or file write is reported as unverified, not success.
Local Apply journals are validated before repair, replacement or deletion;
unknown schema, phase or outcome and different-operation writes are refused.
An interrupted Unix Apply cannot be cleared by matching local artifacts, an
unrelated no-op, synchronization or discarding the draft. Retry the original
candidate with the original operation ID and existing enrolled Agent identity.
The journal binds original desired intent, prior local state and known public
reservations. New journals also retain the original non-secret candidate and
its SHA-256 digest in the same protected, durable journal write. The ordinary
Apply command and the interactive menu can resume that exact candidate even
after the temporary session or draft is lost. While recovery is pending,
ordinary draft edits and discard are refused; unrelated drafts are retained.
Legacy journals lacking a candidate snapshot are not silently reconstructed.
Recovery uses the authenticated, read-only management reconcile
request to compare the complete enabled service scope and known reservations
against current Server authority, with a signed response bound to the fresh
nonce and operation ID. It does not submit a second enrollment mutation.
Older Servers lacking recovery evidence, legacy journals without intent
evidence, changed local state, or a mismatching Server binding remain
RECOVERY_REQUIRED. Preserve the journal and candidate for operator review.
A lost request that never committed is not silently replayed. Normal
compensation remains separate from recovery; failed recovery never compensates
by overwriting current Server authority. Fresh Apply compensation requires
a nonce-bound authenticated receipt of the just-written allocator inventory
generation. Under the allocator registry lock the Server compares that
generation and all previous reservations before compensating; a stale
generation or changed reservation is refused. A Server without the capability
does not receive a blind compensation request. Compensation uses a distinct
exact HTTPS route (/enroll/compensate), so a mid-operation downgrade cannot
interpret it as an unconditional enrollment. Failed activation stops the
runtime, restores local files, and only restarts the previous enabled service
set after verified compensation. The Agent worker shares the Apply barrier and
defers while any pending Apply journal exists, including unknown journals.
Recovered activation rechecks Server bindings before removing the journal.
The Server enrolls the Client, Managed Host, publications and associated
objects in one SQLite mutation. SQLite synchronization errors return
RECOVERY_REQUIRED rather than a signed success; failed synchronization
restores the previous allocator inventory. A signed mutation nonce is
persisted before SQLite synchronization, so a rejected SQLite write may
consume that nonce. Recovery, conditional compensation and new Apply
authority receipts also compare the inventory with the canonical SQLite
publication rows (enabled scope, target and port) using one read-only
snapshot. SQLite-only publication drift is rejected even when the allocator
inventory is unchanged. These observations do not create an atomic
transaction spanning the registry, enrollment records, SQLite, or runtime.
Nor do they prove every referenced Network/Service Object's effective target
or prevent a later Server change.
Native installed qualification is required; isolated allocator/Agent tests are
not release acceptance.

Shared Unix engine and Server project backup retention preserves the snapshot
referenced by either role's pending journal and the newly created snapshot.
Unknown journal schemas defer pruning, even when the retention count is exceeded.
On dual-role hosts engine updates take the Server lifecycle lock before
the Agent management lock when updating Agent binaries. The shared flock
inode is retained after release, so waiters cannot split across two inodes.
Engine update/recovery also acquires the same software-upgrade barrier used
by the background lifecycle worker before reading snapshots or journals.
If reconciliation is in progress, retry after it finishes; no binary
replacement or recovery mutation is attempted.
Doctor distinguishes an intentionally paused inactive Agent from an
unexpected active runtime with paused intent. It reports the latter
as a warning (or a failure when the runtime result is failed), without
changing lifecycle intent or restarting services.


Linux/macOS product and engine updates validate role-specific and historical
shared update journals before reading, adopting, overwriting or clearing
them. Known schema-1 (including unversioned historical records) and schema-2
records remain compatible; unknown schemas, operation/role mismatches and
malformed records are preserved with `JOURNAL_SCHEMA_UNSUPPORTED`.
Reading legacy identity never moves the marker. An Agent check-only update
with interrupted recovery returns `RECOVERY_REQUIRED` without rolling back
or clearing the journal; perform the explicitly intended recovery operation
with a compatible product. Do not delete a journal to make an update proceed.

On Windows, an engine update first downloads and verifies the qualified
archive in a private staging directory and probes the extracted executable
before stopping the installed relay. This local probe is not proof that
Windows will allow the final installed path or SYSTEM launch. Before the
first runtime change, an ACL-protected engine-update transaction journal
records the verified backup digests, previous process observation and
operator intent. If a synchronous failure occurs, the engine and version
are restored from verified backups, without rewriting enrolled configuration,
and the previous run state must be observed before rollback is reported.

An interrupted update or failed rollback retains
`state/engine-update-transaction.json` under the installed product root and the
referenced `backups/update-*` directory. Diagnostics report
`RECOVERY_REQUIRED`. On a supported recovery journal, an explicit
`drlink system update engine` retry performs recovery only: it validates
the protected backup and current enrolled identity/configuration digests,
restores the previous engine and metadata when needed, and verifies execution
at the installed path under normal Windows policy. The relay remains stopped
and the current operator intent is preserved; this is file recovery, not proof
of live relay readiness. Synchronize explicitly if active operation is intended.
A changed identity/configuration, invalid journal, or blocked engine leaves
the evidence intact. Do not re-enroll or delete the journal merely to retry.
The product never disables Defender. Native crash-resume acceptance remains
required.

A Windows relay configuration change can revoke or redirect an existing
binding. After execution preflight, the Agent stops stale relay traffic before
committing the changed configuration even if the replacement is blocked.
If config generation or commit fails, the Agent retains the protected
runtime-reconcile transaction marker and ordinary start/resume refuses stale
configuration. The existing system synchronize operation reconciles desired
state before clearing that marker. An unknown, malformed or untrusted
runtime-reconcile journal blocks reconciliation, journal replacement and
desired-state writes with `RECOVERY_REQUIRED: JOURNAL_SCHEMA_UNSUPPORTED`.
Keep the original journal and use a compatible product or operator recovery;
do not delete it to resume. No automatic rollback may reactivate a
revoked service simply to restore availability.

Windows Agents negotiate publication-version compare-and-set with compatible
Servers. Offline edits and queued deletes retain the initially observed
publication identity and generation, including across repeated edits.
Unacknowledged versioned bindings are excluded from the relay configuration.
An exact matching signed Server publication can acknowledge a lost response
without replaying the write. Other mismatches retain the intent as
PUBLICATION_CONFLICT and do not overwrite or delete a newer publication.
A conflicting service is excluded from the local runtime; other services
can reconcile independently. To resolve a conflicting set, explicitly
supply destination, service and enabled/disabled on the existing set
remote-service command. To resolve a conflicting delete, explicitly repeat
unset remote-service. Review the displayed live Server publication and
confirm; the operation uses a new compare-and-set receipt. Background
synchronization and bundle application never perform this explicit review.
A paused Agent stays paused during configuration reconciliation. Keep the
Server upgraded first; an Agent with a versioned outstanding intent refuses
unguarded mutation on an older Server. Do not downgrade an Agent with an
outstanding versioned transaction or delete queue.


## Legacy client secure bridge

Legacy clients installed before secure project-update metadata
require a one-time verified bridge.

Those installs have no trustworthy persisted `RELEASE_CHANNEL`,
`SOURCE_REF`, or `BUNDLE_SHA256`. The updater that was on the host
then cannot retroactively verify an artifact before executing it.
A later bundle that hashes itself only proves **artifact identity**,
not **externally verified artifact integrity**. Do not pipe a mutable
`main` URL into `sudo`.

One-time verified bridge for an owner-approved development candidate. This is for an operator who takes the files to the host by hand. It is the only way that does not go through the Server; a normal update always does:

1. Choose a qualified **immutable full 40-character commit SHA**.
2. Download `SHA256SUMS` and `dist/bootstrap-client.sh` from **that same commit**.
3. Extract the expected digest for `dist/bootstrap-client.sh`.
4. Hash the downloaded bundle. Require `expected == actual`.
5. Run the verified bundle with explicit channel and exact source-ref/head expectations.

```bash
COMMIT=<qualified-40-character-commit-sha>
BASE="https://raw.githubusercontent.com/datarelay-labs/datarelay-link/${COMMIT}"
curl -fsSL "${BASE}/SHA256SUMS" -o SHA256SUMS
curl -fsSL "${BASE}/dist/bootstrap-client.sh" -o bootstrap-client.sh
expected="$(awk '$2=="dist/bootstrap-client.sh" {print $1; exit}' SHA256SUMS)"
actual="$(sha256sum bootstrap-client.sh | awk '{print $1}')"
[[ "$expected" == "$actual" ]] || { echo "SHA256 mismatch"; exit 1; }
sudo env FRP_RELEASE_CHANNEL=development \
  FRP_EXPECTED_SOURCE_REF="$COMMIT" FRP_EXPECTED_SOURCE_HEAD="$COMMIT" \
  FRP_BUNDLE_SHA256="$actual" bash bootstrap-client.sh --upgrade
```

On the Server, `sudo drlink system update check-engine` is the read-only
upstream release check. Private engineering checks may use the installed
`frp-client update --check` helper; that flag is not public `drlink` grammar. If a private check reports
`LEGACY_CLIENT_SECURE_BRIDGE_REQUIRED` or `Legacy secure bridge required`,
do not mutate the host until the procedure above succeeds.

A client that was incorrectly labeled `stable` / `v2.1.0` with
`BUNDLE_SHA256` unknown is not automatically `dev`. Recover it the same
way: an explicitly selected development channel and a verified candidate bound
to its exact source identity. Historical `dev` / `main` metadata is not a
substitute for the new candidate's immutable source expectations.

## Server project-update build identity

`sudo drlink system update product` authorizes a management-software update and
any required runtime restart. It is a state-changing operation, even when the
project version number is unchanged. Availability is not decided from
`PROJECT_VERSION` alone:

- installed version **less than** candidate → update available
- installed version **greater than** candidate → downgrade refused
- same version and installed bundle SHA **equals** the SHA256SUMS digest → not needed
- same version and SHA differs, or installed SHA is unknown while the target
  SHA was externally verified → update available

Production remote updates persist `FRP_BUNDLE_SHA256` from SHA256SUMS.
`frp-project-update --source DIR` is local-source identity (staged project-tree
digest). That digest is not a substitute for SHA256SUMS verification.

## Rollback

- Server FRP binary: `drlink system update engine` (implementation: `frp-update`) restores the previous binary on health failure.
- FRP update packages must come from the qualified release distribution: Server
  updates use the installed package under
  `/usr/local/share/drlink/artifacts/frp/<version>/`; Agent updates use the
  paired Server's HTTPS artifact endpoint and its published SHA256SUMS. If no
  qualified package is available, the updater fails closed. The legacy direct
  GitHub download path is available only when an operator explicitly sets
  `FRP_UPDATE_ALLOW_GITHUB_FALLBACK=1` for that invocation.
- Server project tools: `drlink system update check-rollback` (read-only) and `drlink system update rollback` (implementation: `frp-project-update --rollback`) return to the release from before the last successful `drlink system update product` on the same host, using the snapshot that update took. The check refuses, before stopping any service, when the snapshot, host, security floor, configuration identity or approval generation cannot be confirmed. Runtime state, approvals and withdrawals are never restored. A release without account-bound execution cannot enforce approvals, so the way back to one closes with the first approval and with the first Agent that is updated: decide to keep the Server release first, then update Agents and approve accounts. Installing an older build with `--source` is not a rollback.
- From the first release with account-bound execution on, AI file and command
  operations run on a Managed Host only with an approval. Nobody's execution is
  carried over by itself, and never as root unnoticed. The upgrade shows every
  host first (`--check` only shows): `APPROVED` (accounts approved for the host),
  `LOCAL` (Windows: see AI execution accounts of the host), `EXCEPTION` or
  `MISSING` with the step that is needed. When hosts would stop running
  operations a Rule allows, it asks; without a terminal it changes nothing unless
  `DRLINK_ACCEPT_EXECUTION_APPROVALS=1` is set. Connections, Remote Services and
  Agents are not affected.
- Per host: `sudo drlink system update product` there, then on the Server
  `sudo drlink set managed-host <HOST>`, AI execution accounts. An approval that was
  made on a host by an earlier release goes on until the Server decides, and one that
  was withdrawn there stays blocked until that host lifts it. An AI Access Rule from before the
  upgrade then means the approved default account of that host, when it is not an
  administrative one. A Rule that is new, or whose source, destination or
  permission is changed, names its account (`set ai-access <RULE> execution
  host-default`, or `accounts` and `default-account`).
- A host whose Agent cannot be updated yet can get an exception on the Server:
  `sudo drlink system execution exception approve <HOST>`. The administrator types
  the account (an old Agent can only use its own, `root`), the permissions and
  1 to 14 days. It allows no long jobs, ends by itself, with
  `exception withdraw <HOST>`, with a restore of the Server and with the update of
  that Agent, and does not come back by a restart. `exception status` shows all hosts.
- This Server itself runs AI commands only with an approval. An approval applied
  with the reviewed operator profile of the older release is carried over.
- Until the first approval after such an upgrade, `system update rollback` and an
  upgrade that fails return to the older release. An approval closes that way, and
  so does an exception that was withdrawn or has expired: the older release would
  run those operations again.
- Disaster recovery: `sudo drlink system restore <backup>` after validating it with `sudo drlink system backup validate <backup>`.

## Operator-managed HTTPS virtual hosts (single-443)

The generated `/etc/drlink/frontend.conf` is not an operator configuration
surface. To opt in to sharing the existing HTTPS listener with a local HTTP
application, use a root-owned, mode 0600 regular file
`/etc/drlink/frontend-external-vhosts.json`:

```json
{
  "schema_version": 1,
  "vhosts": [
    {
      "hostname": "app.example.com",
      "certificate": "/etc/letsencrypt/live/app.example.com/fullchain.pem",
      "private_key": "/etc/letsencrypt/live/app.example.com/privkey.pem",
      "backend_port": 18544
    }
  ]
}
```

Each entry has exactly those fields. The hostname must be a distinct exact
lower-case DNS name, not a wildcard or a DRLink endpoint/alias. Setting a
DRLink public/bootstrap hostname or MCP TLS hostname to an existing external
vhost name is rejected before persisting the new intent. Conversely, external
HTTPS intent cannot claim configured, pending or active MCP TLS names, even
when no public MCP certificate is currently served. Retained active certificate
metadata remains reserved until its associated material is explicitly retired.
Unsetting a public/bootstrap alias remains available for recovery. The backend
is HTTP on loopback only and may not use reserved DRLink ports or pools.
This schema does not support arbitrary nginx directives or listener overrides.
Use schema 2 below for existing operator-owned native HTTP server fragments.
Default-server selections remain prohibited. Root-controlled certificate/key
paths (including Certbot live symlinks) must exist; external private keys
remain root-only. Before activating a rendered frontend, the certificate
must have a matching DNS SAN (a conventional single-label certificate
wildcard is accepted), be within its validity period, and match its private
key. This opt-in identity check requires python3-cryptography. Back up the external application's certificates and backend
separately. DRLink does not issue/renew external certificates or manage that
application's lifecycle.

### Operator-owned native HTTPS ingress (schema 2)

The generated frontend is product-owned. Native virtual host fragments remain
operator-owned and are referenced through the protected extension manifest:

```json
{
  "schema_version": 2,
  "vhosts": [],
  "includes": ["/etc/operator-ingress/apps.conf"],
  "health_checks": {
    "app.example.com": {"path": "/healthz"}
  }
}
```

Each include is an absolute literal path (a basename glob is also supported).
Fragments must contain HTTP server blocks with exact DNS names, explicit
shared IPv4 listeners, and explicit HTTPS certificate/key paths. Root-owned,
non-writable directory and file boundaries are required; symlinked include
files, wildcard/regex names, default-server selectors, unsupported listener
layouts, and conflicts with product or external authorities fail closed.
The fragment may retain its application-specific locations, proxy directives
and ACME routing. On the shared stream-SNI topology the same reviewed native
authority is compiled onto the existing inner TLS listener, with exact
SNI/Host binding. In the selected source-preserving installed topology, this
is the trusted private Unix listener with PROXY source restoration. The
compiler leaves HTTP-only server blocks on their original listener, rejects
mixed HTTP/HTTPS listener blocks and competing real-IP directives on that
trusted hop, and never rewrites the operator's fragment files. The compiled
projection has a separate exact-byte digest. A modified generated projection
is not accepted as operator intent. Isolated native stream and private Unix
fixtures pass; installed Relay qualification remains required.

Next to the server blocks a fragment may declare what they use at HTTP level:
`limit_req_zone`, `limit_conn_zone`, `upstream`, `log_format` and
`proxy_cache_path`. Every other HTTP-level directive is refused, because it
could change the product's own server blocks.

The renderer discovers legacy literal includes directly inside the existing
HTTP context and persists them into schema 2 before replacing generated
configuration. It does not modify the fragments. Other include contexts are
rejected rather than guessed. Schema 1 remains supported. Preserve existing
operator inline customizations by moving them into a reviewed fragment before
migration. An unregistered inline HTTP virtual host refuses regeneration;
inline arbitrary directives are not a supported extension contract.
Never edit the generated configuration as the permanent configuration source.

Installer, project update, certificate refresh and restore use the same
external ingress review. Candidate nginx syntax validation includes expanded
fragment contents. Without stream routing the live renderer retains native
include statements; with stream routing it emits only the reviewed projection
plus its source and projection digests. Same-version update detects changed intent.
When the existing frontend unit is unchanged, reload is graceful and requires
a new worker generation, not merely successful signal delivery.

For a registered HTTPS host the default observation is GET / using system
trust. An optional health_checks entry selects a read-only path and an
explicit private CA file (ca_file); certificate trust, hostname and expected
leaf verification remain enabled. Pre/post activation compares route inventory,
TLS, HTTP status and authentication challenge scheme. A new outage or changed
healthy response fails activation; an unchanged existing failure is reported
as pre-existing, not healthy. Registered HTTP listeners also receive a
read-only GET / without following redirects; redirect locations are compared
by digest, not stored as plaintext. No client credentials or authenticated
session replay are required. Install and update retain the owner-only
pre-activation observations in the transaction snapshot as
external-ingress-before.json; interrupted recovery must not infer a previous
healthy response from current state. Integrated native installed
upgrade/recovery acceptance is pending.

Backup includes the manifest; separately back up external fragment files,
certificates and application state. Restore checks effective intent against
candidate roles and destination material, and refuses loss or change of
existing native/structured ingress intent.
Older software without schema 2 support cannot regenerate it safely; keep the
pre-update generated file and manifest backup for any approved downgrade.
Explicitly removing registered native includes requires schema 2 with an
empty includes list; do not delete the manifest to remove routes.

### Approved production rollout

1. Capture the working frontend, protected extension manifest (or absence),
   operator fragments, certificate references, active service inventory and
   verified HTTPS baseline. Retain a private rollback snapshot.
2. Verify the exact qualified artifact and candidate configuration on a native
   staging fixture. Do not activate an unqualified development source.
3. Perform the supported Server project update in an approved maintenance
   window. Validate the migration and digest, nginx syntax, new workers,
   product health and every registered external HTTPS authority.
4. If any new regression occurs, stop activation and use the existing
   transaction rollback. Verify old frontend bytes, TLS/SNI, product health
   and operator services again. Retain the operator-owned migration state;
   do not overwrite the fragments or disable certificate verification.


## Current-line upgrade suite

Owner decision (2026-11-30): v2.3.0 to v2.4.0 qualification is not required.
The old live harness and immutable tag remain historical evidence only; do
not reinstall or downgrade hosts to run it. Use the deployed 2.4 development
artifact commit `c97f35eb62d75c2269a18754402a90af0ca0eb97` as the current regression baseline.
Test actual supported update paths with nonempty state on authorized native
test hosts and exact candidate artifacts. Existing failure/recovery, rollback,
backup and state-preservation requirements remain in force.

### Scenarios (EVERY next release)

1. **Current 2.4 development baseline → candidate** server project upgrade, then each OS client upgrade.
2. **Mixed-version rolling**: new server + old clients; upgrade one client at a time.
3. **Upgrade under traffic**: continuous SSH/HTTP/Egress during server and client upgrades; measure downtime and reconnect.
4. **Interrupted / bad upgrade**: network loss, download failure, process kill, bad artifact, health-check failure → safe rollback; old version usable; state preserved.
5. **Backup → upgrade → restore**: backup on old version; upgrade; simulate issue; restore/recover; verify fleet.
6. **Cross-version restore policy**: old backup → newer restore (supported if designed); newer backup → older must **fail closed**.
7. **Disaster recovery**: Server A backup → fresh Server B install+restore with same public endpoint; existing clients reconnect without reinstall.

### Invariants

```text
client IDs unchanged
machine IDs unchanged
ports unchanged
services unchanged
groups/tags unchanged
Access unchanged
no fabricated baseline state or altered trust
```
