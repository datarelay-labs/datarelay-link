# Data Relay Link — Upgrade and Release Channels

> **Status:** v2.4 development operator guide
> **Authority:** `VERSION_POLICY.md` is normative for version, channel, tag, and provenance behavior.

## Native Runtime migration/rollback (expanded NRA)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) preserves installed identity, service reservations, trust, policy/SQLite/nonce/job state and public interfaces across the first-batch Egress/MCP/POSIX helpers and additional Egress setup, Management/Agent transport, File/Process Worker and FRP Access transport. Reuse the existing package/provenance and managed-file transaction/rollback contracts; ensure existing supported OS and mixed-version behavior, verified artifact selection and no silent downgrade after a failed native exchange. Do not alter TLS roles, identity, public ports, credential scope or Windows recovery. Grant Relay and full Windows rewrite remain conditional. Refresh native assets/package once after all admitted source changes, then verify native install/upgrade/rollback, exact-source lifecycle, security, load and acceptance. Development package `c1414072` is prior first-batch evidence, not current final qualification or installed activation.

## 1. Product and Relay Engine versions are separate

```text
Data Relay Link product version
≠
Relay Engine (FRP) version
```

Normal version output must identify both.

## 2. Release channels

```text
stable
  immutable fully qualified releases only

preview
  explicit operator opt-in release candidates

development
  exact-SHA engineering builds
```

A version file containing `2.4.0` does not by itself make a build stable.

## 3. Normal update commands

Server and Agent Host:

```text
system update product
system update engine
```

The product update and Relay Engine update are separate lifecycle operations.
Invoking either command authorizes its software changes and any required service
restart. Active connections may be interrupted. After the update, check
`show status` and `system diagnostics`; if it fails, preserve the diagnostic
output and follow the backup/restore recovery procedure before retrying.

On an enrolled Agent Host, the normal `system update product` path obtains the
qualified Agent manifest, `SHA256SUMS`, and Agent bundle from that Agent's
enrolled Data Relay Link Server. The persisted enrollment CA is used for HTTPS
verification. The manifest must be qualified, its release channel must match the
installed channel, its source identity must be immutable, and its Agent digest
must agree with `SHA256SUMS` before the bundle can execute.

If the Server-local qualified artifact path is missing, invalid, or inconsistent,
the update fails closed. It does not silently fall back to a public GitHub
artifact. Explicit engineering update URL overrides remain a separate
compatibility/testing mechanism rather than the normal operator workflow.

### Windows product update from verified source

On an enrolled Windows Agent Host, run `drlink system update product` in an elevated shell. The installed CLI downloads the qualified manifest and SHA256SUMS from its enrolled Server over pinned HTTPS, verifies channel, immutable source and bootstrap SHA256, and invokes the verified bootstrap in upgrade mode without enrollment. `drlink system update product -Check` reads and verifies metadata without downloading or applying the executable. Missing or mismatched qualification fails closed. An explicit paused runtime remains paused; a failed software refresh restores the prior management files and provenance from a protected snapshot. A failed rollback reports RECOVERY_REQUIRED and its backup location. Native Windows qualification is required before release.

For explicitly reviewed offline source refresh, obtain the complete
repository package for the intended immutable release tag or exact 40-character
source SHA, including its `windows/` directory and repository metadata. Before
running it, verify the source identity, release channel and package/file SHA256
checksums against the trusted release or explicitly qualified candidate evidence.
Do not use mutable `main`, an unverified download, or a copy of the installed
product tree as the source. Keep this verified package outside the installation.

In an elevated PowerShell process, point the existing source selector at that
package's `windows/` directory, then invoke the public command. Restore the prior
process environment value afterward:

For a prior-stable installation whose installed CLI does not yet support
`system update product`, invoke the **verified candidate package's public
`windows\tools\drlink.cmd`** for this first update. For example, replace the
`drlink system update product` line below with:

```powershell
& 'C:\verified-drlink-source\windows\tools\drlink.cmd' system update product
```

The candidate discovers the existing enrolled `ProgramData\frp-auto-deploy`
root and refreshes it in place. Do not override `FRP_WINDOWS_ROOT`, move identity
files, uninstall, or enroll again. Two enrolled product roots are ambiguous and
are rejected. Subsequent updates use the refreshed installed `drlink` command.

For Server-qualified exact-candidate validation, download the Server's
`/artifacts/agent/bootstrap-client.ps1` using the existing enrolled CA, verify
its SHA256 against the qualified Server artifact manifest, then execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bootstrap-client.ps1 -Upgrade
if ($LASTEXITCODE -ne 0) { throw 'Agent software upgrade failed.' }
```

This path verifies the outer bootstrap with the existing Server before updating
management files and records its qualified Source HEAD. It accepts no new
Bootstrap Ticket and does not update `frpc.exe` or recreate identity.

```powershell
$previousSource = $env:FRP_WINDOWS_PROJECT_SRC
try {
    $env:FRP_WINDOWS_PROJECT_SRC = 'C:\verified-drlink-source\windows'
    drlink system update product
    if ($LASTEXITCODE -ne 0) { throw 'Product update failed; preserve diagnostic output.' }
} finally {
    if ($null -eq $previousSource) {
        Remove-Item Env:FRP_WINDOWS_PROJECT_SRC -ErrorAction SilentlyContinue
    } else {
        $env:FRP_WINDOWS_PROJECT_SRC = $previousSource
    }
}
```

Source verification is an operator prerequisite for this local-source path; the
source selector alone does not authenticate a package. This refresh preserves
existing Agent identity, enrollment trust, desired configuration and reserved
ports. Start a new PowerShell session to load the refreshed modules, then check
`drlink system version`, `drlink show status` and `drlink system diagnostics`.
Version/provenance output must agree with the verified package; preserve and
investigate any mismatch rather than claiming the update is qualified.

If no verified source package is available, the update fails without applying
changes. Obtain and verify the package before retrying. Do not uninstall or
re-enroll to repair a software update: the first-time installer rejects an
already enrolled Agent Host, and uninstall removes local identity/configuration.
The Relay Engine remains a separate `system update engine` operation.

### Mandatory Agent update and repair egress (target)

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

Existing Agent `system update product` and `system update engine` retain their grammar, source pinning and verification. Use existing Agent identity for a short-lived installation/update Egress grant when dependencies require external downloads, and the Agent-local customer proxy for all DRLink management/artifact/control traffic. Existing Server-local artifact delivery remains authoritative; no new package verification/cache/mirror or direct upstream fallback. Persist proxy selection through upgrade/rollback and service regeneration, with no re-enrollment or endpoint changes; older Agent state defaults to direct. Grant and temporary package-manager settings are cleaned up on success/failure/expiry. Apply the same rule to repair, partial installation recovery and reinstall, including legacy recovery guidance and normal explicit external download overrides. Keep verified local/offline operator-supplied artifacts as a separate no-network recovery path, not a public-download fallback. Preserve rollback and identity, do not silently change trust/endpoint. Server self-update behavior unchanged. Pending IE/AP qualification.

## 4. Development and pre-release updates

Before an immutable stable tag exists, candidate validation must use an exact immutable SHA or qualified candidate artifact.

Do not silently fall back from a missing immutable ref to mutable `main` or `latest`.

Normal operator documentation must not advertise mutable development-channel environment variables as the standard update workflow.

## 5. Upgrade invariants

Ordinary product upgrade must preserve, where applicable:

```text
Managed Host / Agent identity
enrollment trust
Remote Service identity
public endpoint reservations
control-plane state
policy state
backup/restore compatibility
release provenance
```

A normal update must not require re-enrollment unless the release explicitly documents an incompatible migration.

Server project update carries a verified Native MCP execution approval into the protected local approval record: only when the operator-applied managed profile is unmodified, its newest rollout receipt is still `applied`, the accounts still exist with the same UID and the approving AI Access rules are currently effective (enabled, unexpired, identity active). Exactly the same account set, roots, default directory and administrative intent are approved and exactly those effective rules are bound to the legacy account; nothing is inferred or widened. A present record (approved or withdrawn), missing/rolled-back/mismatched evidence, an expired or revoked grant or any conflict creates nothing and prints `EXECUTION_APPROVAL_OWNER_ACTION`; the owner then runs `sudo drlink system execution configure`. The migration is the last mutation of the update; the software-rollback snapshot of that same update may undo only the approval it created (owner-private `execution-migration.json`), never a reapproved, withdrawn or foreign generation.

The planned [Rust Native Universal MCP migration](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30) additionally preserves current AI identities, credentials and revocations, pending approvals, permissions, durable job records, audit and the public MCP issuer/resource, TLS certificates and unrelated Nginx virtual hosts. Verify actual previous-artifact upgrade, restart and rollback on compatible current state; do not restore stale token or policy snapshots over new activity. Remove the obsolete Python public MCP server and selectors only after qualified parity; rollback uses the verified prior artifact, not a parallel live legacy server. Keep required data migrations and unrelated Agent/egress fallback behavior. Drain or explicitly cancel transient Server-local running jobs before service cutover; preserve the existing restart/ownership semantics (old transient job IDs are not portable). Do not replay interrupted commands or report fabricated success; record incomplete output and reconcile durable Managed Host jobs using the existing recovery contract.

## 6. Control-plane migration

The v2.4 target authoritative state is:

```text
/var/lib/drlink/drlink.db
```

Database evolution uses ordered migrations and integrity validation.

The Server can validate and restore a checksum-verified v2.3.0 product backup
after updating to v2.4.0. Validation migrates legacy paths, clients, endpoint
reservations and supported restrictive policies into a canonical SQLite DB in
private staging before live changes. Restore retains the installed v2.4.0
software/source identity. Unsupported policy constructs, mixed legacy/current
authority, corrupt archives and other cross-version restores remain rejected.

Upgrade sequence conceptually follows:

```text
pre-upgrade consistent backup
→ compatibility check
→ migration transaction
→ foreign-key/integrity validation
→ runtime compile/activation
→ generation verification
```

An older binary encountering an unsupported newer schema fails closed rather than guessing.

## 7. Backup before risky upgrade

Release qualification and significant migration paths require a consistent backup.

A live WAL database is backed up using SQLite Online Backup or equivalent consistent snapshot behavior. Do not document naive copying of the live DB as the canonical backup method.

## 8. Rollback and failure

A failed critical activation must restore the prior authoritative/runtime state where possible.

If automatic restoration is incomplete, the product must report that truthfully and direct the operator to diagnostics.

Rollback/restore is a configuration mutation and remains subject to validation and security-impact rules.

## 9. Relay Engine upgrade

Relay Engine is the pinned upstream `fatedier/frp` dependency.

`FRP_UPGRADE.md` contains internal/upstream compatibility detail. Internal `frp-*` helper names or compatibility environment variables in that document are not the public Data Relay Link management interface.

## 10. Stable release transition

Stable publication requires the exact qualified HEAD, immutable tag, immutable artifacts, checksums, release manifest, release notes, and required E2E evidence.

If product/dependency/generated release bytes change after final qualification, qualification must be repeated according to `RELEASE_CHECKLIST.md`.

## UEI migration, downgrade and restore floor (target)

Version negotiation and persisted state must deny incompatible or unconfigured AI execution on both Server and Agent, including an old installed executor, restored backup and supported rollback. Legacy root/SYSTEM or old admin permission alone never creates a new account grant. Preserve identities, policy and Remote/Internet Access; compare exact previous/proposed approved account state and invalidate stale grants. Drain/revoke tracked jobs before unsafe migration, verify recovery identity and never replay an uncertain command. Reject rollback/restore that cannot maintain the floor rather than silently allowing inherited privilege. Native installed upgrade/downgrade/backup/restore qualification is required before UEI activation.

## Services without root

This release creates the system accounts that [SECURITY.md](SECURITY.md#accounts-of-the-server-and-agent-services)
lists and restarts the affected services once. Port connections through FRPS end at that restart and Agents
reconnect by themselves. A rollback puts the previous units back; the accounts stay and are unused.

While web publishing is enabled, an update restarts the authority and the manager and leaves the relay running unless
its program changed, so published connections stay. Replacing the software by a version that does not know web
publishing is refused until `set server web-publishing disabled`.
