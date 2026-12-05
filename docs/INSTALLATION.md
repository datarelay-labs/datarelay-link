# Data Relay Link — Installation

> **Status:** v2.4 development operator guide
> **Authority:** Product semantics are defined by `PRODUCT_MASTER.md` and the CLI/AI Master. Release provenance rules are defined by `VERSION_POLICY.md`.

## 1. Installation model

Data Relay Link has two runtime roles:

```text
DRLink Server
DRLink Agent Host
```

The Server is Linux-based. Agent Hosts are supported on the platforms qualified by the current release evidence.

The normal operator interface after installation is:

```bash
sudo drlink
```

## 2. Source identity before stable release

Until an immutable `v2.4.0` tag exists, do not install from a future tag, mutable `main`, or an unqualified `latest` path.

Development/pre-release installation uses an exact immutable Git SHA or an explicitly qualified candidate artifact.

Recommended online installation (replace the placeholder with the verified candidate SHA):

```bash
REF='<EXACT_SHA>'
curl -fL --connect-timeout 10 --max-time 30 "https://raw.githubusercontent.com/datarelay-labs/datarelay-link/$REF/dist/bootstrap-server-online.sh" | sudo bash -s -- "$REF"
```

The initial script is small. It checks the Linux CPU architecture, downloads the common core and native FRP archive first, and then fetches the remaining archives required for Server-local Agent distribution. All transfers have visible progress, timeouts, and SHA256 checks. The exact qualified standalone installer is reconstructed and verified before it runs. A failed transfer or integrity check does not start installation. The same immutable ref can be retried.

For offline or pre-staged installation, retain the original self-contained `dist/bootstrap-server.sh` artifact, verify it against the qualified SHA256SUMS, and run it locally. It includes all platform archives and must not be confused with the small online entry. The traditional `curl .../dist/bootstrap-server.sh | sudo bash` command is also supported: the small stream prefix stages the remaining bytes with buffered I/O, checks their SHA256 before Bash parses them, and reports byte progress every five seconds. The file restoration step reports large files by name and stops progress messages before interactive setup. An interrupted or incomplete payload fails before installation starts.

Stable online installation may use `REF='v2.4.0'` only after the immutable stable tag and its qualified artifacts actually exist.

## 3. Server installation result

After installation, verify with read-only commands:

```text
system version
show status
system diagnostics
```

Expected identity includes:

```text
Data Relay Link product version
release channel
exact Source HEAD
Relay Engine (FRP) version
role = DRLink Server
```

A development build must not identify itself as stable.

## 4. Public identity and hostname

Server control/allocator identity and optional friendly hostnames are distinct.

```text
public_ip / public_host
→ control / allocator identity

public_hostname
→ optional published Remote Service alias

bootstrap_hostname
→ Zero-Touch bootstrap hostname
```

If installation allows a domain to be selected as the product public identity, that choice must be used consistently by generated bootstrap/Zero-Touch links and other user-facing URLs according to current implementation.

Changing a friendly Remote Service hostname alias must not silently change management identity.

New or changed aliases must be fully qualified DNS names. `localhost`, `.localhost`,
`.local`, `.test`, `.invalid`, and `.onion` names are rejected. `.internal` names
are accepted for private DNS when the operator provides matching DNS and a TLS
certificate covering the name. Existing stored aliases are preserved during
unchanged synchronization even if they use a suffix that new input now rejects.
Upgrade preflight reports legacy `.local` and localhost rows for operator review;
it does not rewrite or delete them.

Managed Host Async Jobs default to a 3,600-second execution deadline and cannot
exceed 86,400 seconds. The Server-wide cap is stored as
`managed_job_timeout_cap_seconds` in `/etc/drlink/config.json` and managed with
`frp-server-set managed-job-timeout-cap <1..86400>`; when absent, it inherits
the 86,400-second hard maximum. Each Agent may set its local cap through its
service environment variable `DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS` (default
86,400). A matching AI Access Rule may set a narrower `job-timeout` cap. A
request above the minimum configured cap is denied and the audit records the
requested duration, effective cap and limiting layer. Synchronous `exec`
continues to use its existing 30-second timeout.

An HTTPS Remote Service hostname is a separate browser origin; keep the
hostname unique and configure operator-owned DNS and a matching certificate on
the service backend. In `single443` deployment, shared-443 routing is disabled
by default and requires `remote_service_sni_enabled: true` in server config plus
a DNS control hostname. When enabled, the project-owned frontend passes TLS through by exact SNI to the service's allocated FRP port. It does not
rewrite cookies or terminate service TLS. The prior hostname-plus-port endpoint
remains available, while `direct` mode continues to require its allocated
port. Unknown or absent SNI is closed without plaintext fallback. Applications
that deliberately set a parent-domain cookie still share that cookie across
sibling service hostnames, and applications with fixed redirects or origins
must be configured with the assigned hostname.
For the Control/MCP TLS frontend, the certificate SAN or CN must match the
configured Control hostname exactly; wildcard certificates are not supported
for this certificate-validation path. This validation rule applies to the
Control/MCP frontend certificate. Remote Service certificates are owned and
terminated by their backends; shared-443 routing passes the service TLS stream
through unchanged and does not validate or replace the backend certificate.
Shared-443 stream connections, including Control connections, use the same
3,600-second idle timeout by default;
operators may set `remote_service_idle_timeout_seconds` in server
`config.json` from 60 to 86,400 seconds. The timeout resets while traffic is
active and does not alter the existing port-based listener behavior.

### Zero-Touch entry readiness

The fixed eight-character entry target (not yet installed-product qualified) is `curl -kfsS https://remote.xdr.ooo/A3xK9mP2|sudo bash` on Linux/macOS, or `iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)` in administrator PowerShell on Windows. Public/private HTTPS use the same form; no DataRelay prerequisite. Issuance grants one automatic first-claim registration; share the short command privately. All subsequent work is handled by Bootstrap. Initial `-k` skips peer certificate authentication; see [the canonical contract](ZERO_TOUCH_REGRESSION_CONTROL.md) for the explicit risk and automatic first-claim policy.

Server installation and entry handler reachability are separate. Validate the configured entry authority and exact eight-character handler, then downstream installer and enrollment readiness. No public/private certificate-specific customer command or certificate registration requirement. Actual installation and automatic first-claim enrollment determine success.

### Internet Access listener recovery

The Internet Access listener address and port are **installer-owned** deployment
settings. They have no public `set server` command. Start with `system version`,
`system diagnostics`, and `show internet-access` to record the installed immutable
Source HEAD, current deployment mode, listener, and Server identity. Keep a
validated `system backup` before a planned reinstall and preserve the diagnostic
output before repairing an invalid listener.

Use the Server installer from the **same immutable release/source ref** as the
installed Server. From that verified release/source directory, the supported
installer invocation for a trusted address already assigned to the Server is:

```bash
sudo env FRP_EGRESS_LISTEN_ADDR=<TRUSTED_SERVER_ADDRESS> bash ./install-server.sh
```

If the port must also change, supply `FRP_EGRESS_LISTEN_PORT=<VALID_PORT>` in that
same installer invocation. The port must be 1–65535 and outside the Remote Service
range, Fixed TCP endpoint pool, and other infrastructure listeners. Preserve the
current `direct` or `single443` deployment mode and Server identity; this is not a
mode-switch or re-enrollment workflow. On an existing installation, omitted
listener settings retain their current values, so setting the address alone does
not request a new port. Use the normal install/reconfigure invocation shown above,
without `--upgrade`: the software-only upgrade path does not reconfigure this
listener. Do not edit `config.json` or derived runtime files by hand.

Review the installer's changes before proceeding. A reinstall can restart
services and interrupt active connections. Data Relay Link does not assign a new
OS interface address or change external firewall/NAT rules; those prerequisites
remain the operator's responsibility. Afterward, run `show internet-access` and
`system diagnostics`, and verify that protected applications still use the
intended proxy endpoint. A listener repair does not authorize additional policy
destinations or disable WHITELIST enforcement.

### Enrollment retention recovery

Enrollment retention is **installer-owned**; there is no public command to set
its stored configuration field. Normal Server installation configures the
supported default of **30 days** for retained terminal records. If diagnostics
reports an invalid retained value, first save the diagnostic evidence and
inspect `show enrollments`. The diagnostic scan uses 30 days for reporting but
does not repair configuration or delete records.

Use the Server installer from the **same immutable release/source ref** as the
installed Server. From the verified source directory, run the normal supported
reconfiguration with `sudo bash ./install-server.sh`, without `--upgrade`.
Preserve the current deployment mode, public/listener settings, and Server
identity. Review the installer prompts before proceeding; services may restart.
This restores the default and does not require Agent re-enrollment. Do not edit
`config.json` or invent a `set` command for this internal field.

Review retained terminal records before recovery: subsequent enrollment
lifecycle cleanup can remove terminal records older than 30 days. Active
enrollments are not eligible for retention cleanup. If restoring a known healthy
configuration is more appropriate, use `system backup validate <FILE>` followed
by the documented same-version `system restore <FILE>` workflow; review its
broader state replacement and confirmation before proceeding. A new backup of
the invalid configuration preserves evidence but is not a healthy repair.

After recovery, run `show enrollments` and `system diagnostics` and verify that
the invalid-retention warning has cleared.

## 5. Connect a Managed Host

On the DRLink Server:

```text
set enrollment zero-touch
```

The guided workflow issues a one-time enrollment/install credential.

Ticket limits:

```text
maximum per request           10
maximum active unused         10
default TTL                   1 hour
maximum TTL                   24 hours
use count                     1
```

Enrollment credentials are separate from the eight-character Bootstrap filename, remain confidential and are never included in the public entry file. Server persistent state retains verifier/hash plus lifecycle metadata.

For manual enrollment, an Enrollment Code is also a one-time authorization for a fresh enrollment operation. After enrollment succeeds, do not reuse that Code for uninstall/reinstall or a later recovery; create a new Enrollment Code instead. If the original `/enroll` response is lost or the installer is interrupted, the Agent resumes from its protected local pending-enrollment state and replays only the original enrollment operation. This crash-recovery replay does not make the consumed Code valid for a new install.

## 6. Agent verification

After successful enrollment, on the Agent Host verify:

```text
show status
show agent
system info
system diagnostics
```

The role must be shown as `Agent Host`.

## 7. Create connectivity

Remote Service creation occurs on the owning Agent Host.

Example:

```text
set remote-service ssh-access
```

or complete one-shot form:

```text
set remote-service ssh-access destination this-host service ssh enabled
```

Remote Access policy is configured on the Server and is independent from Remote Service creation.

## 8. External infrastructure boundary

Data Relay Link does not silently create or modify:

- cloud security groups;
- customer firewall/NAT/DNAT rules;
- DNS-provider records;
- OS users/passwords;
- SSH server configuration;
- application TLS certificates.

Those prerequisites remain operator/environment responsibility unless an explicitly approved future product feature says otherwise.

## 9. Installation validation

A production candidate is not considered installed/qualified merely because bootstrap exits successfully.

At minimum verify:

```text
product identity
role
service health
management identity
Zero-Touch/enrollment
Remote Service lifecycle
policy behavior
reboot persistence
uninstall/reinstall where required by the release gate
```

Use `RELEASE_VALIDATION.md` and the exact release checklist for candidate qualification.
