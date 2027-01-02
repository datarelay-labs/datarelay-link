# Data Relay Link — Installation

> **Status:** v2.4 development operator guide
> **Authority:** Product semantics are defined by `PRODUCT_MASTER.md` and the CLI Master. Release provenance rules are defined by `VERSION_POLICY.md`.


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) adds native Management/Agent transport and bounded helpers to the existing candidate; preserve supported OS, Server-mediated artifact/dependency flow, existing Direct/single-443 endpoint, enrollment trust and managed-file verification. Grant Relay stays on its existing management TLS path unless conditional NRA-5A is resolved without changing this contract. Additional source work precedes one integrated asset/package rebuild and actual install/update/rollback qualification. No current installation completion or new public port is inferred.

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

The initial script is small. It checks the Linux CPU architecture, downloads the common core and native Relay Engine (FRP) archive first, and then fetches the remaining archives required for Server-local Agent distribution. All transfers have visible progress, timeouts, and SHA256 checks. The exact qualified standalone installer is reconstructed and verified before it runs. A failed transfer or integrity check does not start installation. The same immutable ref can be retried.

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

With a Public DNS hostname the Server installation asks once for the "Enrollment address": the IP or that hostname, for the enrollment commands that this Server creates and for the management service of the Agents. It is not the publication domain of web services, and the Bootstrap hostname is a separate setting for the first download only.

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
`sudo /usr/local/lib/drlink/frp-server-set managed-job-timeout-cap <1..86400>`; when absent, it inherits
the 86,400-second hard maximum. Each Agent may set its local cap through its
service environment variable `DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS` (default
86,400). A matching AI Access Rule may set a narrower `job-timeout` cap. A
request above the minimum configured cap is denied and the audit records the
requested duration, effective cap and limiting layer. Synchronous `exec`
continues to use its existing 30-second timeout.

An HTTPS Remote Service hostname is a separate browser origin; keep the
hostname unique and configure operator-owned DNS and a matching certificate on
the service backend. A Port service is reached by its hostname plus the
allocated port, and the Server does not rewrite cookies or terminate its TLS.
Names on TCP/443 are served by web publishing in `single443` deployments. Applications
that deliberately set a parent-domain cookie still share that cookie across
sibling service hostnames, and applications with fixed redirects or origins
must be configured with the assigned hostname.
For the Control/MCP TLS frontend, the certificate SAN or CN must match the
configured Control hostname exactly; wildcard certificates are not supported
for this certificate-validation path. This validation rule applies to the
Control/MCP frontend certificate. Remote Service certificates are owned and
terminated by their backends; the frontend does not validate or replace the certificate of a Port service.
Shared-443 stream connections, including Control connections, use the same
3,600-second idle timeout by default;
operators may set `remote_service_idle_timeout_seconds` in server
`config.json` from 60 to 86,400 seconds. The timeout resets while traffic is
active and does not alter the existing port-based listener behavior.

### Zero-Touch entry readiness

The fixed eight-character entry target is `curl -kfsS https://remote.xdr.ooo/A3xK9mP2|sudo bash` on Linux/macOS, or `iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)` in administrator PowerShell on Windows. Public/private HTTPS use the same form; no DataRelay prerequisite. Issuance grants one automatic first-claim registration; share the short command privately. All subsequent work is handled by Bootstrap. Initial `-k` skips peer certificate authentication; see [the canonical contract](ZERO_TOUCH_REGRESSION_CONTROL.md) for the explicit risk and automatic first-claim policy.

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
this host. The Rule belongs to the host and not to its name. The policy of the whole Server is under `set server`,
"Remote Access": apply access rules, allow all connections (`enforcement bypass`) or block all remote connections.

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

### Agent installation through the Server

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

`sudo drlink set enrollment zero-touch` asks for an optional customer proxy (default none). For a proxy the command gets only the `-x` option of the first download; the user name and password are asked for on the Agent Host and are never part of the command. Manual enrollment uses the same installer. Use the command exactly as the Server prints it.

Flow: Bootstrap via DRLink (customer proxy if selected) -> existing Installer checks OS prerequisites -> authenticated temporary install grant only if external dependencies are missing (Bootstrap/Enrollment before Python or Agent identity is required) -> existing apt/dnf/yum or native downloader uses scoped relay to existing Egress engine -> existing Server-local Agent/Relay Engine (FRP) artifacts -> enrollment -> save local Agent proxy -> start existing FRP -> close install grant. Native package manager resolves dependencies. No separate package catalog, mirror, cache, new proxy engine, or OS-wide settings. Customer only permits configured DRLink endpoints (Direct default management 6099/control 443; single-443 443); no new public port. Existing proxy and package settings outside installer processes remain unchanged. Reuse existing `show status`, `show managed-hosts`, `set remote-service` and `system update product`. `show proxy`, `set proxy` and `unset proxy` on the Agent change it later. If dependencies are already present, no installation grant is needed. A grant failure or missing qualified artifact stops installation with a clear error; no direct repository fallback, even on Internet-connected hosts. Use native package manager options scoped to the command, honor signature verification, prevent no_proxy and repository-specific settings from bypassing the relay; never rewrite global settings. macOS prerequisites must already be installed per supported platform policy.

An Agent Host therefore needs no Internet access, only the Server. What each system needs, and where it comes from:

| Agent Host | Needed before the installation | What the installation gets, and from where |
|---|---|---|
| Linux | `curl`, a package manager (`apt`, `dnf`, `yum`) | From the Server itself: the Agent and `frpc`. Through the Server, from the package repositories of the distribution, and only what is missing: `python3` (`python39` on EL8), `openssl`, `tar`, `ca-certificates` and other basic tools |
| macOS (Apple Silicon) | `curl`, `openssl`, `tar`, `shasum` (part of macOS) | From the Server itself: the Agent, `frpc`, and Python when the Mac has none |
| Windows | Windows PowerShell 5.1 (part of Windows) | From the Server itself: the Agent and `frpc` |

A Linux host without Python or `openssl` cannot ask for packages yet. Its setup command brings along a Python from the Server and uses the OpenSSL library of the host until the package manager has installed both; what was brought is deleted when the command ends.

The Server gets these Python files (26 to 30 MB each) once, when the first host asks, from `github.com` and `release-assets.githubusercontent.com`, compares them with the SHA-256 values that this release carries, and keeps them in `/var/lib/drlink/agent-runtimes`. For macOS it does so when you create the setup command, and says when it cannot. While the Server fetches a file, the host waits. If the Server cannot get it, the host shows the reason and what to do, installs nothing, and the same command can be run again.

### A Server without Internet access

When packages come through the Server, the Server itself must reach the repositories and `github.com`. A Server that reaches neither still installs Agents on every host that already has the tools of the table above. For the others, prepare this:

- Linux: point the package sources of the host and `install_repository_allowlist` to a mirror that the Server reaches, or install `python3`, `openssl` and `tar` from the installation medium first.
- A Mac without Python: put the file that the message names into `/var/lib/drlink/agent-runtimes` on the Server. The Server accepts it only with the exact content.

Without that preparation the setup stops with the missing tool or repository by name. It never looks for another source.

The Server decides from which package repositories an Agent Host may install. `install_repository_allowlist` in `/etc/drlink/config.json` holds one list of `host:port` for each operating system (`ubuntu`, `debian`, `rocky`, `almalinux`, `fedora`, `amzn`, `rhel`; at most eight entries each). Without this setting the Server allows the official repositories of these systems. To use a mirror of your own, name it for the system and restart the allocator (`sudo systemctl restart drlink-allocator`):

```json
"install_repository_allowlist": {
  "rocky": ["mirror.example.com:443"],
  "ubuntu": ["mirror.example.com:443", "security.ubuntu.com:80"]
}
```

The setting replaces the whole list: a system that it does not name gets no packages through the Server. To add a mirror for one system, name the others that you use as well. An installation that is refused for this reason says so and names the setting (`INSTALL_REPOSITORIES_NOT_ALLOWED`); its enrollment stays valid. The package sources of the Agent Host itself must point to the same hosts. Country mirrors of Ubuntu (such as `kr.archive.ubuntu.com`) are not in the official list; add the one that your hosts use. Rocky Linux, AlmaLinux and Fedora normally pick a mirror from a public list, which no Server can allow in advance. For the installation itself DRLink reads these repositories from the origin of the distribution instead; the files in `/etc/yum.repos.d` stay as they are.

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

Create a Remote Service on its owning Agent Host, or request the change from the Server with `set managed-host <HOST> remote-service ...`; the owning Agent applies Server requests.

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
- DNS-provider records. The address records of published names are yours to create. The one exception is the TXT record that proves a wildcard certificate when you store a DNS token for it: it is made for the request and removed afterwards;
- OS users/passwords, except the locked service accounts that the product creates for its own programs;
- SSH server configuration;
- TLS certificates of your applications (the product keeps its own management, MCP and web publishing certificates).

Those prerequisites remain operator/environment responsibility unless an explicitly approved future product feature says otherwise.

## 9. Installation validation

For the [Rust Native Universal MCP candidate](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30), validate a single Rust public MCP service and immutable target-native artifact provenance, with existing Control Plane/Agent/TLS setup preserved. The final installed candidate must not contain a selectable retired Python public MCP server or duplicate route; verify update, restart, diagnostics and artifact-based rollback without state or permission loss.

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

## Command execution on a host

Enrollment and connectivity do not depend on it, and no installation asks for it. Commands of an AI Identity run on a host only after an administrator of the Server has approved an account of that host: `sudo drlink set managed-host <HOST>`, AI execution accounts, or in passing in `sudo drlink set ai-access`. The Agent applies the decision with its next heartbeat, within about 30 seconds. An administrator account, several accounts and other directories are under Advanced. This version does not support AI command execution on macOS Agent Hosts. An approval stays through updates and restarts; a new enrollment needs a new one. Without an approval only AI execution is refused. On the host, `sudo drlink system execution` shows what is approved, and `sudo drlink system execution withdraw` stops AI execution there until the host lifts it again.

An installation ends with the state of the Agent and its connection, the addresses of its Remote Services, and the commands that stop and remove the Agent (`sudo drlink system pause`, `sudo drlink system uninstall`). What to do when a connection or a login is refused is in [TROUBLESHOOTING.md](TROUBLESHOOTING.md#ssh-through-link-fails).
