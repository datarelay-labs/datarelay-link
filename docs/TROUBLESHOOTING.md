# Data Relay Link — Troubleshooting

> **Status:** v2.4 operator guide
> **Authority:** This guide does not redefine product behavior. Use the Product Master and CLI Master for normative semantics.


> **Native Runtime scope update (2026-12-14):** For the [expanded NRA roadmap](DATA_RELAY_ROADMAP.md), distinguish native asset selection and explicit legacy mode, Egress setup/relay, MCP public transport versus signed Management/Agent path, file/process helper execution, FRP callback transport and existing authoritative policy/nonce/job state. Record actual exact-source mode, counters, receipt and failure class; do not infer permission from connectivity, retry an ambiguous mutation, bypass TLS or claim an untested installed path. Remaining native paths are development work, not new public diagnostics commands.

## 1. Start with identity and role

Run:

```text
system version
show status
```

Confirm:

```text
Data Relay Link version
release channel
Source HEAD
Relay Engine version
role = DRLink Server or Agent Host
```

A wrong-role command should tell you which host context owns the operation.

## 2. Run diagnostics

```text
system diagnostics
```

When escalation/evidence is needed:

```text
system support-bundle
```

Support bundles must redact raw secrets and sensitive payloads.

On a current Server, `policy-summary.json` reports the canonical SQLite policy
revision, Remote/Internet/AI policy modes, enforcement state, and total/enabled
Rule counts. `access-control-summary.json` and `egress-control-summary.json`
use the same read-only snapshot instead of obsolete JSON policy files. These
are configured-policy summaries, not proof of live traffic authorization;
Agent-local metadata is explicitly marked as non-Server policy evidence.
No database file, credential, or full Rule payload is copied into this summary.
A present but unreadable, busy, unsupported, or corrupt control DB is reported
as `ACCESS ERROR`; the collector does not substitute stale JSON policy intent.


## 3. Remote Service is DEGRADED

On the owning Agent Host:

```text
show remote-service <NAME>
show remote-services
```

Common DEGRADED categories include:

```text
destination unreachable
Agent temporarily disconnected
Server temporarily unreachable
target service unavailable
new endpoint pending allocation
reconciliation dependency changed
```

A valid DEGRADED configuration is retained. Do not delete/recreate it merely because of a temporary outage unless the configuration itself is wrong.

After connectivity returns, synchronization/activation should recover without changing an existing endpoint reservation.

## 4. Endpoint says Pending allocation

This can occur when a new Remote Service is validly created while the Server cannot allocate an endpoint.

Expected lifecycle:

```text
configuration saved
→ DEGRADED
→ Endpoint: Pending allocation
→ reconnect/synchronize
→ allocate endpoint
→ HEALTHY
```

If allocation remains pending after Server recovery, inspect pool capacity and diagnostics.

## 5. Policy says ALLOW but connection fails

Authorization and connectivity are separate.

Remote Access:

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
```

Then inspect the owning Remote Service.

An ALLOW result does not prove destination reachability or runtime health.

To see why a real connection was blocked, read the connection log on the Server as root. No `show` command prints it:

```text
/var/log/drlink/access/connections.jsonl
```

Each line is one JSON object. `count`, where present, says how many equal connections the line stands for. The useful fields are `timestamp`, `source_ip`, `client_label`, `service_id`, `public_port`, `decision` (`ALLOW` or `DENY`), `reason`, `rule` (the matching rule, if any) and `policy_generation`. The file is rotated at 5 MB to `connections.jsonl.1` to `.5`; rotated files older than 7 days are deleted. `access_conn_log_file` in `/etc/drlink/config.json` holds the path. When the disk refuses a line, the access service keeps up to 20,000 and writes them later; `system diagnostics` (`access_log`) says when lines wait or were lost. Access itself is decided all the same.

### SSH through Link fails

Link carries the connection. The login is a matter of the target machine, exactly as without Link: its accounts, its keys, its
password setting. Look at what the SSH client says:

| What the client says | Where it comes from | What to do |
|---|---|---|
| Asks whether to trust a host key | The SSH client, on the first connection to this address and port | Compare the fingerprint with the target machine (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then accept |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | The SSH client; another machine answers at this port than before, or the target was installed again | Find out why before removing the one old entry |
| `Permission denied (publickey)` | The SSH server of the target. The connection was allowed and arrived | Use the key that the account accepts (`ssh -i <KEY FILE> ...`, an agent, or an entry for this host name in `~/.ssh/config`). `ssh -v` shows which keys are offered |
| `Connection closed` or `Connection reset` before any login | Remote Access refused it, or the target does not run an SSH server | The connection log below says `DENY` with the reason, or `ALLOW` |
| `Connection refused`, a timeout | The port does not lead to this Server, or the service is not connected | `show managed-services`, and the firewall on the way |

The same test without Link, from a machine that reaches the target directly, with the same account and key, tells the two apart:
when it fails in the same way, the reason is on the target or in the SSH client. An entry in `~/.ssh/config` applies to one
host name; after the address of the Server changed, the new name needs an entry as well.

### A change was made, but its audit record could not be written

The change stands. Its record is kept in `/var/lib/drlink/audit-pending` (or in `audit-pending` beside the audit log) and is added to the log together with the next record. Until then `system diagnostics` reports `AUDIT_PENDING`: correct what keeps the log from being written, usually a full disk, and do not delete these files. Only when neither place takes the record does it go to the system log (`journalctl -t drlink-audit`).

## 6. Internet Access failure

Use:

```text
show internet-access
test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>
```

Check that:

- source selector is valid;
- destination is an allowed IP/CIDR/FQDN object;
- destination is not a Managed Host;
- selected Service Object uses a supported Internet Access transport;
- DNS/security validation did not reject the resolved address.

Unsafe, private/local/metadata, malformed, or ambiguous destinations fail closed according to `CONTROLLED_EGRESS.md` and `SECURITY.md`.

When diagnostics reports an Internet Access listener bind/port warning or error,
follow [Internet Access listener recovery](INSTALLATION.md#internet-access-listener-recovery).
The address/port are installer-owned: use the same immutable Server installer
with `FRP_EGRESS_LISTEN_ADDR` and, only when changing the port,
`FRP_EGRESS_LISTEN_PORT`, preserving the current mode and identity. Do not repair
the listener by editing internal JSON or weakening policy.

## 7. AI Access failure

Start with `sudo drlink show ai-access` on the Server. It names each host of a Rule with its state and the one command to run next, and where to run it. `NO_COMPLETE_EXECUTION_GRANT` and the other codes in an answer to an AI client stay the same; `test ai-access` explains them.

Check separately:

```text
AI authentication
AI Access policy
destination selector
Permission Object / Permission Group
execution account and default folder approved for the target host (`set managed-host <HOST>`, AI execution accounts)
local account eligibility and direct-file roots
target OS permissions
```

Test:

```text
test ai-access source <AI_IDENTITY> destination <DESTINATION> permission <PERMISSION>
```

Authentication failure is not corrected by disabling policy enforcement. For native Server execution, use effective target discovery to identify authorized accounts/default cwd. For qualified Managed Hosts check the central Rule, Agent readiness and approved host default; missing or incompatible UEI setup denies AI execution without disabling connectivity. Do not change the Agent service identity to repair execution. Do not guess paths, retry denied commands as root or widen access to fix diagnostics. Distinguish local readiness from live authenticated MCP success; use the explicit reviewed AI Access workflow for any needed changes.

## 8. ConfigurationBundle rejected

First run:

```text
test configuration <FILE|->
```

Canonical input begins with:

```yaml
configurationBundle:
  context: server
```

or:

```yaml
configurationBundle:
  context: agent
```

Common causes:

```text
wrong context
legacy/non-canonical schema
unknown section
missing required field
missing dependency
invalid selector
unsupported UDP Remote Service
state: absent combined with present-state fields
referenced resource deletion
```

No partial authoritative mutation should remain after validation failure.

## 9. Apply failed

If critical runtime activation fails, the product attempts to restore the previous authoritative/runtime state.

If output reports incomplete rollback, do not assume the prior state is fully active.

Run:

```text
system diagnostics
show status
```

and preserve the failure evidence before further mutation.

## 10. Referenced resource cannot be deleted

Use the relevant reference view:

```text
show network-object <OBJECT> references
show network-group <GROUP> references
show service-object <SERVICE> references
show service-group <GROUP> references
```

Remove or change dependent references first. Data Relay Link does not cascade-delete policy dependencies.

Permission Objects and Permission Groups are also protected from deletion.
`unset permission-object <NAME>` or `unset permission-group <NAME>` reports the
AI Access Rules and Permission Groups that still reference the resource and
applies no change. Inspect each named dependency with `show ai-access <RULE>` or
`show permission-group <GROUP>`. Review a replacement before using
`set ai-access <RULE> permission <REPLACEMENT>` or
`set permission-group <GROUP> members <RETAINED_MEMBERS>` to remove the reference.
If the dependent Rule or Group is no longer needed, its existing
`unset ai-access <RULE>` or `unset permission-group <GROUP>` lifecycle may be used
after checking its own references and confirmation. Retry the original deletion
only when all references are removed; it requires explicit y/N confirmation.
There is no `show permission-object ... references` or Permission Group reference
view to memorize: use the supported inspection/edit paths above and the named
dependencies in the protected-delete error.

### Invalid enrollment retention configuration

Preserve diagnostics and inspect `show enrollments`. Enrollment retention is
installer-owned; use the same immutable Server installer recovery procedure in
[Installation](INSTALLATION.md#enrollment-retention-recovery). The diagnostic
30-day fallback reports state without repairing or deleting it. Review retained
terminal records and possible service interruption before recovery; there is no
public retention setter. Verify `show enrollments` and `system diagnostics`
afterward.

## 11. Policy mode change rejected

A configured Remote Access BLACKLIST is not directly flipped to WHITELIST,
and vice versa. Internet Access and AI Access support WHITELIST only; an
unsupported persisted mode fails closed and must be reset and recreated as
WHITELIST.

Use:

```text
1. export/record existing policy if needed
2. unset <access-policy> policy
3. create the first rule in the supported mode
4. recreate required rules
```

This prevents silent reversal of existing rule meaning.

## 12. Version/provenance mismatch

Before stable release, candidate validation uses an exact immutable SHA or explicitly qualified candidate artifact.

If version/channel/source metadata disagree, treat the candidate as not qualified and consult `VERSION_POLICY.md` and `RELEASE_VALIDATION.md`.

## 13. External network prerequisites

Data Relay Link does not automatically fix external:

```text
cloud security groups
firewall/NAT/DNAT
DNS-provider records
SSH accounts
target application configuration
application certificates
```

Distinguish product failure from environment prerequisites before weakening product security.

## Zero-Touch re-enrollment

If this machine was enrolled before, enroll it with a code from `sudo drlink set enrollment manual`:
it keeps the Managed Host with its Remote Services and public ports. A Zero-Touch command never replaces
the key of a Managed Host that exists. To start over instead, retire the Managed Host on the Server with
`sudo drlink unset managed-host <HOST>`, which releases its ports, and then issue a new one-time command.
The Server intentionally returns the same invalid-ticket error for every cause;
this hint does not identify the cause.

## Installation or Agent behind a customer proxy

`curl: (56) ... 407` from the installation command means that the proxy asks for a user name and password: on Linux and macOS run the line that the wizard printed for this case, with the user name in place of `USER`; on Windows add `-U <user name>` after the proxy address and run it again. If the old form with `-U` before `|sudo bash` stands still after the password on Ubuntu 26.04, stop it with Ctrl+C (nothing has been installed) and use that line. Use `show status` and `system diagnostics` afterwards. Distinguish initial downloader/proxy connection or 407 authentication failure, CONNECT destination/port denial, TLS trust failure, expired installation grant, repository DENY/unavailability, and FRP TCP/WSS rejection. Report selected route and endpoint without credentials. Do not advise global proxy changes, direct Internet fallback or disabled TLS verification. For a 443-only proxy, check the existing single-443 deployment and configured hostname; do not change Server mode automatically. Use `show proxy`, `set proxy <URL>` and `unset proxy` on the Agent; a proxy change needs no re-enrollment.

## Planned Rust Native Universal MCP diagnostics

For the Universal MCP candidate only, use the existing MCP Server Settings and diagnostics entry point to distinguish HTTPS routing/certificate, OAuth metadata/redirect, operator consent, identity verification, AI Access denial, and execution failures. Validate the actual negotiated client version and canonical issuer/resource; do not disable TLS, broaden permissions, reset credentials or switch to a retired Python public server to mask a failure. Follow [UMCP-5–7](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30).

## A published hostname does not work

`show remote-service <NAME>` on the Agent, or `show managed-host <HOST> remote-services` on the Server, has the lines
`Status`, `From outside` and `To do`. `system diagnostics` on the Server checks DNS, the certificate and all names at once.

| What it says | What to do |
|---|---|
| `PENDING_INGRESS` | The Server's view of the service gives the reason: no certificate, no Rule, or an Agent that is not connected |
| DNS is not set | Add the record that is shown, once for all names: `*.<publication-domain>` |
| DNS points elsewhere | The name has a record of its own. Correct it, or give the service another name |
| DNS does not answer | Look at the DNS server that this Server uses (`/etc/resolv.conf`) |
| not reachable | Open TCP/443 (and TCP/80 for plain HTTP) on the way to this Server |
| TLS fails | `system certificate remote-service status`; a withdrawn or expired certificate of exactly this name comes before a wildcard |
| not confirmed | The Rules do not admit the Server itself. Open the address once from an admitted client |
| the service does not answer | Look at the target on or behind the Agent. For an HTTPS application also at its certificate: valid, signed by the named Origin Trust, and made out to the named host; the Server passes nobody on otherwise |
| browsers show a warning | The name works, but its certificate is not from a public authority. Obtain one: `system certificate`, Wildcard certificate |

Certificate for all names, `system certificate remote-service wildcard status`:

| Cause | What to do |
|---|---|
| `DNS_TOKEN_INVALID` | The token is wrong, expired or was withdrawn. Set a new one |
| `DNS_TOKEN_NOT_ALLOWED`, `DNS_ZONE_NOT_FOUND` | Give the token Zone Read and DNS Edit for this zone |
| `DNS_DELEGATED` | The domain, or its `_acme-challenge` name, is served by other name servers than Cloudflare's |
| `DNS_NOT_VISIBLE` | The name servers did not show the record in time. It is tried again |
| `DNS_RATE_LIMITED`, `ACME_RATE_LIMIT` | It is tried again when the limit ends |
| `DNS_PROVIDER_UNREACHABLE` | The Server cannot reach `api.cloudflare.com` |

EL 8 has no `python3-acme` for its Python 3.9. There the automatic issue commands say `DEPENDENCY_MISSING`; import a
certificate instead.
