# Windows Client Guide

Supported OS: **Windows 10 / 11 / Server 2019+** (amd64), Windows PowerShell **5.1** or PowerShell **7+**.

This client reuses the existing Data Relay Link allocator protocol (bootstrap redeem, enroll, CA pin, PBKDF2 token wrap, ECDSA management identity). It does **not** introduce a Windows-only enrollment API.

Relay Engine (FRP) pin: **0.72.1** Windows amd64 (`frp_0.72.1_windows_amd64_client.zip`: the unchanged `frpc.exe` of the official archive, without the server program).

## Planned Native Runtime lifecycle improvement (NRA)

The [integrated architecture roadmap](DATA_RELAY_ROADMAP.md) plans cross-platform executor and supervisor lifecycle improvements, preserving the Windows Agent's existing identity, permissions, install/recovery and Job Object semantics. A full native executor port is conditional on design evidence and separate scope approval; current PowerShell behavior remains supported. Final native Windows qualification is part of the integrated NRA-6 campaign.

The expanded roadmap adds NRA-2B Agent transport and applicable NRA-4A bounded helper integration with Windows-compatible trust/proxy/account and Job Object contracts. Full Windows native executor (NRA-4B) remains conditional on actual evidence and separate scope, not a completed port. Preserve PowerShell installation/recovery; no claim of installed Windows qualification.

## Install layout

```text
C:\ProgramData\drlink\
  bin\frpc.exe
  config\frpc.toml, config\services\<id>.toml
  state\client-state.json, client-id, client-identity.*
  certs\allocator-ca.crt
  logs\frpc.log, frpc-<id>.log and their .pid files
  tools\FrpClient.ps1, drlink.cmd, frp-client.cmd
  version
```

For non-Windows test hosts (pwsh on Linux CI), set `FRP_WINDOWS_ROOT` (default `/tmp/drlink-windows-test`).

## Zero-touch enrollment

On the Server, select Windows and the enrollment profile. Send only the generated one-line command; the fixed target for administrator PowerShell is:

```powershell
iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)
```

Issuance grants one automatic first-claim registration; share the short command privately. No separate certificate registration, installer file name, enrollment ID or DataRelay software is needed. The first download does not check the certificate of the Server (owner decision 2026-12-31); every later stage checks it. See [canonical contract](ZERO_TOUCH_REGRESSION_CONTROL.md).

### What zero-touch does

1. Fetches `/ca.crt` with a **one-shot** TLS exception, then pins DER SHA-256 (`FRP_ALLOCATOR_CA_SHA256`). Later calls use the pinned CA only — **no permanent global TLS bypass**.
2. Registers its key for the one-time command (`POST /bootstrap/entry/request`, then `/bootstrap/entry/redeem`).
3. Generates an ECDSA P-256 management identity (DPAPI-wrapped private key on Windows).
4. Enrolls (`POST /enroll`) with enrollment HMAC + public key.
5. Decrypts the Link Control token (OpenSSL `Salted__` + PBKDF2-HMAC-SHA256 iter 200000 + AES-256-CBC).
6. Writes `frpc.toml` and downloads `frpc.exe` (HTTPS + SHA256 verify, zip-slip safe).
7. Starts `frpc` in the background.

### ENROLL ONCE / RUN MANY TIMES

The command is for one registration. On a host that is enrolled already it changes nothing: it prints `ERROR: this machine is already enrolled` and ends with code 2. Port reservations and machine identity stay stable across restarts.

If enrollment finished but binary download/start did not (`install_status=enrolled_incomplete`), re-running the installer **resumes** with the same identity and reserved ports — it does not redeem a new ticket or mint a new management key.

### Zero-service (management-only)

When the redeemed ticket carries `services: []`, Windows keeps an empty service list. It does **not** invent an RDP mapping. Management identity remains enrolled; `frpc` is not started until a service exists.

### TLS

Verification with the pinned CA of the Link Server and hostname/IP SAN checks both apply on the .NET HTTPS path. A trusted CA with the wrong hostname fails. Set `FRP_WINDOWS_FORCE_DOTNET_HTTP=1` only in tests to exercise that path; production prefers `curl --cacert` when present.

### Updates, PID, secrets

- `drlink system update engine` refreshes pinned `frpc.exe` with SHA256 verify; failure restores binary, metadata, config, and prior running/stopped state (`RECOVERY_REQUIRED=YES` if rollback itself fails).
- `drlink system update product` obtains the enrolled Server-qualified Windows bootstrap over pinned HTTPS, checks channel, immutable source and SHA256SUMS, and verifies the downloaded SHA256 before invoking upgrade mode. No new enrollment is performed. `FRP_WINDOWS_PROJECT_SRC` remains an explicit reviewed offline source option. Native Windows qualification is required before release.
- `drlink system version` prints both the installed candidate **Source HEAD** and the packaged **Content Source HEAD**. `Source HEAD: UNKNOWN` means verified candidate provenance is missing; do **not** edit `version` or provenance files to match the Server. To refresh management tools on an **already enrolled** Agent, run `drlink system update product` to obtain the verified Server artifact (or use an explicitly reviewed offline source package) as documented in `docs/UPGRADE.md`. **Do not rerun the Zero-Touch installer or re-enroll**; the installer intentionally rejects an existing enrollment. A successful local-source refresh does **not** itself prove Server-qualified source attestation. Recheck `system version` and keep exact-HEAD release qualification on HOLD while Source HEAD remains UNKNOWN or mismatched.
- Check modes are distinct: `system update product -Check` checks the project-update path and `system update engine -Check` checks the Server-provided Relay Engine without applying it. `system update check-engine` is Server-only.
- Every Remote Service has a `frpc.exe` of its own, with its own configuration (`config\services\<id>.toml`) and log (`logs\frpc-<id>.log`). Adding, changing, disabling or deleting one Remote Service, or one that cannot start, leaves the connections of the others alone. `config\frpc.toml` stays the one complete configuration that these files are made from.
- When `drlink.cmd` itself is in use during `drlink system update product`, its replacement waits. The update then says that the launcher is not replaced yet and does not report completion; the lifecycle worker retries, and `drlink system diagnostics` shows it until it is done.
- Stop kills only a PID whose recorded exe matches the managed `frpc.exe`.
- Secret ACL application is fail-closed on Windows.
- After upgrading a pre-v2.4 Windows Agent, run `drlink system synchronize` once. Existing enrolled services are promoted to canonical Remote Services with their existing public ports when the Server catalog provides an unambiguous matching Service Object. ConfigurationBundle export/apply fails closed until that convergence completes.
- A Remote Service becomes `HEALTHY` only after the owned current `frpc.exe` process logs a successful proxy start in its current Server connection and the Server acknowledges the same endpoint through the signed status API. Old log entries, a replaced process/configuration, failed integrity verification, or a mismatched endpoint cannot establish health. Stable lifecycle heartbeats report status without restarting active Remote Services.
- Server-managed Remote Service requests (`set managed-host <HOST> remote-service ...`) arrive in the signed lifecycle response and are applied by the lifecycle worker under the same client lock as local edits, through the ordinary `set`/`unset remote-service` operations. A request whose expected definition no longer matches the local one is rejected as `CONFLICT`, a request that was started but not recorded is reported `INTERRUPTED` and never retried, and the public endpoint, service ID, access policy and local settings are preserved. Results (`APPLIED` or `FAILED`) are reported on the next signed lifecycle exchange without raw error text.

### Customer proxy

`drlink set proxy <http://host:port>`, `drlink show proxy` and `drlink unset proxy` are the same as on
the Linux and macOS Agent (see [CLI Reference](CLI_REFERENCE.md)). The Agent uses the proxy for the
management connection, updates and both `frpc` connections. The setting is `state\agent-proxy.json`,
readable by SYSTEM and administrators only; no Windows, user or service proxy setting is read or
changed. A setting that cannot be read stops the Agent's requests instead of making them direct. A
change is checked against the proxy first and is undone when the Remote Services do not come back.

During installation the proxy comes with the Server-issued command. When it asks for a user name and
password, add `-U <user name>` after the proxy address; `curl.exe` asks for the password, and the
installation asks once more.

## Windows native AI executor (candidate)

Windows install/update protects the installed product root, bin, tools, lib and identified code/provenance files against untrusted write/replace, reparse-point and multiply-linked-file substitution. It preserves existing enrollment and local profile; OS ancestor ACLs are not changed. The local status distinguishes unsafe installed code ACL from absent/invalid execution opt-in. A verified upgrade repairs the product-owned tree, not a potentially compromised operating system. Verify the installed Agent version and Server-observed readiness after updating.

The installed lifecycle worker does not automatically claim AI jobs merely because an AI Access Rule grants Full Access. An administrator of the DRLink Server must separately approve the existing worker account, its folders and commands for this host: `sudo drlink set managed-host <HOST>`, AI execution accounts. No installation or upgrade creates or enables `state/ai-executor.json`; existing enrollment, policy and ports are unchanged. The worker writes the profile when it has verified the decision of the Server (this host, this enrollment, the latest decision). Its format is:

```json
{"enabled": true, "account_sid": "S-1-5-18", "allowed_roots": ["C:/ApprovedData"], "allow_command_exec": false, "policy_id": "<ID OF THE DECISION>"}
```

`drlink system execution` shows this approval. `drlink system execution withdraw` stops AI execution on this host at
once; the Server cannot lift that, and `drlink system execution configure` lifts that stop and nothing else. All three need an elevated shell, and
a change needs a person at the terminal. A profile that was made on the host by an earlier release goes on until the
Server decides.

The example SID is the existing SYSTEM lifecycle account, not a default grant. The administrator of the Server approves it by name as an administrator account, with roots and optional command authority; the profile and state are protected by the existing product ACL contract. The profile, product code and its directories must have trusted administrative ownership and no untrusted effective write/replace rights. The worker fails closed on an absent, invalid, insecure or wrong-account profile. `system diagnostics` reports local opt-in separately from Server-observed executor readiness. Set `allow_command_exec` only after expressly approving the selected account's real OS authority; it is not a filesystem sandbox. File operations are bounded to 1 MiB and both policy and local roots. Existing-file writes use an exclusive verified handle to preserve ownership/ACL, restoring bounded prior bytes on ordinary write failure; an abrupt system failure is not an atomic-overwrite guarantee. Native command execution requires containment before delivery and is bounded to 30 seconds and capped output. Lifecycle synchronization and signed AI claims have independent retry clocks. A Remote Service sync failure does not disable a locally opted-in AI executor; the Server still authorizes each signed claim. Diagnostics show a bounded, timestamped local Worker receipt (no credentials or request bodies), including separate synchronization and AI failure classes. A missing or stale receipt is NOT TESTED, and even CLAIM_OK is not a substitute for Server-observed readiness. Candidate native OS tests and real installed-host E2E are required before qualification.

## RDP

Default Windows preset exposes TCP **3389** (`preset` treated as RDP in `drlink system info`):

```text
mstsc /v:PUBLIC_HOST:REMOTE_PORT
```

### Security caveats (honest)

- This tool does **not** enable Remote Desktop, open firewall rules, or set Windows credentials.
- Prefer **Network Level Authentication (NLA)** and strong local/domain accounts.
- Treat the public mapping like any internet-exposed RDP service; use VPN or allowlists when possible.
- The Link Control token and bootstrap ticket are secrets — never paste them into tickets, chat, or logs.

## Multi-service

Pass `-ServicesJson` with a JSON array of services (`id`, `local_ip`, `local_port`, `preset`, optional `name`). SSH login usernames are **not** accepted, stored, or sent by Data Relay Link; specify the account in your SSH client when connecting. Client-side `preset: "rdp"` is sent to the server as `custom` (server allow-list is `ssh|http|https|custom`) while local state keeps RDP-friendly display.

## single443 / WSS

When the Link Server returns `frp_transport=wss`, the client writes:

- `serverPort = 443`
- `transport.protocol = "wss"`
- `transport.tls.trustedCaFile` = the pinned CA of the Link Server

The Relay Engine (FRP) hard-codes the websocket path `/~!frp` (not configurable).

## LAN gateway

A Windows PC can forward LAN targets by setting `local_ip` to a reachable LAN address (same semantics as Linux). Ensure Windows routing/firewall allows frpc to reach that target. This project does not reconfigure host firewall or routing.

## Interactive CLI

Run `drlink` without arguments in an administrator PowerShell or Command Prompt to open the Agent Host command prompt. Use `?` or `help commands` for discovery, Tab for command and local Remote Service completion, `menu` for guided navigation, and `exit` to return to the original shell. The menu has the same parts as on Linux: Remote Services; Agent with pause, resume, restart, autostart and synchronize; Configuration; and System with status, diagnostics, proxy, AI execution on this host, updates and support. `?` explains the entries, and 0 goes back. For example, enter `show remote-services` inside the prompt. The shell and menu invoke the same canonical CLI handlers as one-shot `drlink show remote-services`; confirmations and server-owned resource restrictions are unchanged. Guided Remote Service creation/edit is available in the interactive prompt. The initial completion inventory is local and does not perform network requests. This interactive UX requires native Windows console acceptance on the exact candidate.

## Lifecycle

```text
tools\drlink.cmd show status
tools\drlink.cmd show agent
tools\drlink.cmd show remote-services
tools\drlink.cmd show remote-service <NAME>
tools\drlink.cmd set remote-service <NAME> destination <DEST|this-host> service <SERVICE> hostname <auto|NAME|FQDN|none> enabled|disabled
tools\drlink.cmd unset remote-service <NAME>
tools\drlink.cmd system info
tools\drlink.cmd system pause
tools\drlink.cmd system resume
tools\drlink.cmd system restart
tools\drlink.cmd system autostart enable|disable
tools\drlink.cmd system synchronize
tools\drlink.cmd system update product
tools\drlink.cmd system update engine
tools\drlink.cmd test configuration <FILE|->
tools\drlink.cmd system export configuration <FILE>
tools\drlink.cmd system diff configuration <FILE|->
tools\drlink.cmd system apply configuration <FILE|->
tools\drlink.cmd system diagnostics
tools\drlink.cmd system uninstall
```

| Command | Behavior |
| --- | --- |
| `system pause/resume/restart` | Manages the local Agent runtime while preserving identity and Remote Service intent |
| `show/set/unset remote-service(s)` | Canonical Agent Remote Service lifecycle; Service Objects are resolved from the synchronized Server catalog |
| `show/set/unset remote-access` and `internet-access` | Server-only policies; the Windows Agent rejects these operations without changing state and directs the operator to the DRLink Server |
| `test/system ... configuration` | Canonical Agent ConfigurationBundle validation, diff, export and atomic apply surface |
| `system info` | Prints connection details without secrets |
| `system update product/engine` | Separates Data Relay Link management updates from Relay Engine updates |
| `system uninstall` | **LOCAL SOFTWARE REMOVED, SERVER RESERVATIONS PRESERVED**; removes the product autostart task |
| `system autostart` | Show / enable / disable the product Scheduled Task (`DataRelayLinkClient`) |

## Reboot / autostart

Enrollment with enabled services registers a product-owned Scheduled Task
named **`DataRelayLinkClient`**. Older installs may still have
`FRPAutoDeployClient`; product-owned legacy tasks are migrated on the next
autostart register/uninstall. It runs `drlink system resume` as **SYSTEM** at
system boot (ONSTART), so `frpc` comes back without an interactive login.
Management-only (zero-service) clients do not register the task. Use
`drlink system autostart` to inspect, enable, or disable it. Enrollment state
under `ProgramData` persists across reboot.

## Unsupported / out of scope

- ARM64 Windows packages (amd64 only in this release)
- Automatic firewall changes
- Automatic RDP enablement or credential provisioning
- Forked Windows-only enrollment APIs

## Security summary

- No `irm | iex`
- No secrets in `client-state.json` or status/info output
- CA pin required for first enrollment
- Identity private key: DPAPI on Windows; plain restricted file only under Linux test root (`FRP_WINDOWS_ROOT`) with a warning

## UEI execution support boundary (target)

Existing SYSTEM lifecycle identity is not an AI execution grant. Use an explicitly approved existing Windows account and actual token/SID/profile/OS rights, not password vault, inherited SYSTEM or user-name substitution. Reuse native Windows executor and Job Object, qualify token identity, profile, file ownership, descendant termination and restart on native Windows. No auto-grant on install/upgrade/rollback; until compatible and configured, deny AI execution while retaining connectivity.

## Web services by hostname

A new Remote Service whose Service Object has `application http` or `https` is published by hostname, as on Linux and
macOS; `publication port` asks for a Port. The names, the states and the certificates are described in
[CLI Master §32.1](DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md).

These names have a connection of their own: `frpc.exe` with the configuration in `<product root>\web`, run by the
Scheduled Task `DataRelayLinkWeb` as LOCAL SERVICE without raised privileges. It starts at boot, and the lifecycle worker
starts it again when it stops. Its private key is made on this host and never leaves it. The certificate is renewed by
replacing one file, without a restart. `system pause`, `system resume` and `system uninstall` stop, start and remove it with
the Agent. An engine update stops it for the replacement of `frpc.exe` only.
