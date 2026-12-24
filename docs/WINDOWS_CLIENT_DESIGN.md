# Windows Client design

FRP pin: **0.71.0** (Windows amd64 zip SHA256 pinned in `lib/frp-common.sh`)


## Executor and supervisor follow-up (NRA-3/4, planned)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) establishes a cross-platform executor lifecycle contract with existing Unix process-group/pipe and Windows Job Object paths, account/AI Access constraints, bounded output, cancellation, durable job recovery, and process-tree/handle cleanup. Measure Windows startup/working set, handles and long jobs; decide persistent native executor scope before the integrated candidate is frozen. A full Windows Rust rewrite is conditional on a separate scope decision; PowerShell installation/recovery is retained. Apply focused regressions during development and real native Windows acceptance in the single integrated NRA-6 campaign.

NRA-2B and NRA-4A in the [expanded roadmap](DATA_RELAY_ROADMAP.md) require explicit Windows compatibility design for native Agent transport and bounded worker integration. Retain existing Job Object and PowerShell lifecycle until separately authorized and measured full port (NRA-4B). No alternate privilege, CA/proxy, state or installer contract.

## Reusable server protocol

Windows does **not** fork enrollment. It reuses:

| Area | Contract |
| --- | --- |
| Bootstrap | `POST /bootstrap/redeem` accepts internal `bt1.<id>.<secret>` only. The eight-character root-path locator authorizes first signed claim; the separate enrollment code is released after key binding and signed challenge |
| Enroll | `POST /enroll` — enrollment HMAC or mgmt ECDSA |
| CA | `GET /ca.crt` — DER SHA-256 pin via `FRP_ALLOCATOR_CA_SHA256` |
| Token | OpenSSL `Salted__` + PBKDF2-HMAC-SHA256 (200000) + AES-256-CBC |
| Mgmt identity | ECDSA P-256 / SHA-256, canonical JSON schema 1 |
| Services | TCP presets; ports allocated by existing registry |
| single443 | `frp_transport=wss`, path `/~!frp` (FRP hard-coded) |

## Linux-specific vs Windows

| Concern | Linux | Windows |
| --- | --- | --- |
| Installer | `bootstrap-client.sh` | `bootstrap-client.ps1` |
| Paths | `/etc/frp`, `/etc/drlink` | `C:\ProgramData\drlink\` |
| Process | systemd | background process + optional autostart later |
| machine_id | `/etc/machine-id` or random `client-id` | random id persisted under ProgramData |
| Crypto CLI | OpenSSL | .NET `System.Security.Cryptography` |
| HTTPS client | curl `--cacert` | curl.exe when present; else request-local .NET pin |

## Filesystem

```
C:\ProgramData\drlink\
  bin\frpc.exe
  config\frpc.toml
  state\client-state.json
  state\client-id
  state\client-identity.key.dpapi
  state\client-identity.pub
  state\client-identity.mac
  certs\allocator-ca.crt
  logs\frpc.log
  logs\frpc.pid
  tools\FrpClient.ps1
  version
```

Sensitive files: ACL for `SYSTEM` + `Administrators` only.

## Zero-touch UX

RDP-only preparation uses the existing authenticated entry registration response and protected pending-enrollment/client state. Default Yes for new explicit RDP preset enrollments; No and legacy responses leave Windows unchanged. Existing PowerShell Bootstrap performs the native policy-aware RDP host operation using Win32_TerminalServiceSetting.SetAllowTSConnections with ModifyFirewallException=0, then verifies TermService and the selected local listener. No additional daemon, firewall modification, NLA/account change, or automatic policy reapplication on update/boot. A failure leaves the existing enrollment incomplete and resumable with the installed CLI; no additional enrollment or port allocation. The configured RDP port is verified, never rewritten.

`set enrollment zero-touch` → platform menu → Linux or Windows (RDP-first).

Fixed Windows entry target: `iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)`. Administrator PowerShell with native curl.exe, no client-side DataRelay prerequisite. Public/private HTTPS use the same form. All subsequent artifact downloads, verification, automatic first-claim enrollment and retry belong to Bootstrap. See [canonical contract](ZERO_TOUCH_REGRESSION_CONTROL.md); native acceptance pending.

### Planned Agent-local proxy and installation egress

Reuse curl.exe/PowerShell downloader, existing Windows settings storage and FRP TOML generation. Optional customer proxy applies to first Bootstrap download, native installer/update downloads to DRLink, management and FRP control. Keep Windows machine/system/WinHTTP proxy and other apps unchanged; persist only this Agent's protected settings, never command/log credentials. Existing Egress engine handles scoped installation/update requests if required, not a new relay. Prove authenticated proxy and WSS/TCP on actual supported Windows before qualification. See Zero-Touch/CLI Reference and roadmap IE/AP.

## Lifecycle semantics

**ENROLL ONCE / RUN MANY TIMES**

- First run: redeem + enroll + write state/config + start drlink-client
- Later: repeating the same entry command resumes existing identity/config/ports without new enrollment; implementation and native verification pending

Autostart (Service / Task Scheduler) is **optional**, not MVP-blocking.

## CLI interaction contract

Windows uses the same Agent Host public command model as Linux/macOS. The native PowerShell input layer is presentation only: no-argument launch enters the `drlink>` loop; menu selections, literal tokenized commands and guided Remote Service edits use the existing canonical PowerShell dispatcher. Tab reads local service inventory and cached catalog only. No expression evaluation, shell interpretation, network fetch on Tab, or separate mutation implementation. Explicit one-shot calls preserve their exit codes; noninteractive destructive confirmations remain fail-closed. Keep PowerShell 5.1 source text compatible with its encoding behavior and verify native console interactions separately from redirected-input tests.

## Security invariants

- No global TLS bypass; fixed entry target has an initial request-local `-k` exception, which does not authenticate the peer. This is a recorded security qualification issue.
- `/ca.crt` may use one-shot unauthenticated TLS; fingerprint must match
- All later calls use pinned CA
- No ticket/token/private key in logs
- Zip-slip safe FRP extract
- Quoting-safe PowerShell command generation

## Test strategy

- Cross-language ECDSA + token vectors (Python ↔ PowerShell)
- Local FRP TCP forwarding E2E on `windows-latest`
- Mock allocator HTTPS where feasible
- Linux `./tests/run-all.sh` must remain PASS
- Native Windows generated entry must match the canonical command fields, with public/private HTTPS and FQDN/IP parity, retry, and automatic first-claim enrollment verified.

## UEI native Windows boundary (target)

Bind approved account identity to an actual Windows token and stable SID/account generation, profile, groups and existing rights. Use the existing Windows executor/Job Object as the native boundary; qualify token/profile loading and descendant containment without password storage or SYSTEM fallback. Account name alone is not an identity proof. Revocation, offline expiry, restart and old backup must preserve the execution floor; unsupported account/token paths fail closed. Windows implementation and actual native evidence are pending, not a Linux parity claim.
