# Windows Client design

FRP pin: **0.72.1** (Windows amd64 zip SHA256 pinned in `lib/frp-common.sh`)


## Executor and supervisor (source integrated; native qualification open)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) retains the cross-platform executor lifecycle with existing Unix process-group/pipe and Windows Job Object paths, account/AI Access constraints, bounded output, cancellation, durable job recovery, and process-tree/handle cleanup. Selected Windows compatibility integration is source-complete at its approved boundary. A full Windows Rust rewrite is not in scope; PowerShell installation/recovery is retained. Native Windows lifecycle, startup, working-set, handle and long-job qualification remains in the integrated NRA-6 campaign.

NRA-2B and NRA-4A source integration preserve the existing Windows Agent transport and bounded worker compatibility paths. NRA-4B is CLOSED/RETAIN: keep the existing Job Object and PowerShell lifecycle. No alternate privilege, CA/proxy, state or installer contract.

## Reusable server protocol

Windows does **not** fork enrollment. It reuses:

| Area | Contract |
| --- | --- |
| Bootstrap | `POST /bootstrap/entry/request` and `/bootstrap/entry/redeem`. The eight-character root-path locator authorizes first signed claim; the separate enrollment code is released after key binding and signed challenge |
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
| Process | systemd | background process started by a Scheduled Task |
| machine_id | `/etc/machine-id` or random `client-id` | random id persisted under ProgramData |
| Crypto CLI | OpenSSL | .NET `System.Security.Cryptography` |
| HTTPS client | curl `--cacert` | curl.exe when present; else request-local .NET pin |

## Filesystem

```
C:\ProgramData\drlink\
  bin\frpc.exe
  config\frpc.toml
  config\services\<id>.toml   (one for each Remote Service)
  state\client-state.json
  state\client-id
  state\client-identity.key.dpapi
  state\client-identity.pub
  state\client-identity.mac
  certs\allocator-ca.crt
  logs\frpc.log
  logs\frpc.pid
  logs\frpc-<id>.log, .pid   (one for each Remote Service)
  tools\FrpClient.ps1
  version
```

Sensitive files: ACL for `SYSTEM` + `Administrators` only.

## Zero-touch UX

`set enrollment zero-touch` → platform menu → Linux or Windows (RDP-first).

Windows entry: one PowerShell line issued by the Server with a fixed eight-character target such as `https://remote.xdr.ooo/A3xK9mP2`. It verifies the certificate or the pinned public key of the Server and the SHA-256 of the script before `iex`. Administrator PowerShell with native curl.exe, no client-side DataRelay prerequisite. Public/private HTTPS use the same form. All subsequent artifact downloads, verification, automatic first-claim enrollment and retry belong to Bootstrap. See [canonical contract](ZERO_TOUCH_REGRESSION_CONTROL.md); native acceptance pending.

### Agent-local proxy and installation egress (source implemented; qualification open)

Reuse curl.exe/PowerShell downloader, existing Windows settings storage and FRP TOML generation. Optional customer proxy applies to first Bootstrap download, native installer/update downloads to DRLink, management and FRP control. Keep Windows machine/system/WinHTTP proxy and other apps unchanged; persist only this Agent's protected settings, never command/log credentials. Existing Egress engine handles scoped installation/update requests. Prove authenticated proxy and WSS/TCP on actual supported Windows before qualification. See Zero-Touch/CLI Reference and roadmap IE/AP; installed qualification remains open.

## Lifecycle semantics

**ENROLL ONCE / RUN MANY TIMES**

- First run: redeem + enroll + write state/config + start drlink-client
- Later: on an enrolled host the entry command is refused and changes nothing; an installation that stopped after enrollment resumes with the same identity and ports

Autostart is a Scheduled Task that every enrollment with a service creates.

## CLI interaction contract

Windows uses the same Agent Host public command model as Linux/macOS. The native PowerShell input layer is presentation only: no-argument launch enters the `drlink>` loop; menu selections, literal tokenized commands and guided Remote Service edits use the existing canonical PowerShell dispatcher. Tab reads local service inventory and cached catalog only. No expression evaluation, shell interpretation, network fetch on Tab, or separate mutation implementation. Explicit one-shot calls preserve their exit codes; noninteractive destructive confirmations remain fail-closed. Keep PowerShell 5.1 source text compatible with its encoding behavior and verify native console interactions separately from redirected-input tests.

## Security invariants

- No TLS bypass. For a private certificate the entry command switches off only the CA check of its one request and accepts only the pinned public key.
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
