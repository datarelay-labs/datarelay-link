<h1 align="center">Data Relay Link</h1>

<p align="center">
  <strong>Secure Connectivity for Isolated Networks.</strong>
</p>

<p align="center">
  Relay only the connections that are actually needed instead of joining entire networks.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.ko.md">한국어</a> · <a href="https://link.datarelay.run/">Product Website</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/development-v2.4.0-F59E0B?style=flat-square" alt="Development target v2.4.0">
  <img src="https://img.shields.io/badge/channel-development-64748B?style=flat-square" alt="Release channel development">
  <img src="https://img.shields.io/badge/FRP-v0.71.0-2563EB?style=flat-square" alt="FRP v0.71.0">
  <img src="https://img.shields.io/badge/license-Source%20Available-111827?style=flat-square" alt="Source Available">
  <img src="https://img.shields.io/badge/management-CLI--first-7C3AED?style=flat-square" alt="CLI-first">
</p>

<p align="center">
  <strong>Product website:</strong> <a href="https://link.datarelay.run/">link.datarelay.run</a>
</p>

---

> **User E2E:** [docs/FULL_USER_E2E_SCENARIOS.md](docs/FULL_USER_E2E_SCENARIOS.md) — canonical functional FULL_USER_E2E execution contract for real role-based operation, failure/recovery, applicable AI/MCP acceptance, and performance/concurrency. On `dev-drlink`, resolve the active repository through `/home/aella/datarelay-link-current` rather than the shell's initial working directory.

> **License — Source Available:** Data Relay Link is free for personal use and for an organization's own internal commercial operations. Internal source modifications are allowed. Resale, commercial redistribution, OEM/white-label use, competing or derivative commercial products, and SaaS/hosted/managed-service offerings require a separate written commercial license. See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md).

## What Data Relay Link is

Data Relay Link is a lightweight, CLI-first secure connectivity layer built on the official pinned [`fatedier/frp`](https://github.com/fatedier/frp).

Systems behind NAT, firewalls, and restricted networks initiate outbound connectivity to a Server you control. Data Relay Link then relays only the specific services and access paths you intentionally authorize.

Core principle:

> **Do not connect entire networks. Relay only the connections that are actually needed.**

It is designed to avoid the operational overhead of a full VPN, network overlay, RMM platform, or custom FRP fork.

## Three connectivity / access planes

```text
Remote Access     outside → approved internal Remote Service
Internet Access   managed/protected source → approved outside destination
AI Access         authenticated AI Identity → approved target permissions
```

## Current v2.4 public model

```text
Managed Host / DRLink Agent

Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group

AI Identity
Remote Service

Remote Access
Internet Access
AI Access

Remote Access: BLACKLIST / WHITELIST
Internet Access: WHITELIST only, deny-by-default
AI Access: WHITELIST only, deny-by-default

ConfigurationBundle
```

Initial policy state is plane-specific: Remote Access has effective access
ALLOW with No Policy / No Rules; Internet Access and AI Access deny by default.
Remote Access supports BLACKLIST and WHITELIST; Internet Access and AI Access
support WHITELIST only. BLACKLIST means matching enabled Rules deny;
WHITELIST means matching enabled Rules allow. Rules are not ordered and do not
carry per-rule ALLOW/DENY actions. A policy Rule authorizes or denies access;
it never creates connectivity.

## Architecture summary

```mermaid
flowchart LR
    O["Operator / Approved Client"] --> P["Data Relay Link Server<br/>Public Endpoint"]

    A["Managed Host A<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P
    B["Managed Host B<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P
    C["Managed Host C<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P

    P --> S1["Remote Service SSH"]
    P --> S2["Remote Service HTTP / HTTPS"]
    P --> S3["Remote Service Custom / Fixed TCP"]
```

```text
                    Data Relay Link
                          │
           Embedded SQLite control plane
                  /var/lib/drlink/drlink.db
                          │
          ┌───────────────┼───────────────┐
          ▼               ▼               ▼
   Remote Access    Internet Access      AI Access
   inbound relay    controlled egress    MCP Bridge
```

No external database service is required. The Server remains Linux-based. macOS and Windows are supported Agent Host platforms according to the validated platform matrix.

The Server is installed natively on Linux with systemd. Agent Hosts use native installation on supported operating systems.

## Key capabilities

| Capability | What Data Relay Link provides |
|---|---|
| **Zero-Touch enrollment** | Fast Managed Host onboarding with short-lived enrollment credentials |
| **Stable identity** | Immutable Managed Host identity and persistent Remote Service identity |
| **Stable endpoints** | Public-port reservations preserved across normal lifecycle operations |
| **Remote Services** | Agent-owned TCP and Fixed TCP connectivity (UDP Remote Service is rejected) |
| **LAN reachability** | Publish on the local Managed Host or another reachable internal-LAN host |
| **Access Policy** | Remote Access BLACKLIST / WHITELIST; Internet / AI Access WHITELIST-only, deny-by-default |
| **AI Access / MCP** | Verified AI Identity → approved target permissions via MCP Bridge |
| **ConfigurationBundle** | Multi-resource AI/operator change sets with Server/Agent atomicity |
| **Health & operations** | Doctor, support bundles, lifecycle commands, backup/restore |
| **Single operator interface** | `sudo drlink` for normal management |

## Server vs Agent Host CLI contexts

Primary operator interface:

```bash
sudo drlink
```

| Context | Owns |
|---|---|
| **Server** | Managed Hosts, Network/Service/Permission Objects and Groups, Access Policies, Internet Access, MCP Server Settings / AI Access, Server ConfigurationBundle |
| **Agent Host** | Local Agent lifecycle and Remote Services owned by that Agent Host, Agent ConfigurationBundle |

A Remote Service belongs to the Agent Host that publishes it. It is changed there, or from the Server with `set managed-host <HOST> remote-service ...`: that sends a request, and the Agent applies it. When a Remote Service destination is another host, the current Agent Host is the Relay Host.

## Safe quick start / discovery

Until an immutable `v2.4.0` tag exists, install only from an exact SHA or owner-directed candidate artifact. A future-looking tag URL such as `v2.4.0/dist/bootstrap-server.sh` would 404 until that tag is created.

For online Server installation, use the small entry script with the verified exact SHA. It downloads the common core and required platform archives with progress, bounded timeouts and SHA256 verification. The original `dist/bootstrap-server.sh` remains available for offline installation.

```bash
REF='<EXACT_SHA>'
curl -fL --connect-timeout 10 --max-time 30 "https://raw.githubusercontent.com/datarelay-labs/datarelay-link/$REF/dist/bootstrap-server-online.sh" | sudo bash -s -- "$REF"
```

After install, prefer discovery commands that do not mutate state:

```bash
sudo drlink system version
sudo drlink show status
sudo drlink system diagnostics
```

Data Relay Link does **not** automatically modify external firewall/NAT rules, cloud security groups, DNS-provider records, SSH accounts, or application certificates.

## Zero-Touch enrollment

On the Server, issue enrollment through current vocabulary:

```text
set enrollment zero-touch
```

(or Guided menu → Managed Hosts → Connect a Managed Host)

The Server issues one line with a fixed eight-character entry target, for example `https://remote.xdr.ooo/A3xK9mP2`: `sudo bash -c '…'` for Linux/macOS or a line for administrator PowerShell. Public/private HTTPS use the same form; no client-side DataRelay prerequisite. Issuance authorizes one automatic first-claim registration; share the short command privately. Later stages handle downloads, verification, enrollment and retry. The command accepts only this Server and only the script it issued: curl verifies the Server certificate, or for a private certificate the public key in the command, and the SHA-256 is checked before the first line runs. After an update of the Server or a new certificate, create a new command. See [the canonical contract](docs/ZERO_TOUCH_REGRESSION_CONTROL.md). This target is pending product qualification.

After a Managed Host enrolls and a Remote Service is enabled, operators connect with the reserved public endpoint:

```text
ssh -p <public-port> <username>@<public-hostname>
```

SSH connection-example usernames are optional hint metadata only. Prefer a verified local account, or show `<username>`. There is **no default username**.

Zero-Touch does **not**:

- join entire networks
- skip enrollment authentication
- create OS users, set passwords, install SSH servers, or rewrite `sshd_config`

## Remote Service lifecycle

A Remote Service represents real connectivity owned by an Agent Host:

```text
Agent Host
+ single destination
+ one Service Object
→ Remote Service
→ stable DRLink endpoint
```

Remote Service supports TCP and Fixed TCP Service Objects. UDP Remote Service is not supported.

Effective inbound access requires:

```text
Enabled Remote Service
+
Reachable connector/target
+
Remote Access policy permits the flow
(or no policy is configured)
```

Normal lifecycle operations are designed to preserve identity and public-port reservations. Disable/enable, revoke, uninstall, and release are distinct operations with different identity/port semantics — see the Product Master and CLI Master for the exact matrix.

## Internet Access and AI Access

### Internet Access

Protected hosts can use standard HTTP/HTTPS proxy settings. The gateway allows only explicitly authorized destinations/protocols/ports.

Security includes:

```text
WHITELIST-only deny-by-default policy enforcement
fail-closed unsafe-destination checks
server-side DNS
DNS rebinding resistance
SSRF/private/local/metadata protection
safe CONNECT/SNI behavior
explicit public Host/CIDR policy where supported
Fixed TCP through the same authority
```

Technical capability name: **Controlled Egress**. Normal CLI/resource name: **Internet Access**.

### AI Access / MCP

The next approved architecture is a Rust-native Universal MCP Bridge & Server with exactly four target clients: ChatGPT Web, Claude Web, Claude Code and Codex. It replaces the Python public MCP server after real-client parity and state-preserving upgrade qualification; the existing Control Plane, Agent and relay contracts remain. See the [roadmap](docs/DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). This is planned, not a current support claim.

MCP Bridge is included in the v2.4.0 **target** and must be qualified before any stable release. It is not an already released stable capability. The current release blocker is real ChatGPT owner/UI OAuth/consent acceptance on a currently supported full-MCP plan/surface through the public MCP endpoint; machine-side MCP conformance alone is not sufficient.

```text
AI Host / tool
   │
 MCP over HTTPS
   │
Data Relay Link Server MCP Bridge
   │
AI Access policy
   │
existing authenticated DRLink control path
   │
Managed Host / private target
```

AI Access source is a verified **AI Identity**. The [AI connection and access guide](docs/AI_ACCESS_MCP.md) separates Managed Host enrollment, MCP Server Settings (`set mcp-server`), AI Identity authentication (`set ai-identity`), and firewall-style authorization (`set ai-access`). Built-in permission profiles avoid custom Object creation for ordinary rules. Authentication alone grants no access; local Server execution requires separate explicit OS-account approval. Installed release qualification is separate.

## Configuration management

Use direct CLI for one independent resource.

Use ConfigurationBundle for multiple dependent resources. The guided CLI and ConfigurationBundle share one Change Plan / mutation engine.

An external tool may prepare ordinary public CLI input or a ConfigurationBundle. DRLink has no separate AI configuration control plane.

Atomicity is scoped to the current CLI context:

```text
Server ConfigurationBundle  → atomic on the Server
Agent ConfigurationBundle   → atomic on that Agent Host
```

There is no single distributed Server+multi-Agent transaction. Bundle omission means unchanged; `state: absent` means explicit deletion/reset.

## Release / development status

```text
PROJECT_VERSION=2.4.0
RELEASE_CHANNEL=development
FRP_VERSION=0.71.0
```

Current project version: **2.4.0**<br>
Current pinned FRP version: **v0.71.0**

This repository tree is the **v2.4.0 development target** on branch
[`feature/v2.4.0-final-product-closure`](https://github.com/datarelay-labs/datarelay-link/tree/feature/v2.4.0-final-product-closure).
There is no stable `v2.4.0` tag until exact-HEAD qualification completes. Do not treat this branch as a stable, RC, or preview release unless repository metadata actually changes to that channel.

Version policy distinguishes:

```text
Documented stable baseline     v2.3.0
Older published release        v2.2.1
Not manufactured               v2.3.1
Current development target     2.4.0 / development channel
```

Do not invent a current stable designation from a historical tag alone.

Pre-tag installers/bootstrap must use an immutable exact SHA or immutable candidate artifact, never a future nonexistent stable tag. Intended post-tag form:

```text
.../datarelay-labs/datarelay-link/v2.4.0/dist/bootstrap-server.sh
```

That path would 404 until the immutable tag exists.

Repository: [`datarelay-labs/datarelay-link`](https://github.com/datarelay-labs/datarelay-link)

Following mutable `main` is not a normal install or update path. Development and pre-release validation use an exact immutable source SHA or an explicitly qualified candidate artifact.

Development-channel install/update is explicit operator opt-in only. Select `FRP_RELEASE_CHANNEL=development` and bind both `FRP_EXPECTED_SOURCE_REF` and `FRP_EXPECTED_SOURCE_HEAD` to the verified candidate's full 40-character SHA. For a qualified local checkout, use the canonical installer's state-preserving `--upgrade --source DIR` path described in `docs/FRP_UPGRADE.md`. Public product updates use the installed channel and verified artifact metadata.

A legacy client on an older updater may require a one-time verified bridge; that compatibility mechanism does not replace the current immutable-source update policy.

Stable release requires two complete Real E2E passes on the same final exact HEAD, including the three access planes and applicable lifecycle/platform gates. Any code/dependency change resets the pass counter.

## Documentation

Public docs: https://link.datarelay.run

Start here:

- [`docs/DOCUMENTATION_INDEX.md`](docs/DOCUMENTATION_INDEX.md) — authoritative documentation map and status
- [`docs/PRODUCT_MASTER.md`](docs/PRODUCT_MASTER.md) — product-level decisions
- [`docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`](docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md) — canonical CLI specification
- [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) — target direct grammar
- [`docs/Data Relay Link CLI Information Architecture.md`](docs/Data%20Relay%20Link%20CLI%20Information%20Architecture.md) — CLI UX
- [`docs/CONFIGURATION_BUNDLE.md`](docs/CONFIGURATION_BUNDLE.md) — declarative / AI copy-paste contract
- [`docs/INSTALLATION.md`](docs/INSTALLATION.md) — Server/Agent installation and enrollment
- [`docs/UPGRADE.md`](docs/UPGRADE.md) — upgrade channels, migration, and rollback
- [`docs/REMOTE_ACCESS.md`](docs/REMOTE_ACCESS.md) — Remote Service and Remote Access operation
- [`docs/AI_ACCESS_MCP.md`](docs/AI_ACCESS_MCP.md) — MCP Server Settings, permissions and AI Access
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) — diagnosis and recovery guidance
- [`docs/CONTROLLED_EGRESS.md`](docs/CONTROLLED_EGRESS.md) — Internet Access behavior
- [`docs/SECURITY.md`](docs/SECURITY.md) — security boundaries
- [`docs/VERSION_POLICY.md`](docs/VERSION_POLICY.md) — version/release rules
- [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) — final stable gate
- [`docs/CONTROL_PLANE_ARCHITECTURE.md`](docs/CONTROL_PLANE_ARCHITECTURE.md) — internal architecture/history

## Non-goals

v2.4.0 does not require:

```text
Web UI
external database server
central SaaS control plane
HA database cluster
hundreds/thousands-host orchestration
VPN / full network overlay
SASE / SWG / CASB / DLP
TLS inspection
automatic firewall / DNS management
```

## Source Available license

**Data Relay Link is source available, not open source.**

See [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md) for the controlling terms and plain-language summary.

## Planned restricted-network Agent deployment

Owner-approved roadmap: mandatory Server-mediated Agent installation, dependency downloads, update and repair in both Direct and Enterprise single-443, regardless of Internet reachability. Reuse existing Controlled Egress under a short-lived enrollment/Agent grant when external dependencies are needed; optional Agent-local customer CONNECT proxy is independent. No external direct-download fallback or new public port. Existing package managers resolve dependencies; no new proxy engine, package catalog, mirror or cache. Direct and single-443 use configured existing endpoints; no OS-wide settings. See [Roadmap](docs/DATA_RELAY_ROADMAP.md) and [Installation](docs/INSTALLATION.md). Not yet fully implemented or qualified.

## Native Runtime architecture roadmap (expanded)

The [NRA-0–6 integrated roadmap](docs/DATA_RELAY_ROADMAP.md) retains the first-batch Rust Egress/MCP and POSIX runtime implementation and development package `c1414072`. Additional selected Rust work covers Egress connection setup, Management API transport, Agent communication, bounded File/Process Worker and FRP Access Plugin transport. Python retains control/identity/policy/durable state/nonce/audit authority, official FRP stays Go, and Shell/PowerShell installation/recovery and Windows Job Objects are preserved. Grant Relay and full Windows native executor are conditional. Complete all selected implementations together before integrated packaging, functional/security/performance tests and tuning; no extra public endpoints, permissions or release gate changes. This is development scope, not current installed feature or performance qualification.

## Unified Execution Identity (planned)

The 2026-12-16 UEI target applies the existing AI Access model to Server-self and Managed Hosts with one approved existing default OS account per host and optional alternatives. Normal AI tasks need no account parameter or per-operation approval. Unconfigured/unsupported AI execution must deny without disrupting Remote or Internet Access; root/SYSTEM is never implicit. Link is not IAM/PAM/PEDM, and shell commands have the selected OS account’s actual authority. This is planned, not installed support. See [Product Master](docs/PRODUCT_MASTER.md) and [UEI roadmap](docs/DATA_RELAY_ROADMAP.md).
