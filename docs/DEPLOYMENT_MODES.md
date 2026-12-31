# Deployment modes

`Data Relay Link` supports two server deployment modes. Direct mode is the
default and matches 2.0.0. Enterprise single-443 is optional. The current
development target is **2.4.0**. The documented stable baseline is **v2.3.0**.
**v2.2.1** is an older published release. **v2.3.1** was not manufactured.
The stable **v2.4.0** tag does not exist yet.

Remote Service ports stay **TCP/6000-6098** (1:1) in both modes.

**Public IP** is the default and primary infrastructure endpoint used for Relay Engine (FRP)
control identity (`FRP_PUBLIC_HOST`). An optional **public hostname** may be
configured as a user-facing DNS alias for Remote Services (SSH/HTTP/HTTPS/
custom TCP). When that hostname is configured, non-interactive Enrollment HTTPS
/ the allocator enroll URL prefers it (`FRP_ENROLLMENT_PUBLIC_HOST` derived from
the hostname). Operators may force enrollment via the public IP with
`FRP_ENROLLMENT_PUBLIC_HOST=<ip>`. Setting or unsetting the public hostname does
not move the Link Control path, frontend proxy configuration, or CA identity.
DNS records are managed outside Data Relay Link. Port-published HTTPS Services
remain TCP passthrough. Hostname-published HTTPS Services use the configured
web-publishing TLS mode, which terminates TLS on the Server by default.

An optional **bootstrap hostname** may be configured separately for the fixed
eight-character Zero-Touch entry target (`GET /<locator>`). That name is not the
Remote Service alias and is not the Private CA / Link Control identity. See
`docs/ZERO_TOUCH_REGRESSION_CONTROL.md`.

The addresses `203.0.113.10` and `192.0.2.50` are documentation-only (RFC 5737).


> **Native Runtime status:** The [NRA roadmap](DATA_RELAY_ROADMAP.md) records the selected source integrations at their approved hybrid boundaries. NRA-5A and NRA-4B are CLOSED/RETAIN. Direct and Enterprise single-443 public endpoints, TLS roles, configured CA/SNI, customer proxy and official FRP remain unchanged. Packaging, performance and installed qualification remain open.

## Which mode to choose

| Your situation | Mode |
| --- | --- |
| The Managed Hosts reach the Server on more than one TCP Port, for example inside your own network, and no AI client on the Internet is needed | Direct |
| Another service of the machine already uses TCP/443 | Direct, with another free Port for Link Control |
| The Managed Hosts may go out only by HTTPS on TCP/443 | Enterprise single-443 |
| ChatGPT or Claude connects through MCP | Enterprise single-443 |

These Ports are the ones on which Managed Hosts reach the Server: Link Control, and enrollment and management. A published
service such as SSH or RDP is something else. In both modes it gets a Port of its own on the Server (TCP/6000-6098) for the
people who connect to it; a Managed Host never needs that Port.

A new installation checks the Ports before it changes anything. When another program uses one of them, it says which
program and which Port, and what can be done: take another Port, choose Direct, or free the Port yourself and run the
installation again. It never stops an existing service. Without a terminal, set the Port of the variable that the message
names, such as `FRP_CONTROL_LISTEN_PORT`.

The mode can be changed later with the procedure under "Migration" below.

## Why single-443 exists

Some enterprise networks allow TCP to a non-standard port but reset TLS
ClientHello there (DPI / TLS inspection limited to TCP/443). Observed symptom:

```text
# Transport-only diagnostic. This is NOT a trust-validating test.
nc -vz server 6099          # TCP connect succeeds
# The following may be used only to observe the reset; it does not pin the CA:
# curl -vk https://server:6099/ca.crt
# Connected … TLS ClientHello sent … Connection reset by peer
```

Do **not** use `curl -k` / `curl -vk` as a production verification flow.

The same Link Server on TCP/443 from an unrestricted Internet host completes
TLS 1.3. Server tcpdump may show the client RST arriving before any TLS
payload, so the handshake never reaches the Link Server.

**Do not** “fix” this by serving enrollment over plain HTTP, disabling
certificate verification, moving TLS to another arbitrary non-standard port,
or using `curl -k` in production. Use Enterprise single-443 mode so public TLS
stays on TCP/443.

Direct mode remains valid for hosts that are not behind that class of filter.

## Direct mode (default)

```text
Internet
   |
   +-- TCP/443  --> Link Control (native TLS of the Relay Engine, token)
   +-- TCP/6099 --> enrollment HTTPS (project CA)
   +-- TCP/6000-6098 --> Remote Services
```

Non-interactive:

```bash
FRP_PUBLIC_HOST=203.0.113.10 \
FRP_DEPLOYMENT_MODE=direct \
sudo bash install-server.sh
```

Public inbound: TCP/443, TCP/6099, TCP/6000-6098 (Remote Services), TCP/6200-6299 (Fixed TCP), and TCP/80 when
hostname publishing is used (HTTP names, redirect, HTTP-01). TCP/6102 only for hosts that use Internet Access
through this Server. TCP/22 is optional for
server administration.

## Enterprise single-443 mode

```text
Internet
   |
   TCP/443  HTTPS / WSS frontend (nginx, project CA)
        /                          \
       /                            \
enrollment HTTPS                 Link Control over WSS
127.0.0.1:6099                   path /~!frp
                                 |
                                 v
                           frps backend
                           127.0.0.1:7000
                           proxyBindAddr 0.0.0.0
                                 |
                          TCP/6000-6098 services
```

Public inbound: **TCP/443** (enrollment and management HTTPS + Link Control over WSS), **TCP/80** when hostname publishing is used (HTTP names, redirect, HTTP-01), **TCP/6000-6098** (Remote Services), and **TCP/6200-6299** (Fixed TCP). TCP/6102 is needed only by hosts using Internet Access through this Server. The allocator backend (default 6099) and Link Control backend (default 7000) must not be published.

For AI Access, the single443 frontend also routes the configured public MCP TLS hostname to the MCP Server on loopback; see [AI_ACCESS_MCP.md](AI_ACCESS_MCP.md). Direct mode cannot expose public MCP through its Link Control listener. The source-integrated Rust-native MCP service changes the loopback backend only, not public hostname, certificate lifecycle, FRP/WSS, allocator or unrelated virtual hosts; installed and four-client qualification remain open. Verify those paths and certificate selection together during UMCP upgrade and rollback.

Non-interactive:

```bash
FRP_PUBLIC_HOST=203.0.113.10 \
FRP_DEPLOYMENT_MODE=single443 \
sudo bash install-server.sh
```

The published prior-stable bootstrap is the immutable `v2.3.0` tag. The v2.4.0 candidate uses an exact 40-character commit SHA until that stable tag exists. Do not install from mutable `main`, and do not use a future `v2.4.0` tag URL before the tag is created.

```bash
curl -fsSL \
https://raw.githubusercontent.com/datarelay-labs/datarelay-link/v2.3.0/dist/bootstrap-server.sh \
| sudo bash
```

On a TTY the installer explains both modes by network and purpose and asks. When TCP/443 is in use it says by what, and
offers the choice again.

Agent install commands generated by the Data Relay Link Zero-Touch enrollment path use
`allocator_public_url` (for example `https://203.0.113.10/enroll`). Enrollment
returns `frp_transport=wss` so the Agent writes `transport.protocol = "wss"`
and pins `transport.tls.trustedCaFile` to the stored CA of the Link Server. Operators
do not type WebSocket paths or backend ports.

## Mandatory Agent installation egress and optional customer proxy (owner 2026-12-12; target)

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

Deployment mode is a Server property; customer proxy is independently optional per Agent. Direct normally uses the native TLS of the Relay Engine on 443 and management HTTPS on 6099 (or configured ports); single-443 uses HTTPS/WSS on 443. Bootstrap, installer/update, management and control must consistently use the configured authority and selected customer CONNECT proxy, if any. The customer proxy connects to DRLink, not to upstream repositories. Existing published Remote Service endpoints and operator-side access remain unchanged.

For dependency download, reuse the existing Controlled Egress engine via a scoped enrollment/update grant; no new reverse relay, policy engine or public port. Plain proxy environment variables do not chain two proxies. Test both native FRP TCP and WSS through actual CONNECT proxies; a proxy may reject native TLS, nonstandard ports or long-lived tunnels. Single-443 may be needed for a strict 443-only customer; no automatic mode switch or direct fallback, and no TLS trust downgrade. Existing independently configured entry/control hostnames must be checked: a single FQDN claim requires all advertised Agent endpoints to use the configured customer-facing FQDN. Preserve operator-side published Remote Service ports and separately configured ordinary Internet Access.

## Frontend choice

Compared for this project: nginx, HAProxy, Caddy.

| Criterion | nginx | HAProxy | Caddy |
| --- | --- | --- | --- |
| Distro packages (Ubuntu/Debian/RHEL/AL2 extras) | Yes | Yes (HAProxy 1.5 on AL2 is old) | Unreliable |
| Isolated config + dedicated systemd unit | Yes | Yes | Yes |
| Long-lived WebSocket timeouts | `proxy_read_timeout` | `timeout tunnel` | Yes |
| Private CA (no automatic public ACME) | Explicit | Explicit | Fights the model |
| Path `/~!frp` (constant of the Relay Engine (FRP) 0.72.1) | Exact `location` | ACL path | Yes |

**nginx** is used because it is present as `nginx` on the supported package
managers, WebSocket reverse-proxy behaviour is stable, and a **dedicated**
unit with `/etc/drlink/frontend.conf` does not take over distro
nginx sites. Direct mode does not install or enable this unit.

The frontend is not the distro `nginx.service`. Uninstall removes
`drlink-frontend.service` and does not purge the nginx package.

If the installer added the nginx package, it stops and disables distro
`nginx.service` so the package manager autostart does not bind TCP/80.
A pre-existing active or enabled `nginx.service` is a conflict: single-443
fails before changing a working Direct deployment. A pre-existing inactive
and disabled `nginx.service` is left that way. Reinstall of an existing
single-443 tree is idempotent and does not treat `drlink-frontend.service` as
the distro unit. Uninstall never enables or starts distro `nginx.service`.

## TLS termination (single-443)

- Agents open TLS to public TCP/443 (looks like HTTPS).
- nginx presents the existing project `server.crt` / `server.key` under the
  existing private CA.
- The enrollment and management paths of the Agents (`/ca.crt`, `/healthz`, `/enroll...`, `/bootstrap/...`, `/v1/...`,
  `/i/...`, `/artifacts/...` and the eight-character entry address) are an nginx allowlist proxied to
  `https://127.0.0.1:<allocator_listen>` with `proxy_ssl_verify on`, the project CA, and `proxy_ssl_name localhost`.
  nginx `proxy_ssl_verify` does not reliably match iPAddress SANs, so the loopback backend is verified as
  `DNS:localhost` (present on every project leaf). The public certificate identity for clients is unchanged. Other
  paths return 404.
- `GET /~!frp` is the Relay Engine (FRP) 0.72.1 WebSocket path (`FrpWebsocketPath`), matched
  with an exact `location =`. After HTTP Upgrade, nginx proxies to
  `http://127.0.0.1:<frp_control_listen>`. Management POST `/enroll` never
  reaches frps.
- frps backend has `transport.tls.force = false` because the connection from
  nginx is already-decrypted HTTP Upgrade. The backend listens on 127.0.0.1
  only. Link Control token authentication is unchanged.
- frpc uses `transport.protocol = "wss"` plus `transport.tls.trustedCaFile`
  pointing at `/etc/drlink/allocator-ca.crt` (same pin as allocator
  HTTPS). There is no fallback to `websocket` without TLS.

First enrollment still:

1. GET `/ca.crt` (no `--cacert` yet; the stored CA file does not exist)
2. verify `FRP_ALLOCATOR_CA_SHA256` against the canonical DER of the **CA**
3. store `allocator-ca.crt`
4. subsequent enrollment and management HTTPS uses `curl --cacert` with that stored CA

Frontend and allocator leaves are both issued by that CA. The fingerprint is
not the leaf. This is not TOFU.

## Relay Engine (FRP) 0.72.1 facts used (not guessed)

From tagged v0.72.1 source and `conf/frp{c,s}_full_example.toml`:

- `transport.protocol`: `tcp`, `kcp`, `quic`, `websocket`, `wss`
- WebSocket path is **not** configurable; it is `/~!frp`
- Default `transport.tls.enable = true` and `disableCustomTLSFirstByte = true`
- `transport.tls.trustedCaFile` is the documented custom-CA key
- `bindAddr`, `bindPort`, `proxyBindAddr` exist on the server
- `transport.tls.force` rejects non-TLS on `HandleListener`; plaintext WS
  from nginx therefore requires `force = false` on the localhost backend
- Token auth is independent of the transport

This mode needs no other Relay Engine (FRP) version than the direct mode.

## Migration (Direct → single-443)

This is a **maintenance-window cutover**, not zero-downtime.

For the v2.4.0 target, a deployment-mode change preserves the embedded SQLite
control plane (`/var/lib/drlink/drlink.db`), Managed Host/Agent identities,
Remote Services and port reservations, PKI/transport secrets, enrollment state,
and configuration revisions. The installer must not reset the control database.

Historical pre-v2.4 releases used JSON registry/schema-v2 state; any supported
upgrade from those immutable releases must migrate that state into SQLite before
it is retired. JSON is never kept as a second authoritative store.

Existing Direct-mode Agents speak the native TLS of the Relay Engine on TCP/443. After cutover
they must speak WSS to nginx on TCP/443. Agent connection settings are supplied
by enrollment; `system synchronize` reconciles Remote Services but does not
change the configured connection transport. Do not expect synchronization alone
to convert a Direct-mode Agent to single-443.

A pre-2.1 `config.json` that omits `deployment_mode` is treated as Direct.
Re-running with `FRP_DEPLOYMENT_MODE=single443` is a mode switch and still
requires `FRP_CONFIRM_MODE_SWITCH=yes` (or `SWITCH` on a TTY). A genuine
fresh install with no `config.json` does not require that confirmation.

Recommended sequence:

1. Upgrade Agent software to the supported target version while the server is still Direct
   (`sudo drlink system update product`). This does not re-enroll or change ports.
   Export each Agent's desired Remote Service configuration with
   `sudo drlink system export configuration agent.yaml` before planning its reinstall.
2. Schedule a window. Re-run the server installer with
   `FRP_DEPLOYMENT_MODE=single443` and `FRP_CONFIRM_MODE_SWITCH=yes`
   (or type `SWITCH` on a TTY).
3. Re-enroll Agents using the selected mode's generated installer instructions:
   create a code on the Server with `sudo drlink set enrollment manual`,
   then follow the Agent uninstall/reinstall lifecycle in [INSTALLATION.md](INSTALLATION.md).
   An existing Agent must explicitly confirm `sudo drlink system uninstall` before
   the generated first-time installer can run. Uninstall removes local enrollment
   credentials and configuration, among them the key that identifies the Agent. A Zero-Touch command
   never replaces the key of a Managed Host that exists; the code of a manual enrollment does. Do not
   remove the Managed Host first: that releases its public ports. On Windows only the non-secret persistent machine
   binding remains outside the Agent root to support re-enrollment to the same
   Managed Host ID. It does not retire Server Managed Host records or reservations.
   Review and reapply the exported desired configuration through the new Agent's
   ConfigurationBundle workflow, then run `sudo drlink system synchronize` to
   reconcile its Remote Services. Do not assume an unchanged identity or endpoint
   without checking the resulting Managed Host and Remote Service state.
4. Confirm `sudo drlink show status` / `sudo drlink system diagnostics` on the Server and Agent Hosts.

Rollback of a failed cutover restores the previous `frps.toml` when the
frontend config is invalid or `drlink-frontend` fails to start, then restarts
frps. A completed cutover is reversed by reinstalling with
`FRP_DEPLOYMENT_MODE=direct` and `FRP_CONFIRM_MODE_SWITCH=yes`, then repeat the
explicit Agent enrollment/reinstall workflow for Direct-mode connection settings.

## Firewall notes

The installer does **not** change OCI Security Lists, AWS security groups,
UFW, firewalld, or host iptables.

Direct mode public inbound: **TCP/443**, **TCP/6099**, **TCP/6000-6098** (Remote Services), **TCP/6200-6299** (Fixed TCP).
Single-443 public inbound: **TCP/443**, **TCP/6000-6098**, **TCP/6200-6299**. In both modes **TCP/80** is needed when hostname publishing is used (HTTP names, redirect, HTTP-01 certificates), and **TCP/6102** is needed only by
hosts that use Internet Access through this Server; permit it from their addresses only. Do not publish the allocator
backend of single-443 (default 6099) or the Link Control backend (default 7000).

Some OCI Ubuntu images ship iptables INPUT with SSH ACCEPT and a catch-all
REJECT that is **not** UFW. Opening the public ports above in the cloud
security list is not enough if that host filter remains. Do not flush OCI
metadata / link-local / block-volume rules. Add explicit ACCEPT rules for the
public ports this mode documents, or use the image’s supported firewall tool.

`drlink system diagnostics` classifies `TLS_RESET` when TCP works but TLS is reset, and
points at single-443 rather than HTTP downgrade.

## Configuration fields

Stored in `/etc/drlink/config.json`:

| Field | Direct | single-443 |
| --- | --- | --- |
| `deployment_mode` | `direct` | `single443` |
| `frp_transport` | `tcp` | `wss` |
| `listen_host` | `0.0.0.0` | `127.0.0.1` |
| `frp_control_bind_addr` | `0.0.0.0` | `127.0.0.1` |
| `frp_proxy_bind_addr` | `0.0.0.0` | `0.0.0.0` |
| `frp_control_public_port` | 443 default | same public port as allocator |
| `frp_control_listen_port` | usually 443 | default 7000 (localhost) |
| `allocator_public_port` | 6099 default | same as control public |
| `allocator_listen_port` | 6099 | 6099 on localhost |
| `allocator_public_url` | `https://host:6099/enroll` | `https://host/enroll` |

Environment: `FRP_DEPLOYMENT_MODE=direct|single443`,
`FRP_CONFIRM_MODE_SWITCH=yes` for a non-interactive mode switch.
Internal backend ports can be overridden with the existing
`FRP_CONTROL_LISTEN_PORT` and `FRP_ALLOCATOR_LISTEN_PORT` variables.
The WebSocket path is not an installer setting.

## UEI independence of deployment topology (target)

Direct and single-443 transport choices remain unchanged. For either mode, UEI account eligibility is local to the actual execution target and never inferred from a Relay route, service account or connectivity. Missing/unsupported execution configuration denies AI execution without disabling Remote/Internet Access. No additional public listener or authorization system is introduced.
