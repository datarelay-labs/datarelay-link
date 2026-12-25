# Data Relay Link — Internet Access / Controlled Egress

> **Document role:** Protocol and security behavior for the Internet Access plane
> **Status:** v2.4.0 target architecture; implementation qualification pending
> **Policy model:** deny-by-default WHITELIST Internet Access policy using the shared v2.4 control plane
> **Public SSOT:** `PRODUCT_MASTER.md` + `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`


## Unified Native Egress data plane (NRA-1 / NRA-1A)

The first-batch candidate `c1414072` integrates the existing bounded Rust async Worker, private descriptor handoff, native public TCP accept and bounded HTTP framing/exact body/spool I/O. HTTP forwards one framed request and hands off the response direction; CONNECT and Fixed TCP hand off duplex streams. The legacy mode remains the installed default/explicit rollback; worker selection verifies trusted packaged assets and fails closed. This is source/package evidence, not installed qualification.

The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) requires NRA-1A to complete bounded asynchronous validated-IP connection racing (replace per-candidate Python threads and polling), cancellation/loser closure and CONNECT ClientHello framing/parsing work in the existing runtime. DNS/SSRF and canonical hostname/SNI binding, policy/revision/revocation, exact connected kernel peer and audit remain Python authority. Preserve all request/body/spool limits, TLS passthrough and protocol semantics; no re-resolution, implicit fallback or new public listener. Management TLS Installation Grant Relay stays on its current path unless the conditional NRA-5A design preserves its existing grant/trust/endpoint contracts. Qualify actual full-path TCP/TLS CPU/GiB, throughput, latency and failure cases only after expanded implementation; historical relay-only metrics are not installed capacity.

## 1. Purpose

Internet Access is Data Relay Link's controlled outbound connectivity plane.

It allows protected/restricted hosts to reach only explicitly approved Internet destinations through a Data Relay Link server.

`Controlled Egress` remains the technical capability name. The normal CLI/resource name is `Internet Access`.

## 2. Base flow

```text
Protected host
    ↓
HTTP_PROXY / HTTPS_PROXY
    ↓
Data Relay Link Internet Access gateway
    ↓
source + destination + protocol/port policy
    ↓
approved Internet destination
```

The base HTTP/HTTPS path remains agentless on the protected host.

### 2.1 Protected-host proxy configuration

The normal user journey is to configure standard application proxy settings on the protected host to point at the Data Relay Link Internet Access endpoint. Data Relay Link must not require its Remote Access Agent on that host merely for HTTP/HTTPS Internet Access.

Representative shell configuration uses a dedicated subshell/process so test proxy variables cannot leak into the operator's parent shell:

```bash
(
  export http_proxy=http://<DRLINK_SERVER>:<INTERNET_ACCESS_PORT>
  export https_proxy=http://<DRLINK_SERVER>:<INTERNET_ACCESS_PORT>
  export HTTP_PROXY="$http_proxy"
  export HTTPS_PROXY="$https_proxy"
  proxy_bypass="${no_proxy:-}"
  if [ -n "${NO_PROXY:-}" ]; then
    proxy_bypass="${proxy_bypass:+${proxy_bypass},}${NO_PROXY}"
  fi
  proxy_bypass="${proxy_bypass:+${proxy_bypass},}127.0.0.1,localhost"
  export no_proxy="$proxy_bypass"
  export NO_PROXY="$proxy_bypass"

  # Run the proxy-aware application workflow here.
)
```

Merge and preserve the pre-existing `no_proxy` and `NO_PROXY` bypass entries needed for management endpoints or internal services, append localhost, then export the same merged list under both casings so application precedence cannot drop an existing bypass. A dedicated subshell/process is mandatory for shell-based qualification probes; never export the test proxy variables directly into a long-lived operator/test shell. Process exit or interruption therefore leaves the parent's six proxy/bypass variables unchanged.

Applications that use an application-specific standard proxy setting may use that instead, but it must resolve to the same Data Relay Link endpoint. Prefer process-scoped or temporary test configuration. If qualification changes persistent application proxy configuration, capture the pre-test value/state and restore it exactly (or remove the test-only override when none existed) before the scenario can PASS. For APT, prefer a temporary `APT_CONFIG` plus temporary source/list/cache paths; only modify persistent `Acquire::http::Proxy` / `Acquire::https::Proxy` configuration when necessary, and then restore the prior bytes/absence during cleanup.

A per-command proxy override such as `curl -x ...` is useful for diagnostics, but it is not sufficient evidence that the protected-host user workflow works as designed.

### 2.2 Planned installation/update use of the existing engine (owner 2026-12-11)

Keep the base agentless HTTP/HTTPS product and its source selectors unchanged. The Agent installer must reuse the same Egress engine when external dependencies are needed in either deployment mode through a separately authenticated, time-bounded installation grant. Before Agent installation, the valid Bootstrap/Enrollment flow obtains this grant; an installed Agent update uses its existing authenticated identity. Grant scope is installation repository FQDN/port and lifetime only; no package-by-package engine. Ordinary source-IP rules, user policy and default DENY are not relaxed, and shared NAT/customer Proxy IP is never sufficient to identify a grant holder. Existing FQDN, SNI/CONNECT, DNS, SSRF and revalidation protections apply. HTTPS CONNECT does not prove file/package purpose; destination restrictions and short lifetime bound this deliberate limitation.

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

Use existing management HTTPS ingress in either deployment mode and a minimal transport to the existing engine, proven with an actual customer CONNECT proxy when configured. No separate reverse file relay or new public forward proxy listener. The native package manager owns dependency selection and metadata/signature validation. Apply relay settings only to installer-owned download processes; ordinary apps, user Internet Access and local services are unaffected. Revoke and close temporary sessions on completion, cancellation, expiry or revocation. Do not fall back to direct external downloads. The actual data connection must authenticate the grant, not merely the grant creation request; server-authorized repository scope and existing protections apply to each connection. Installation grant is independent of ordinary Internet Access activation or policy mode and must not alter that policy. **Implementation gap (PR #344, inspected 2026-12-12 at `7db0fc9e`):** Server-local Agent/FRP artifacts and enrolled product update already exist. The signed Agent grant API and shell helper exist but the dependency installer does not call the helper; pre-enrollment authorization without Python is missing. The current grant returns the existing HTTP Egress listener and creates observed-source-IP Internet Access rules; these are not a qualified same-management-endpoint transport or per-session authorization across shared NAT. The API accepts repository endpoints from the caller, and currently requires WHITELIST mode. Resolve these gaps in the existing IE-1/IE-2 work, not by enabling ordinary Internet Access or exposing another port. No runtime or E2E completion is inferred from this design.

See roadmap IE-1/2 and deployment modes; this is planned, not yet supported.

### 2.3 Implemented grant API and Agent helper (IE-1/IE-2)

Installation and update downloads reuse the existing Egress engine through a short-lived, scoped grant. There is no second proxy, no package mirror or cache, and no new public port.

An enrolled Agent opens and closes a grant over the existing signed management channel:

```text
POST /v1/install-grant        {"repositories": ["archive.ubuntu.com:80"], "lifetime_sec": 900}
POST /v1/install-grant/close  {"grant_id": "ig_..."}
```

Both operations carry the standard management signature, timestamp and nonce, so an unsigned or replayed request is refused and changes nothing. The Server binds the grant to the Agent identity that signed the request and to the source address it actually observed; a grant cannot be closed by another identity.

A grant is stored in the authoritative Internet Access policy (section 3), not in `egress-control.json`: for each requested repository endpoint the Server creates one run-owned Host object for the observed `/32` source, one exact-FQDN object, and one enabled allow rule (`igrant-<id>-<n>`, tcp, port 80 or 443), plus a `0600` record in `install-grants.json` beside the control database. Rules are enabled last, so a partly built grant never allows traffic, and the policy mode is never changed: a grant is refused unless Internet Access is already in WHITELIST mode. Every other destination, port, protocol and source stays at the engine's default DENY. One holder has at most one active grant, grants expire (default 900 s, maximum 3600 s), and expiry, completion, cancellation or revocation removes the grant's own rules and objects; expired grants are closed by the next signed management request (at most every 15 s) and when a new grant is opened. Existing objects and rules are never modified.

This section describes the grant API and Agent helper only. The Server API and Agent-side helper (`frp_client_install_grant_run`, which opens a grant, runs one command with the endpoint as its process environment and closes the grant) are implemented and tested. The installer and update flows do not call the helper yet; wiring it into the package-manager steps is the planned IE roadmap item in section 2.2 and has not been run on a real restricted network.

The Agent uses the grant only for installer-owned download processes: the response carries the Server's existing Egress listener endpoint, which is applied as process environment for those commands and nothing else. No OS-wide proxy setting is written, the endpoint never carries credentials, and a refused or unusable grant stops the download instead of falling back to a direct route.

#### Installation grant store lock

Grant record reads and read-modify-write operations share one private lock across
Server workers. Waiting to acquire it is bounded to 10 seconds; this is not a
maximum hold duration. Once acquired, the lock covers local grant-store I/O and
the corresponding Internet Access database changes or cleanup. Opening a grant
accepts at most eight repository endpoints, and the critical section makes no
network calls. SQLite busy waits are bounded to 5 seconds per database lock
acquisition. There is no separate hard wall-clock hold deadline: releasing a
lock while policy and grant records are being changed would be unsafe, and OS
scheduling or storage stalls can extend the hold.

A lock-file symlink or unsafe path is refused. Temporary resource pressure while
opening the store lock maps to HTTP 503 with `error_class=SERVER_BUSY`, so
callers can retry shortly. This does not relax Internet Access policy or leave a
partial grant.

## 3. Policy authority

The authoritative policy is not `egress-control.json`.

v2.4.0 target authority:

```text
/var/lib/drlink/drlink.db
```

Internet Access uses Network Objects/Groups and Service Objects/Groups with a dedicated fail-closed WHITELIST policy contract.

Semantics:

```text
No Policy / No Rules -> DENY
WHITELIST + matching enabled Rule -> ALLOW
WHITELIST + no match -> DENY
Enforcement DISABLED -> DENY ALL
Unsupported/invalid mode -> DENY
```

BLACKLIST is not a supported Internet Access mode in v2.4. Rules are not ordered and do not carry per-rule ALLOW/DENY actions. Disabling enforcement preserves the configured Mode/Rules but shuts the plane fail-closed instead of opening it.

## 4. Destination types

Supported target architecture:

```text
FQDN
public Host IP
public CIDR
compatible Object Group
```

FQDN remains the preferred mode for services whose addresses change through DNS/CDN infrastructure.

A public IP/CIDR rule is explicit policy, not a bypass around FQDN security.

Runtime security order for Internet Access:

```text
parse request
→ canonicalize authority (hostname or IP literal)
→ resolve once if hostname
→ validate candidate IP safety (any unsafe ⇒ deny all)
→ evaluate canonical Internet Access policy using hostname + candidate IPs
→ connect only to the authorized candidate set (no re-resolve)
```

The selected Rust migration is limited to the post-authorization bidirectional
TCP relay. Python remains authoritative for request parsing, identity, policy,
DNS/SSRF validation, exact-IP connection setup, session generation and audit.
The Rust relay receives only the already-authorized client/upstream sockets and
calls back into Python for periodic reauthorization. In automatic mode, an
unavailable native library selects the existing Python relay before socket
handoff. Explicit Rust selection fails closed when the library is unavailable.
Control callback failure or policy revocation closes the active stream. A
session is never replayed through the Python relay after native handoff. The
scoped `DRLINK_EGRESS_RUNTIME=python` setting selects the known Python rollback
path before a new session starts; it does not weaken authorization.

The Linux x86_64 and ARM64 Agent and Server bundles ship the pinned Rust
egress library under their target-specific `native/` directories; the Apple
Silicon Agent bundle ships the macOS library under
`native/aarch64-apple-darwin/`. Each build record
includes the source HEAD, Rust 1.75.0, linker, Cargo.lock digests, and library
digests. Runtime discovery is target-specific; `auto` selects Rust when the
packaged asset loads and keeps the Python relay available for rollback. Linux
ARM64 packaged egress remains under qualification.

Each direction uses a fixed 256 KiB queue with 64 KiB read chunks. The relay
continues reading after a socket hangup until `recv` reaches EOF, so queued
payload drains before half-close propagation. A descriptor with no remaining
read or write work is excluded from `poll`, preventing a persistent hangup from
spinning while the opposite direction is backpressured.

A CIDR/IP destination rule may authorize a hostname when a validated resolved
address falls inside that selector. Authorization of one candidate never widens
authorization to other candidates outside the allowed IP/CIDR scope.

FQDN rules continue to authorize the requested hostname's validated address set.
FQDN rules never authorize a direct IP literal merely because DNS for that FQDN
could produce the address.

Internet Access v2.4 has a TCP/HTTP/HTTPS CONNECT datapath only. UDP Service
Objects cannot be selected by Internet Access.

## 5. Source types

Internet Access Source accepts context-valid Host/Network Objects and compatible Object Groups.

The base agentless HTTP/HTTPS proxy observes network source identity. Per-host cryptographic identity is not invented where the protected application is simply using a standard proxy.

A Managed Host source selector is therefore address-backed, not cryptographic. It matches only when the proxy peer source IP equals an eligible active address reported for that Managed Host. Because Internet Access is WHITELIST-only, an unprovable or NAT-translated Managed Host source does not match and is denied. Use an IP/CIDR selector for the proxy-visible source when that topology must be represented explicitly.

## 6. HTTP

For approved HTTP requests:

1. Parse the absolute target safely.
2. Canonicalize the host.
3. Match source/destination/protocol/port policy.
4. Resolve and validate destination when DNS is required.
5. Connect only to a validated address.
6. Relay application traffic without expanding authorization beyond the matched rule.

Malformed or ambiguous requests fail closed.

## 7. HTTPS CONNECT

For HTTPS proxying:

```text
Application
  ↓
CONNECT approved.example.com:443
  ↓
Data Relay Link policy + DNS/security validation
  ↓
validated exact destination IP
  ↓
end-to-end TLS between application and destination
```

Base Internet Access does not terminate application TLS.

HTTP CONNECT on this proxy is the HTTPS path: after connection establishment,
the application must send TLS with the destination identity required by
section 8. A `200 Connection Established` response is not authorization to send
arbitrary non-TLS application bytes; an unbound stream is denied. The separate
Fixed TCP listener target described in section 17 would use TCP relay semantics,
not HTTP CONNECT. A Fixed TCP Remote Service is a current Remote Access endpoint;
its successful traffic does not qualify a future outbound Internet Access listener.

## 8. SNI / host binding

Where the implementation can observe TLS SNI for CONNECT validation, the requested CONNECT host and observed SNI must not be allowed to diverge in a way that bypasses destination policy.

If the implementation cannot safely bind the request to the expected destination identity, fail closed.

The Agent's proxy route probe opens and closes an FRP `CONNECT` tunnel without
sending a TLS ClientHello. The gateway therefore records a
`POST_CONNECT_TLS_IDENTITY_DENY` for that probe and closes it, as required by
the fail-closed identity check. A later real FRP connection sends its TLS
ClientHello and is evaluated against the expected SNI. Operators can see this
probe DENY beside a successful route check; it is expected probe traffic and
does not indicate that the TLS identity policy was relaxed or bypassed.

## 9. ECH

If Encrypted ClientHello prevents required destination/SNI validation in a security path that depends on it, the connection must not silently bypass the check. The implementation may deny the affected connection unless another verified binding mechanism is available.

The Egress refuses every TLS start with the ECH extension, also when a browser sends it only as a placeholder
("GREASE"). The browser shows a closed connection although `test internet-access` allows the destination. The
connection log then says `"tls_problem": "ECH present"`. Switch it off for browsers behind this Egress:

| Browser | Policy |
|---|---|
| Chrome, Edge | `EncryptedClientHelloEnabled` = false |
| Firefox | `DisableEncryptedClientHello` = true |

## 10. DNS resolution

Destination DNS is resolved by the Data Relay Link server for policy/security decisions.

Preferred sequence:

```text
resolve
→ validate every candidate IP
→ select a validated exact IP
→ connect to that exact IP
```

Policy validation and connection must not use unrelated DNS resolutions that permit rebinding between check and use.

## 11. SSRF and special-address protection

Internet Access must reject unsafe destinations by default, including as applicable:

```text
loopback
private/RFC1918 where the Internet plane must not reach private targets
link-local
multicast
reserved/special-use
IPv6 loopback/link-local/ULA where unsafe
cloud metadata endpoints
169.254.169.254
```

Example:

```text
allowed.example.com
→ DNS returns 169.254.169.254
→ DENY
```

The exact special-address classification must use maintained platform/library semantics and regression tests.

## 12. DNS rebinding resistance

A host that resolves to an allowed public IP during policy evaluation and then to a blocked local address during connection must not succeed.

The validated address is the address actually connected to.

## 13. FQDN canonicalization

At minimum normalize/validate:

```text
case
trailing dot
IDNA/Punycode handling
empty labels
invalid labels
wildcard boundary semantics
public suffix safety where wildcard rules are supported
```

Ambiguity fails closed.

## 14. IP literals

Direct IP literals are allowed only through explicit Host/public Network policy and corresponding safety checks.

An IP literal does not inherit an FQDN allow merely because DNS could map that FQDN to the IP.

Loopback, private, link-local, metadata, multicast, reserved, and other unsafe
literals remain denied regardless of policy.

## 15. Protocol and port

Rules match protocol/port explicitly.

Examples:

```text
HTTPS/443
HTTP/80
TCP/443
```

A destination Object alone never implies all ports.

## 16. Wildcards

If controlled FQDN wildcard support is retained, it is narrow and boundary-aware.

Acceptable concept:

```text
*.githubusercontent.com
```

Unsafe broad forms such as generic public-suffix-wide authorization are rejected.

## 17. Fixed TCP outbound listener — unqualified architecture target

The controlling public product contract (PRODUCT_MASTER.md sections 13 and 28, CLI Master section 9) defines Fixed TCP as a Service Object subtype and allocates its external endpoint when a Remote Service uses that subtype. The public Internet Access surface is the TCP/HTTP/HTTPS CONNECT policy and proxy path. A separately provisioned outbound listener for proxy-unaware applications is an architecture target, not a currently qualified or advertised independent public resource. Internal runtime/legacy CRUD is not a supported provisioning surface. This does not remove or weaken any existing runtime security checks.

If a candidate advertises such an outbound listener or exposes a supported public provisioning journey, U-012 must exercise its actual allowed and denied traffic; absence or failure of a claimed path is a finding. Otherwise record its applicability based on the current public catalog and the governing contract, and exercise the other U-012 paths. Do not use obsolete commands, fabricate listener configuration, or substitute inbound Remote Access traffic.

The intended outbound listener would support approved applications that cannot use HTTP/HTTPS proxy semantics.

It must reuse the same Internet Access authorization authority and may not maintain an independent permissive destination list.

Conceptual flow:

```text
protected host
→ Data Relay Link fixed listener
→ source authorization
→ configured destination Object / protocol / port
→ validated destination
→ TCP relay
```

Fixed TCP cannot bypass unsafe destination checks or the effective Internet Access policy outcome.

## 18. Rule timing

Canonical behavior:

> **Policy changes apply immediately to new connections.**

An existing established proxy/TCP connection is not implicitly terminated solely because a later policy edit would deny a new connection.

## 19. Rule creation safety

Internet Access Rules have no position or priority. The first Rule must specify
`mode whitelist`; later Rules may omit the already configured mode. A guided
workflow reviews activation, while a complete one-shot form specifies `enabled`
or `disabled` explicitly.

Creating, editing, enabling, or disabling a Rule runs:

```text
context validation
policy-impact analysis
confirmation for calculated access widening or material narrowing
```

For an enabled WHITELIST Rule, a provable subset of the same selector leaf
references (for example, Group to one of its members) cannot broaden access and
needs no confirmation by itself. This membership proof does not equate differently
named objects with different traffic domains. Other replacements receive a
conservative selector-membership review: unproven traffic directions are UNKNOWN.
A proven membership expansion cannot narrow matches, even if broadening remains
unknown because the added leaves overlap existing matches.

Impact metadata is structured. Each of `access_broadened` and `access_narrowed`
is independently `true`, `false`, or `null` (UNKNOWN). Bundle aggregation gives
definite `true` priority over UNKNOWN; UNKNOWN wins only when no definite `true`
exists for that direction; otherwise the result is `false`. Warning strings are
presentation, not inputs to classification. Consumers must use the authoritative
`requires_confirmation` field for admission and must not interpret `null` as
`false` or as proof that access is unchanged. Enforcement is unaffected.

## 20. Object changes

Network/Service Object or Group mutation can change Internet Access without
changing a Rule. Referenced-object edits receive the same security-impact review.

Example:

```text
external2 before:
  google.com
  naver.com

after:
  google.com
  naver.com
  openai.com
```

If an enabled WHITELIST Rule references the Network Group `external2`, adding
`openai.com` can broaden access and requires impact analysis/confirmation.
Removing an actually authorized destination can materially narrow access and
also requires confirmation. Safe creation and no-change paths need no extra
confirmation; cancellation preserves state.

## 21. Overlapping Rules

Overlapping Rules are valid and are evaluated without ordering. An enabled
WHITELIST Rule matching the source, destination, and Service authorizes that
request, subject to the independent DNS/transport security checks. Effective
authorization is the union of enabled Rule matches. There are no per-rule DENY
actions or later Rules that override an earlier match.

Example:

```text
allow-web    internal1 → external2 → https    enabled
allow-openai internal1 → openai    → https    enabled
```

If `openai` is also a member of `external2`, either matching Rule can authorize
it. Disabling or deleting `allow-openai` does not deny that destination while
`allow-web` still authorizes it. Review every matching Rule and Group membership
before changing access; use the policy test to inspect the resulting matches.
No Policy, no matching enabled Rule, or disabled enforcement means DENY.

## 22. Test/explain

Use existing Network Object/Group and Service Object/Group names. Inspect them
with `show network-objects`, `show network-groups`, `show service-objects`, and
`show service-groups`; `show internet-access` lists the current policy. For this
example, `protected-host` is a valid source, `google` is an FQDN destination
Network Object for `google.com`, and `https` is a TCP Service Object on port 443.
Internet Access destinations cannot be Managed Hosts; UDP Services are rejected.

Canonical example using those names:

```text
test internet-access source protected-host destination google service https
```

The result should show:

```text
Source / Destination / Service selectors
Policy Mode / Enforcement
Matched Rules
Effective Result
```

`test` explains configured policy without mutation. ALLOW is not live traffic
evidence: runtime DNS/address safety, connection establishment, and CONNECT/SNI
validation must still succeed.

## 23. Audit

Record bounded metadata such as:

```text
timestamp
source address
requested host/address
destination port/protocol
matched rule
action
safe failure reason
configuration revision
```

Do not log application payloads, proxy credentials, destination TLS contents, or sensitive URL query strings by default.

## 24. Resource protection

The gateway applies reasonable:

```text
connect timeout
idle timeout
maximum concurrency
header/request size limits
defensive parsing
rate/resource protections where needed
```

Failure to allocate or validate resources must not convert into an allow bypass.

## 25. Runtime compilation

Internet Access runtime policy is compiled from the SQLite revision and activated atomically.

System status must report the active revision.

A DB/runtime revision mismatch is not healthy.

## 26. Backup and restore

Internet Access policy is backed up through the consistent control-plane SQLite snapshot.

Derived runtime files are regenerated after restore and are not the recovery authority.

## 27. State migration

SQLite remains the sole authoritative Internet Access policy store. Prior-state imports are supported only by the migration and backup/restore contract; do not add a second policy store or alternate public workflow.

## 28. Real E2E

Minimum final qualification includes:

```text
approved HTTP destination                  PASS
approved HTTPS CONNECT                     PASS
unapproved destination                     DENY
wrong destination port                     DENY
unapproved source                          DENY
public Host/CIDR explicit policy            PASS where supported
loopback/private/link-local/metadata       DENY
DNS rebinding-style attempt                 DENY
IP literal bypass                           DENY
wildcard boundary bypass                    DENY
malformed CONNECT                           DENY
WHITELIST-only / BLACKLIST rejected          PASS
Enforcement disabled = DENY ALL              PASS
object-change impact                        PASS
restart                                     policy preserved
backup/restore                              policy preserved
DB/runtime mismatch                         fail closed / surfaced
```

Real application qualification includes `curl`, `wget`, `git`, `apt`, and representative vendor/API HTTPS use cases where applicable.

For final E2E, prove the complete proxy user path without disrupting the host's existing direct Internet connectivity:

```text
protected host configured with standard proxy settings pointing to Data Relay Link
→ effective proxy configuration verified
→ approved curl/wget/git/apt traffic observed through Data Relay Link
→ unapproved destination / wrong port is denied through the same proxy path
→ remove an actually required application destination
→ the corresponding application workflow fails through policy
→ restore policy
→ the same application workflow succeeds again
```

`curl` alone does not satisfy the real-application matrix when `wget`, `git`, and `apt` are applicable to the selected qualification host. Policy/explain output alone is never live traffic evidence. The evidence must retain the effective proxy endpoint/configuration, application result, and Data Relay Link audit/source observation proving that the tested request traversed the configured proxy. Do not disable or reconfigure the host's direct Internet path merely to manufacture a test precondition.

For APT specifically, qualify a real repository/update workflow using explicitly allowed repository FQDNs. Do not use broad wildcard authorization merely to obtain PASS. Use strict update failure semantics such as `apt-get -o APT::Update::Error-Mode=any update`; if that option is unavailable, explicitly detect any failed required index and count it as FAIL even when APT exits 0. Remove at least one destination actually required by that update path, correlate the failed required index with the Data Relay Link proxy DENY audit, then restore that destination and prove recovery.

The distinct outbound Fixed TCP listener remains an unqualified architecture target for proxy-unaware applications (section 17); it is not an alternative to the mandatory HTTP/HTTPS proxy-aware application qualification above.

## UEI separation from Internet Access (target)

Retain current Internet Access policy and native Egress runtime independently from AI execution readiness. An AI execution account uses the OS and configured network rights; Internet Access does not itself grant Command/File/Process/Job access. UEI failure or incompatible peer must not disable existing Internet Access.
