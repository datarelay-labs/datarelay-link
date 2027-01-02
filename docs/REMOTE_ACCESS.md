# Data Relay Link — Remote Services and Remote Access

> **Status:** v2.4 operator/developer guide
> **Authority:** Exact CLI behavior is defined by `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`.


## Native Remote Access transport and Supervisor (NRA-3 / NRA-3A)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) retains the first-batch Python FRP supervisor lifecycle improvements, current service identity/reservations and official Go FRP. NRA-3A adds bounded native FRP Access Plugin HTTP callback reception/dispatch, including NewUserConn, without replacing FRP or duplicating Remote Access policy. Preserve current BLACKLIST/WHITELIST decisions, exact callback protocol/error behavior, policy revision and correlated audit, configured endpoints and recovery. No extra public port or grant. Implement together with other additional runtime work, then qualify overload, policy changes, real callback behavior and installed lifecycle on one candidate.

## 1. Two separate concepts

```text
Remote Service
→ creates/represents connectivity

Remote Access
→ decides whether a request to that connectivity is allowed
```

A policy Rule never creates a Remote Service.

A published TCP port listens on the IPv4 addresses of the Server; UDP Remote Service publication is rejected. Visitors cannot reach these endpoints over IPv6. Port-published HTTPS remains TCP passthrough; hostname-published HTTPS uses the configured web-publishing TLS mode (Server termination by default).

## 2. Remote Service ownership

A Remote Service belongs to the Agent Host that publishes it. It is changed there, or from the Server with `set managed-host <HOST> remote-service ...`: that sends a request, and the Agent applies it.

Agent Host:

```text
show remote-services
show remote-service <NAME>
set remote-service <NAME>
unset remote-service <NAME>
```

Server inspection is read-only:

```text
show managed-host <HOST> remote-services
```

If destination is not the current Agent Host, the current Agent Host acts as the Relay Host.

## 3. Service selection

One Remote Service uses exactly one Service Object.

Supported:

```text
TCP
Fixed TCP
```

Rejected:

```text
UDP
Service Group
multi-target destination
```

## 4. Direct-host example

On the Agent Host:

```text
set remote-service ssh-access destination this-host service ssh enabled
```

The endpoint is allocated/managed by Data Relay Link.

## 5. Relay Host example

On `branch-gateway`:

```text
set remote-service internal-db-postgres destination internal-db service postgres enabled
```

`branch-gateway` is the Relay Host. `internal-db` does not need to run a DRLink Agent merely to be the target of that relayed service.

## 6. Runtime states

```text
HEALTHY
DEGRADED
DISABLED
PAUSED
INGRESS_READY
UNVERIFIED
PENDING_INGRESS
```

`DEGRADED` means configuration remains valid but runtime connectivity, synchronization, destination reachability, or endpoint allocation is temporarily unavailable.

`DISABLED` is deliberate operator state. `PAUSED` is the Agent-facing state while the Agent is paused. Hostname publication may show `INGRESS_READY`, `UNVERIFIED`, or `PENDING_INGRESS`; these describe ingress verification rather than port-service health. When a policy change withdraws access, the open connections that lost it are ended, on a hostname, a Fixed TCP port and the public port of an ordinary Remote Service alike; connections that are still allowed stay open. See [Open connections](#open-connections).

## 7. Endpoint stability

Endpoint reservation remains stable across:

```text
Agent restart
temporary disconnect
disable / enable
same endpoint-pool-class edit
```

Deletion returns the reservation after required synchronization.

A temporary failure must not unexpectedly reassign a different public endpoint.

## 8. Fixed TCP

Fixed TCP is a Service Object subtype.

The Service Object port is the destination TCP service port.

The public endpoint port is allocated separately from a dedicated Fixed TCP endpoint pool.

The user does not select the public endpoint port.

An existing Remote Service cannot change in-place between standard TCP and Fixed TCP pool classes. Delete and recreate when changing pool class.

## 9. Remote Access policy

Server policy commands:

```text
show remote-access
show remote-access <RULE>

set remote-access <RULE>
set remote-access enabled
set remote-access disabled
set remote-access enforcement bypass
set remote-access enforcement enforce

unset remote-access <RULE>
unset remote-access policy

test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
```

Initial state:

```text
No Policy
No Rules
Effective access = DENY ALL
```

Nobody can connect to a published service before somebody says who may. Publishing a service never changes that: the Review and `set managed-host <HOST>` say who reaches it now. "Who may connect to this host" in that menu makes a Rule for one service of the host; without a policy it starts one in the mode WHITELIST. When Rules name that service already, it lists them with their source, destination and service, and offers to edit one of them before it offers a new one. A Rule applies to everything that it names, so an edited Rule can also change other services and hosts. The state of the whole Server is under `set server`, "Remote Access", and in the menu Remote Access, in the same words: "Apply access rules" (`enabled`), "Block all remote connections" (`disabled`) and "Allow all connections (ignore access rules)" (`enforcement bypass`). `[current]` marks the present one, and a number means the same in every state.

The Wizard of a Rule shows what each Object stands for: an address, a CIDR range, "All IPv4 addresses (0.0.0.0/0)", an FQDN (its address is not looked up there), a Managed Host with its OS hostname, a port, or the members of a Group. Its Review says what this Rule does, and apart from that what applies to access that matches no Rule; other active Rules still count.

`test remote-access` without values, at a terminal or as Test / Explain in the menu, lets you choose them from lists. `test internet-access` and `test ai-access` do the same. Nothing typed, or 0, cancels without a test.

BLACKLIST:

```text
matching enabled Rule → DENY
no enabled Rule match → ALLOW
```

WHITELIST:

```text
matching enabled Rule → ALLOW
no enabled Rule match → DENY
```

Rules are not ordered and do not carry a per-rule ALLOW/DENY action.

### A Managed Host as source

A Managed Host as source means this host and no other. A Remote Access connection shows the Server only the address that it comes from, so the Rule is stored only if that address proves the host:

- the Server knows no address of the host yet, or another Managed Host has the same address: the Rule is refused, with the reason;
- the Rule names every Managed Host of the address (for example with a Network Group): it is stored;
- to allow an address with everything behind it, use an IP or CIDR Network Object.

If another Managed Host appears at the address later, the Rule allows nothing from there any more (in a BLACKLIST the address is refused). `show status` and `test remote-access` name the Rule, the hosts and the address.

### Open connections

A change of the policy also ends the open connections that it no longer allows, on public ports normally within 2 seconds. The command that made the change waits for this and returns an error with the reason if it is not confirmed; `system diagnostics` shows the same state. [SECURITY.md](SECURITY.md) section 10 has the details and the limits.

## 10. Stop, bypass and reset

```text
set remote-access disabled
```

stops Remote Access: every request is denied and open connections end. Mode and Rules are kept.

```text
set remote-access enforcement bypass
```

keeps Remote Access on but ignores its Rules: ALLOW ALL. Mode and Rules are kept; `enforcement enforce` uses them again.

```text
unset remote-access policy
```

removes Mode and all Remote Access Rules and returns the policy area to the initial state without a policy, which denies everything.

These are different operations.

## 11. Effective connectivity

A successful connection requires all applicable runtime and authorization conditions:

```text
Remote Service enabled
+
Agent/runtime available
+
destination reachable
+
Remote Access permits the request
```

A policy result of ALLOW does not imply that the target service is reachable.

### Agent behind a customer proxy

The optional per-Agent proxy affects only outbound DRLink management/control and installer/update connections, not the Agent-to-target LAN/localhost connection or operator-to-published endpoint. Existing Remote Service creation, policy, port allocation and SSH/HTTP/HTTPS connection commands are unchanged. Public endpoints stay the same when the proxy of an Agent changes.

## 12. Troubleshooting

Use:

```text
test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>
show managed-host <HOST> remote-services
show remote-service <NAME>     # on owning Agent Host
system diagnostics
```

Policy-test output and Remote Service runtime status should be read separately: authorization can be ALLOW while connectivity is DEGRADED.

## UEI separation from Remote Access (target)

Unified Execution Identity changes AI execution authorization only. An unconfigured or incompatible AI executor must not disable existing Remote Services, Remote Access or enrollment. Remote Access is not proof of execution account eligibility and does not grant a shell through MCP.
