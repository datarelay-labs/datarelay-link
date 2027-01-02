# CLI-only E2E criterion groups

These stable tracking groups cover all 102 original IDs. The 2026-12-24 revision adds 27 checks for current 2.4 functions (359 total); the [runbook](FULL_USER_E2E_RUNBOOK.md) specifies resources, user missions and the mandatory companion Direct AI administration checks for all-CLI campaigns. The complete original scenario bodies, shared repetition counts, native platform requirements, and real public-action evidence remain authoritative. A group PASS means **all** its corresponding original assertions were exercised with exact-candidate receipts, not one representative command. This is a resumable progress index, not a reduced acceptance contract. A newly discovered applicable variant is recorded within its group. Unsupported subcases are documented within the group; missing claimed features are findings, not exclusions. Record subcase receipts before the parent verdict. Do not consult implementation as the acting persona.

Use the owner-configured test host inventory and actual product actions; no standalone connection checks. Reuse compatible same-run evidence across groups. Historical evidence can prioritize retests but cannot qualify a changed HEAD. Record every runnable group before closing the parent. In a new registry-bound run, group PARTIAL is not terminal: record actual PASS, FAIL or a demonstrated BLOCKED_* dependency with evidence; retain completed substeps in the receipt. A parent PARTIAL is allowed only for a mixture of passed and demonstrably blocked groups without an observed product failure. Record verified cleanup and release the scenario lease before reusing its resources.

| Criterion ID | Coverage group |
|---|---|
| U-001.01 | publish and login |
| U-001.02 | SCP SFTP integrity |
| U-001.03 | policy denial and recovery |
| U-002.01 | HTTP and HTTPS real traffic |
| U-002.02 | Custom TCP bidirectional integrity |
| U-002.03 | wrong endpoint and supported close behavior |
| U-002.04 | New HTTP/HTTPS Service Object with application explicit: choose default hostname, explicit port, explicit hostname and public scheme (see finish-first runbook) |
| U-003.01 | no policy and blacklist |
| U-003.02 | whitelist and disabled enforcement |
| U-003.03 | real allowed denied traffic and restoration |
| U-003.04 | Remote Access Rule expiry: short, permanent, expired, extended, admitted session kept (see finish-first runbook) |
| U-004.01 | LAN target and source matching |
| U-004.02 | real relay traffic |
| U-004.03 | target outage health and recovery |
| U-005.01 | Fixed TCP endpoint separate pool |
| U-005.02 | bidirectional traffic |
| U-005.03 | endpoint stability |
| U-006.01 | protected proxy configuration |
| U-006.02 | curl wget git and API traffic |
| U-006.03 | strict package workflow deny recovery |
| U-006.04 | restore settings |
| U-006.05 | Restricted native install/package/update workflow through permitted DRLink Server with direct upstream blocked on assigned host, no global OS proxy/repo mutation (see finish-first runbook) |
| U-008.01 | restart continuity |
| U-008.02 | policy change and sessions |
| U-008.03 | identity and endpoints |
| U-009.01 | hostname and IP fallback |
| U-009.02 | launcher shape and propagation |
| U-009.03 | native public private TLS enrollment |
| U-009.04 | interrupt retry and real service |
| U-009.05 | Zero-touch single-line from actual Server, trusted first fetch and script integrity (see finish-first runbook) |
| U-010.01 | complete guided applied journey |
| U-010.02 | direct CLI parity |
| U-010.03 | invalid input draft recovery |
| U-012.01 | HTTP HTTPS and Host CIDR |
| U-012.02 | vendor API and package workflow |
| U-012.03 | outbound Fixed TCP public-claim applicability and real paired traffic if applicable |
| U-012.04 | paired real denial and recovery |
| U-012.05 | Customer CONNECT proxy no proxy/plain/basic-auth supported variants, Direct and single443 where claimed (see finish-first runbook) |
| U-013.01 | terminology and role surfaces |
| U-013.02 | navigation and help |
| U-013.03 | error next steps and impact |
| U-013.04 | pipeline and truthfulness |
| U-013.05 | complete encountered output ledger |
| O-001.01 | first use menu and help |
| O-001.02 | role inventory diagnostics |
| O-001.03 | interactive discovery parity |
| O-002.01 | fresh enrollment and launcher |
| O-002.02 | real identity and traffic |
| O-002.03 | invalid reuse retry variants |
| O-002.04 | Zero-Touch options: SSH port, with a login as an OS account of the Host after enrollment, Windows RDP readiness, customer proxy without and with login (see finish-first runbook) |
| O-003.01 | manual and bulk enrollment |
| O-003.02 | capacity and unique material |
| O-003.03 | revoke expiry and recovery |
| O-004.01 | create edit enable disable delete |
| O-004.02 | duplicate UDP cross-pool negatives |
| O-004.03 | target traffic endpoint preservation |
| O-004.04 | Target listener actually down gives truthful health (see finish-first runbook) |
| O-004.05 | Remote Service managed from the Server: PENDING, APPLIED, FAILED, conflict and foreign Agent (see finish-first runbook) |
| O-005.01 | Server outage and local edit |
| O-005.02 | synchronization and allocation |
| O-005.03 | recovery traffic |
| O-006.01 | pause resume restart |
| O-006.02 | autostart lifecycle |
| O-006.03 | status and traffic identity |
| O-007.01 | Agent Bundle file and stdin |
| O-007.02 | validation diff apply |
| O-007.03 | negative atomicity and parity |
| O-008.01 | Server diagnostics bundle |
| O-008.02 | Agent diagnostics bundle |
| O-008.03 | redaction and provenance |
| O-009.01 | version and engine discovery |
| O-009.02 | product update preservation |
| O-009.03 | engine update or current/no validated candidate behavior |
| O-010.01 | native reboot autostart |
| O-010.02 | identity endpoint preservation |
| O-010.03 | real traffic recovery |
| O-011.01 | disposable uninstall |
| O-011.02 | reinstall preserve or reenroll |
| O-011.03 | ownership and endpoint semantics |
| O-012.01 | Server wrong-context |
| O-012.02 | Agent wrong-context |
| O-012.03 | actionable no mutation |
| O-013.01 | discover and create one public CLI Resource |
| O-013.02 | partial edit preserves omitted fields |
| O-013.03 | malformed and incomplete input leaves state unchanged |
| O-013.04 | show/test and real traffic verification |
| O-013.05 | help and completion do not mutate |
| O-013.06 | One-shot commands vs wizard/REPL, partial edits vs complete creation (see finish-first runbook) |
| O-014.01 | Bundle validation and diff before apply |
| O-014.02 | idempotent reapply and independent B validation |
| O-014.03 | direct edit from exported Bundle |
| O-014.04 | invalid final Resource is atomic |
| O-014.05 | Agent and Server operations remain separate |
| O-014.06 | applied state and real traffic verification |
| O-015.01 | Server wizard cancel invalid input |
| O-015.02 | Agent wizard back cancel |
| O-015.03 | atomic cleanup |
| O-015.04 | Invalid nested choices, cancel/back/EOF/interruption (see finish-first runbook) |
| A-001.01 | host group membership and identity |
| A-001.02 | group type and display |
| A-001.03 | reference-safe removal and confirmation |
| A-001.04 | Group A/B current membership add/remove/rename (see finish-first runbook) |
| A-002.01 | network object IP CIDR FQDN |
| A-002.02 | group membership lifecycle |
| A-002.03 | duplicates selectors reference protection |
| A-003.01 | TCP UDP Fixed TCP objects |
| A-003.02 | group lifecycle |
| A-003.03 | Remote Service restrictions and references |
| A-004.01 | policy lifecycle both modes |
| A-004.02 | enforcement and reset |
| A-004.03 | real traffic and last-rule semantics |
| A-005.01 | whitelist lifecycle |
| A-005.02 | NAT source match and mismatch |
| A-005.03 | no policy disabled blacklist rejection |
| A-005.04 | traffic failures and recovery |
| A-005.05 | Internet Access Rule expiry with a real application, expired WHITELIST stays closed (see finish-first runbook) |
| A-007.01 | Network Object Group references |
| A-007.02 | Service Object Group references |
| A-007.03 | Managed Host references |
| A-007.04 | remove references then delete |
| A-008.01 | revision diff audit |
| A-008.02 | rollback and readback |
| A-008.03 | traffic state restoration |
| A-009.01 | backup and validation |
| A-009.02 | invalid restore refusal |
| A-009.03 | valid restore and fresh runtime verification |
| A-009.04 | traffic and cleanup |
| A-009.05 | Encrypted backup, valid validation and TTY restore to disposable test Server (see finish-first runbook) |
| A-009.06 | Restore with execution authority history: plain restore rejected if withdrawal required (see finish-first runbook) |
| A-010.01 | export test diff |
| A-010.02 | direct Bundle parity and apply |
| A-010.03 | atomic negative final resource |
| A-010.04 | idempotency and state |
| A-011.01 | status version diagnostics audit |
| A-011.02 | history clear support bundle |
| A-011.03 | product and validated engine update |
| A-011.04 | `system execution status/configure/withdraw` in actual local administrator PTY on supported Server/Agent (see finish-first runbook) |
| A-012.01 | issuance capacity and TTL |
| A-012.02 | unique single use and concurrent redemption |
| A-012.03 | expiry revoke and raw secret protection |
| A-012.04 | Bundle and enrolled host continuity |
| A-013.01 | normal pool lifecycle |
| A-013.02 | Fixed TCP pool lifecycle |
| A-013.03 | exhaustion reuse and no collision |
| A-014.01 | stale guard discovery |
| A-014.02 | same-object conflict |
| A-014.03 | independent writes and audit |
| A-015.01 | fresh Server install |
| A-015.02 | uninstall and supported purge |
| A-015.03 | reinstall and authoritative state |
| A-015.04 | Enterprise single-443 mode: install, enroll, real traffic, return to Direct mode (see finish-first runbook) |
| A-016.01 | frozen public command variant catalog |
| A-016.02 | use-case and scenario mapping |
| A-016.03 | all applicable direct receipts and last-rule semantics |
| A-017.01 | same-object independent writers |
| A-017.02 | Bundle direct race |
| A-017.03 | rollback restore race |
| A-018.01 | four settings baseline and mutation |
| A-018.02 | platform installer and launcher propagation |
| A-018.03 | clear fallback and next-scenario baseline |
| A-018.04 | `set/unset server publication-domain`, `set server web-publishing enabled/disabled` and review (see finish-first runbook) |
| A-018.05 | Auto naming host-service sanitized lower-case, collision numeric suffix, label length, manual short/full FQDN, reserved/ambiguous name denial (see finish-first runbook) |
| A-019.01 | actual current-line nonempty baseline fixture |
| A-019.02 | supported upgrade each applicable platform |
| A-019.03 | identity config endpoint and traffic preservation |
| A-019.04 | Prior installed nonempty Server/Agent, compare actual identities, public ports/DNS, ACLs, approval and traffic before update (see finish-first runbook) |
| A-020.01 | artifact integrity activation restart failures |
| A-020.02 | interrupt install update and lock recovery |
| A-020.03 | atomic old state and supported retry |
| A-020.04 | downgrade rejection |
| A-020.05 | Actual check-rollback, supported update then rollback (see finish-first runbook) |
| S-001.01 | Remote Access real allow deny |
| S-001.02 | Internet Access real allow deny |
| S-002.01 | invalid input and references |
| S-002.02 | wrong Bundle context final resource |
| S-002.03 | incomplete one-shot atomicity |
| S-006.01 | Server role/context |
| S-006.02 | Agent role/context |
| S-006.03 | actionable no mutation |
| S-007.01 | healthy path Server outage |
| S-007.02 | local Agent work |
| S-007.03 | restore sync endpoint and traffic |
| S-008.01 | Agent outage recovery |
| S-008.02 | separate target outage |
| S-008.03 | health check enabled disabled and real traffic |
| S-009.01 | activation failure injection |
| S-009.02 | rollback truthfulness |
| S-009.03 | prior state and traffic recovery |
| S-010.01 | truncated and corrupt backup |
| S-010.02 | newer schema missing material |
| S-010.03 | reject before active mutation |
| S-011.01 | stale catalog state |
| S-011.02 | negative and convergence |
| S-011.03 | truthful traffic |
| S-012.01 | offline deletion |
| S-012.02 | deferred release |
| S-012.03 | reconnect and cleanup |
| S-013.01 | normal pool max and max+1 |
| S-013.02 | Fixed TCP max and max+1 |
| S-013.03 | delete one reuse and real traffic |
| S-014.01 | name reserved duplicate and ambiguous selectors |
| S-014.02 | invalid network service destination |
| S-014.03 | multi-target duplicate effective tuple |
| S-014.04 | atomic recovery |
| S-015.01 | Agent Server interruption |
| S-015.02 | Relay target interruption and restart |
| S-015.03 | abrupt disconnect and Server restart |
| S-015.04 | all applicable protocols recovery |
| S-017.01 | unresolvable and wrong DNS |
| S-017.02 | TLS mismatch |
| S-017.03 | hostname change removal disagreement |
| S-017.04 | restoration and real connection |
| S-017.05 | Real Cloudflare DNS-01 scoped token with secure input, staging if appropriate, issue/check/renew/remove (see finish-first runbook) |
| S-017.06 | Scoped cert import/issue/renew/rollback/revoke, exact outranks wildcard (see finish-first runbook) |
| S-017.07 | Port-to-FQDN move start, external verification, finish releases only original owned port, cancel keeps original (see finish-first runbook) |
| S-018.01 | omitted fields explicit lists absent |
| S-018.02 | invalid absent and mixed context |
| S-018.03 | same state no change |
| S-020.01 | issuance and bulk boundaries |
| S-020.02 | normal Fixed TCP pool boundaries |
| S-020.03 | exposed concurrency boundaries |
| S-021.01 | failure after validation during mutation |
| S-021.02 | activation verification |
| S-021.03 | rollback failure and state diagnostics |
| S-022.01 | long-lived and ordinary duplex |
| S-022.02 | normal abrupt close idle resume |
| S-022.03 | supported half-close only |
| S-022.04 | cleanup and new connections |
| S-023.01 | fresh initial service enrollment |
| S-023.02 | no premature HEALTHY |
| S-023.03 | actual traffic and verified transition |
| S-024.01 | role shell navigation privilege mistakes |
| S-024.02 | selectors names references and order |
| S-024.03 | address port URL TTL file Bundle stdin |
| S-024.04 | cancel stale duplicate and retry |
| S-024.05 | enrollment credentials hostname TLS failures |
| S-024.06 | runtime network failures and concurrency |
| S-024.07 | real corrected traffic and atomicity |
| S-024.08 | Mixed case collision, malformed path scope (relative, traversal, wildcard except supported patterns), wrong role, stale generation/selector, invalid args/flags, canceled destructive confirmation, truthful actionable next step (see finish-first runbook) |
| S-025.01 | read-only idle loaded contexts |
| S-025.02 | object service policy lifecycle repetitions |
| S-025.03 | enrollment repeated invalid variants |
| S-025.04 | Bundle revision rollback backup restore |
| S-025.05 | update restart recovery repetitions |
| S-025.06 | allocation races fault recovery |
| S-025.07 | credential certificate applicable lifecycle |
| C-001.01 | all assigned applicable native hosts |
| C-001.02 | identity inventory and endpoints |
| C-001.03 | simultaneous healthy services |
| C-002.01 | parallel fresh enrollment |
| C-002.02 | unique identity ticket accounting |
| C-002.03 | same-ticket denial |
| C-003.01 | parallel normal and Fixed TCP creates |
| C-003.02 | unique allocations |
| C-003.03 | real traffic cleanup |
| C-004.01 | simultaneous SSH HTTP HTTPS Custom TCP Fixed TCP |
| C-004.02 | Relay Host paths and payload integrity |
| C-004.03 | Agent A active long HTTPS/WebSocket/download plus Agent B create/edit/restart/stop (see finish-first runbook) |
| C-005.01 | multiple protected source applications |
| C-005.02 | allow deny source isolation |
| C-007.01 | Remote Access mutation under traffic |
| C-007.02 | Internet Access mutation under traffic |
| C-007.03 | unchanged paths and recovery |
| C-008.01 | simultaneous Agent restarts |
| C-008.02 | reconnect convergence |
| C-008.03 | endpoint and traffic continuity |
| C-009.01 | Server outage with Agents |
| C-009.02 | offline create edit delete |
| C-009.03 | restore stale references and allocations |
| C-010.01 | parallel independent Bundles |
| C-010.02 | invalid Bundle isolation |
| C-010.03 | real traffic and unchanged baseline |
| C-011.01 | same name and same object races |
| C-011.02 | last-slot allocation race |
| C-011.03 | same-ticket race |
| C-011.04 | deterministic state cleanup |
| C-012.01 | approved concurrent native reboot |
| C-012.02 | autostart convergence |
| C-012.03 | endpoint and traffic continuity |
| C-013.01 | parallel applicable updates and restarts |
| C-013.02 | identity and source preservation |
| C-013.03 | traffic convergence |
| C-014.01 | parallel mixed lifecycle |
| C-014.02 | cross-host isolation |
| C-014.03 | final state traffic |
| C-015.01 | three rotated parallel mistake rounds |
| C-015.02 | overlap receipts |
| C-015.03 | recovery and isolation |
| P-001.01 | direct baseline comparable path or documented unavailability |
| P-001.02 | required metrics and receiver integrity |
| P-002.01 | upload workload windows |
| P-002.02 | receiver integrity resource metrics |
| P-003.01 | download workload windows |
| P-003.02 | receiver integrity resource metrics |
| P-004.01 | simultaneous duplex windows |
| P-004.02 | both-direction integrity resource metrics |
| P-005.01 | CPS tiers saturation |
| P-005.02 | attempt success latency resources |
| P-005.03 | recovery |
| P-006.01 | active session tiers |
| P-006.02 | integrity latency resources |
| P-006.03 | cleanup |
| P-007.01 | normal Relay Host Fixed TCP HTTPS latency |
| P-007.02 | percentiles errors and baseline |
| P-008.01 | mixed application workloads |
| P-008.02 | integrity and resources |
| P-008.03 | recovery |
| P-009.01 | 1 and available 2 N physical topology |
| P-009.02 | logical pressure separately |
| P-009.03 | resources policy allocation reconnect |
| P-010.01 | Internet Access throughput bidirectional |
| P-010.02 | real application integrity denial |
| P-010.03 | resources recovery |
| P-012.01 | churn and reconnect storm |
| P-012.02 | target flap and enable disable |
| P-012.03 | Server outage recovery |
| P-013.01 | 3600-second representative real workload |
| P-013.02 | time series integrity policy and endpoints |
| P-013.03 | post-load recovery and bounded resources |
| P-014.01 | backup under load |
| P-014.02 | restart and recovery |
| P-014.03 | restore and traffic |
| P-015.01 | all suitable host aggregate load |
| P-015.02 | fairness integrity and resources |
| P-015.03 | recovery |
| P-016.01 | sustained throughput and new CPS |
| P-016.02 | policy checks and integrity |
| P-016.03 | resource recovery |
| P-017.01 | Agent Server reconnect timing |
| P-017.02 | target flap and endpoint timing |
| P-017.03 | allocation recovery and health semantics |
| P-018.01 | operational reads under load |
| P-018.02 | backup consistency under activity |
| P-018.03 | resource and state correctness |
| P-019.01 | explicit selected 8h or 24h duration |
| P-019.02 | time series and receiver integrity |
| P-019.03 | recovery |
| P-020.01 | controlled latency jitter loss bandwidth |
| P-020.02 | brief partition and recovery |
| P-020.03 | measurements and endpoint integrity |
| P-021.01 | saturation ramp and explicit errors |
| P-021.02 | policy and state integrity |
| P-021.03 | post-saturation recovery |
| P-021.04 | Bounded test-only high rate on one approved test port/source (not public attack) (see finish-first runbook) |
| P-022.01 | mixed control data-plane pressure |
| P-022.02 | backup and mutation atomicity |
| P-022.03 | latency and recovery |
| P-023.01 | maximum available physical topology |
| P-023.02 | mixed service workload and policy |
| P-023.03 | resource saturation integrity and post-stress recovery |
| P-024.01 | show diagnostics audit with throughput |
| P-024.02 | service lifecycle and Remote Access with throughput |
| P-024.03 | Internet Access Bundle backup with throughput |
| P-024.04 | Agent restart with throughput |
| P-024.05 | CPS long-lived file and allocation contention |
| P-024.06 | network impairment read control recovery |
| P-024.07 | mixed protocol invalid input and direct control |
| P-024.08 | post-collision recovery |
| P-024.09 | Real continuing independent HTTPS/WSS/download and port traffic during route/cert/Agent changes, own object mutation and controlled update window (see finish-first runbook) |

## Execute and resume

Use the existing private RUN_ID. New runs initialize both the original 116-row TSV and the frozen 359-group JSON; old runs remain readable and unchanged.

- Initialize once: `python3 tools/cli_only_e2e_inventory.py init --run-root <RUN_ID> --source-head <SHA>`. Add `--extended-soak` only when requested.
- After real actions, record each group with `record-criterion --criterion-id U-001.01 --result PASS --target <HOST> --installed-head <SHA> --actual-command <REDACTED_COMMAND> --evidence <RELATIVE_RECEIPT>` and the same run root. Receipt must contain every applicable assertion, actual exit code, observed effect and cleanup as required by the canonical contract.
- Use `remaining --run-root <RUN_ID>` to retrieve unresolved groups and parent IDs. Do not repeat frozen PASS groups unless a new candidate or incompatible state requires it. Blocked groups need real action/dependency receipts and precise reasons.
- Record a parent verdict only after group evidence is complete; the tool refuses positive verdicts with missing groups or altered receipts. P-020 N/A requires `INFRASTRUCTURE_UNSUPPORTED:` plus actual evidence; absence of access is not that condition. A completed functional performance parent without an approved numeric threshold uses `FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED` and `NO_APPROVED_NUMERIC_SLO:` with the reason and evidence. An unfinished runnable measurement stays IN_PROGRESS; only a completed measurement with missing numerical qualification stays MEASURED_NOT_QUALIFIED, and PARTIAL requires a demonstrated blocker. Neither is functional PASS.
- The CLI functional gate, numeric performance gate and strict all-applicable gate are separate. Never equate any of them with full 116-ID release acceptance. If a performance threshold is already approved, apply it. Actual optional test failures are still reported.
- On a candidate change, preserve the old RUN_ID and use the existing delta-triage tool to prioritize affected checks; final exact-candidate qualification still requires current evidence. Do not copy historical PASS into the new ledger.

## UEI CLI criteria (target)

Keep the original non-AI/MCP criteria and IDs. Add applicable host setup, configuration round-trip, diagnostics and restore/rollback execution-readiness checks when UEI public commands are implemented. AI execution results require separate Full User/native evidence.
