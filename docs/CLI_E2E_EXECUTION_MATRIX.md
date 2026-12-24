# CLI Full User E2E — complete execution matrix

Generated from canonical scenarios, updated criterion catalog and public CLI metadata. This is the run-controlling assignment index, not PASS evidence. Read the [finish-first runbook](CLI_E2E_FINISH_FIRST_RUNBOOK.md) and original full scenario bodies; the latter are retained without deleting any assertion. Native L/N variants, exact active role, repeats and actual receiver proof apply for every applicable original assertion. Mapping to one owning wave does not remove later verification or dependency cells. An actual external client remains mandatory where applicable. Private host registry stays outside Git.

## 116 original scenario assignments

| Original ID | Wave | Scenario goal | Required CLI group IDs | Resource / host role |
|---|---|---|---|---|
| U-001 | W1 | Published SSH service — MANDATORY | U-001.01, U-001.02, U-001.03 | F + independent assigned L/N; shared only if lease permits |
| U-002 | W2 | HTTP, HTTPS, and Custom TCP services — MANDATORY | U-002.01, U-002.02, U-002.03, U-002.04 | F + independent assigned L/N; shared only if lease permits |
| U-003 | W3 | Remote Access policy from the user perspective — MANDATORY | U-003.01, U-003.02, U-003.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| U-004 | W2 | Relay Host to another LAN destination — MANDATORY | U-004.01, U-004.02, U-004.03 | F + separately assigned Agent and actual LAN target/source |
| U-005 | W2 | Fixed TCP user path — MANDATORY | U-005.01, U-005.02, U-005.03 | F + independent assigned L/N; shared only if lease permits |
| U-006 | W3 | Internet Access real applications — MANDATORY | U-006.01, U-006.02, U-006.03, U-006.04, U-006.05 | F/G + assigned protected source + independent sink |
| U-007 | W3 | AI/MCP authorized and denied use — MANDATORY for v2.4.0 | direct AI companion + actual full client receipt | F direct admin; M+Agent actual client separately |
| U-008 | W5 | User continuity across restart and policy change — MANDATORY | U-008.01, U-008.02, U-008.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| U-009 | W1 | Public hostname, public IP fallback, and Zero-Touch URL propagation — MANDATORY | U-009.01, U-009.02, U-009.03, U-009.04, U-009.05 | F + L/N + E; exclusive for DNS/TLS/global setting |
| U-010 | W2 | Guided CLI user journey parity — MANDATORY | U-010.01, U-010.02, U-010.03 | F + independent assigned L/N; shared only if lease permits |
| U-011 | W3 | AI/MCP capability matrix and file transfer — MANDATORY for v2.4.0 | direct AI companion + actual full client receipt | F direct admin; M+Agent actual client separately |
| U-012 | W3 | Internet Access protocol/application coverage — MANDATORY | U-012.01, U-012.02, U-012.03, U-012.04, U-012.05 | F/G + assigned protected source + independent sink |
| U-013 | W0 | Cross-surface terminology, clarity, and operator-guidance consistency — MANDATORY | U-013.01, U-013.02, U-013.03, U-013.04, U-013.05 | F + independent assigned L/N; shared only if lease permits |
| O-001 | W0 | First-use discovery and role correctness — MANDATORY | O-001.01, O-001.02, O-001.03 | F + independent assigned L/N; shared only if lease permits |
| O-002 | W1 | Zero-Touch enrollment — MANDATORY | O-002.01, O-002.02, O-002.03 | F + each applicable L/N platform; serialize Server mutation |
| O-003 | W1 | Manual and bulk enrollment — MANDATORY | O-003.01, O-003.02, O-003.03 | F + each applicable L/N platform; serialize Server mutation |
| O-004 | W2 | Remote Service lifecycle — MANDATORY | O-004.01, O-004.02, O-004.03, O-004.04 | F + each applicable L/N platform; serialize Server mutation |
| O-005 | W5 | Server outage, offline Agent edit, and synchronization — MANDATORY | O-005.01, O-005.02, O-005.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| O-006 | W5 | Agent lifecycle — MANDATORY | O-006.01, O-006.02, O-006.03 | F + each applicable L/N platform; serialize Server mutation |
| O-007 | W2 | Agent ConfigurationBundle file/stdin — MANDATORY | O-007.01, O-007.02, O-007.03 | F + each applicable L/N platform; serialize Server mutation |
| O-008 | W6 | Diagnostics and support bundle — MANDATORY | O-008.01, O-008.02, O-008.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| O-009 | W6 | Product update and Relay Engine update separation — MANDATORY | O-009.01, O-009.02, O-009.03 | F + each applicable L/N platform; serialize Server mutation |
| O-010 | W6 | Reboot/autostart recovery — MANDATORY | O-010.01, O-010.02, O-010.03 | F + each applicable L/N platform; serialize Server mutation |
| O-011 | W6 | Agent uninstall/reinstall behavior — MANDATORY on disposable host | O-011.01, O-011.02, O-011.03 | F + each applicable L/N platform; serialize Server mutation |
| O-012 | W0 | Wrong-context commands — MANDATORY | O-012.01, O-012.02, O-012.03 | F + each applicable L/N platform; serialize Server mutation |
| O-013 | W2 | Direct one-resource CLI workflow — MANDATORY | O-013.01, O-013.02, O-013.03, O-013.04, O-013.05, O-013.06 | F + independent assigned L/N; shared only if lease permits |
| O-014 | W2 | Direct multi-resource ConfigurationBundle workflow — MANDATORY | O-014.01, O-014.02, O-014.03, O-014.04, O-014.05, O-014.06 | F + independent assigned L/N; shared only if lease permits |
| O-015 | W2 | Wizard draft/cancel/invalid-input atomicity — MANDATORY | O-015.01, O-015.02, O-015.03, O-015.04 | F + each applicable L/N platform; serialize Server mutation |
| A-001 | W1 | Managed Host inventory and lifecycle — MANDATORY | A-001.01, A-001.02, A-001.03, A-001.04 | F + independent assigned L/N; shared only if lease permits |
| A-002 | W3 | Network Objects and Groups — MANDATORY | A-002.01, A-002.02, A-002.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-003 | W3 | Service Objects and Groups — MANDATORY | A-003.01, A-003.02, A-003.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-004 | W3 | Remote Access full policy lifecycle — MANDATORY | A-004.01, A-004.02, A-004.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-005 | W3 | Internet Access full policy lifecycle — MANDATORY | A-005.01, A-005.02, A-005.03, A-005.04 | F/G + assigned protected source + independent sink |
| A-006 | W3 | MCP Server Settings, permissions, AI Access, MCP TLS, OAuth approval, and logs — MANDATORY for v2.4.0 | direct AI companion + actual full client receipt | F direct admin; M+Agent actual client separately |
| A-007 | W3 | Reference protection — MANDATORY | A-007.01, A-007.02, A-007.03, A-007.04 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-008 | W6 | Revisions, diff, audit, and rollback — MANDATORY | A-008.01, A-008.02, A-008.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-009 | W6 | Backup and restore — MANDATORY on disposable environment | A-009.01, A-009.02, A-009.03, A-009.04, A-009.05, A-009.06 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-010 | W2 | Server ConfigurationBundle atomicity and parity — MANDATORY | A-010.01, A-010.02, A-010.03, A-010.04 | F + independent assigned L/N; shared only if lease permits |
| A-011 | W6 | Server system operations — MANDATORY | A-011.01, A-011.02, A-011.03, A-011.04 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-012 | W1 | Zero-Touch capacity and credential lifecycle — MANDATORY | A-012.01, A-012.02, A-012.03, A-012.04 | F + independent assigned L/N; shared only if lease permits |
| A-013 | W2 | Endpoint pools and allocation lifecycle — MANDATORY | A-013.01, A-013.02, A-013.03 | F + independent assigned L/N; shared only if lease permits |
| A-014 | W6 | Concurrent/stale administrative change protection — MANDATORY | A-014.01, A-014.02, A-014.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-015 | W6 | Fresh Server install / uninstall / reinstall — MANDATORY on disposable server | A-015.01, A-015.02, A-015.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-016 | W0 | Retained AI/MCP workflow and CLI traceability audit — MANDATORY | A-016.01, A-016.02, A-016.03 | F + independent assigned L/N; shared only if lease permits |
| A-017 | W6 | Concurrent administrative writers — MANDATORY | A-017.01, A-017.02, A-017.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| A-018 | W4 | Public hostname/bootstrap/installer configuration lifecycle — MANDATORY | A-018.01, A-018.02, A-018.03, A-018.04, A-018.05 | F + L/N + E; exclusive for DNS/TLS/global setting |
| A-019 | W6 | Current-line update to candidate — MANDATORY when an upgrade path is claimed | A-019.01, A-019.02, A-019.03, A-019.04 | F + each applicable L/N platform; serialize Server mutation |
| A-020 | W6 | Update failure and recovery — MANDATORY on disposable environment | A-020.01, A-020.02, A-020.03, A-020.04, A-020.05 | F + each applicable L/N platform; serialize Server mutation |
| S-001 | W3 | Allow and deny are both proven — MANDATORY | S-001.01, S-001.02 | F/G + assigned protected source + independent sink |
| S-002 | W2 | Invalid configuration is atomic — MANDATORY | S-002.01, S-002.02, S-002.03 | F + independent assigned L/N; shared only if lease permits |
| S-006 | W0 | Role/context correctness — MANDATORY | S-006.01, S-006.02, S-006.03 | F + independent assigned L/N; shared only if lease permits |
| S-007 | W5 | Server outage — MANDATORY | S-007.01, S-007.02, S-007.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-008 | W5 | Agent or target outage — MANDATORY | S-008.01, S-008.02, S-008.03 | F + separately assigned Agent and actual LAN target/source |
| S-009 | W5 | Runtime activation failure and rollback — MANDATORY | S-009.01, S-009.02, S-009.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-010 | W6 | Backup/restore negative cases — MANDATORY | S-010.01, S-010.02, S-010.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-011 | W5 | Stale synchronized Agent catalog — MANDATORY | S-011.01, S-011.02, S-011.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-012 | W5 | Offline Remote Service deletion — MANDATORY | S-012.01, S-012.02, S-012.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-013 | W2 | Endpoint-pool exhaustion and recovery — MANDATORY | S-013.01, S-013.02, S-013.03 | F + independent assigned L/N; shared only if lease permits |
| S-014 | W2 | Name, reserved-token, duplicate, and selector corner cases — MANDATORY | S-014.01, S-014.02, S-014.03, S-014.04 | F + independent assigned L/N; shared only if lease permits |
| S-015 | W5 | Network interruption during live traffic — MANDATORY | S-015.01, S-015.02, S-015.03, S-015.04 | F + separately assigned Agent and actual LAN target/source |
| S-017 | W4 | DNS, TLS, and public-hostname failure/recovery — MANDATORY | S-017.01, S-017.02, S-017.03, S-017.04, S-017.05, S-017.06, S-017.07 | F + L/N + E; exclusive for DNS/TLS/global setting |
| S-018 | W2 | ConfigurationBundle schema/patch corner cases — MANDATORY | S-018.01, S-018.02, S-018.03 | F + independent assigned L/N; shared only if lease permits |
| S-020 | W2 | Boundary and capacity off-by-one cases — MANDATORY | S-020.01, S-020.02, S-020.03 | F + independent assigned L/N; shared only if lease permits |
| S-021 | W5 | Failure during mutation/activation — MANDATORY on disposable environment | S-021.01, S-021.02, S-021.03 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-022 | W5 | Long-lived, half-close, abrupt-close, and idle connection cases — MANDATORY | S-022.01, S-022.02, S-022.03, S-022.04 | F + separately assigned Agent and actual LAN target/source |
| S-023 | W1 | Bootstrap catalog false-HEALTHY prevention — MANDATORY | S-023.01, S-023.02, S-023.03 | F + independent assigned L/N; shared only if lease permits |
| S-024 | W5 | Human/operator/admin misconfiguration and recovery matrix — MANDATORY | S-024.01, S-024.02, S-024.03, S-024.04, S-024.05, S-024.06, S-024.07, S-024.08 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| S-025 | W5 | Repetition, idempotency, and sequence permutation — MANDATORY | S-025.01, S-025.02, S-025.03, S-025.04, S-025.05, S-025.06, S-025.07 | F exclusive for policy/global/outage; actual assigned L/N as needed |
| C-001 | W1 | All applicable test hosts online simultaneously — MANDATORY | C-001.01, C-001.02, C-001.03 | F exclusive + all applicable assigned Agents/targets |
| C-002 | W1 | Parallel enrollment across all hosts — MANDATORY | C-002.01, C-002.02, C-002.03 | F exclusive + all applicable assigned Agents/targets |
| C-003 | W2 | Parallel Remote Service creation and endpoint allocation — MANDATORY | C-003.01, C-003.02, C-003.03 | F exclusive + all applicable assigned Agents/targets |
| C-004 | W5 | Simultaneous real traffic on all hosts — MANDATORY | C-004.01, C-004.02, C-004.03 | F exclusive + all applicable assigned Agents/targets |
| C-005 | W3 | Parallel Internet Access from multiple protected sources — MANDATORY | C-005.01, C-005.02 | F exclusive + all applicable assigned Agents/targets |
| C-006 | W3 | Parallel AI/MCP identities and calls — MANDATORY for v2.4.0 | direct AI companion + actual full client receipt | F direct admin; M+Agent actual client separately |
| C-007 | W3 | Policy mutation while all-host traffic is active — MANDATORY | C-007.01, C-007.02, C-007.03 | F exclusive + all applicable assigned Agents/targets |
| C-008 | W5 | Simultaneous Agent restart/reconnect storm — MANDATORY | C-008.01, C-008.02, C-008.03 | F exclusive + all applicable assigned Agents/targets |
| C-009 | W5 | Server outage with all Agents active — MANDATORY | C-009.01, C-009.02, C-009.03 | F exclusive + all applicable assigned Agents/targets |
| C-010 | W2 | Parallel ConfigurationBundle apply — MANDATORY | C-010.01, C-010.02, C-010.03 | F exclusive + all applicable assigned Agents/targets |
| C-011 | W5 | Concurrent destructive/race cases — MANDATORY | C-011.01, C-011.02, C-011.03, C-011.04 | F exclusive + all applicable assigned Agents/targets |
| C-012 | W6 | All-host simultaneous reboot recovery — MANDATORY on disposable/approved hosts | C-012.01, C-012.02, C-012.03 | F exclusive + all applicable assigned Agents/targets |
| C-013 | W6 | Parallel Agent update/restart convergence — MANDATORY on disposable/approved hosts | C-013.01, C-013.02, C-013.03 | F exclusive + all applicable assigned Agents/targets |
| C-014 | W5 | Parallel mixed lifecycle operations — MANDATORY | C-014.01, C-014.02, C-014.03 | F exclusive + all applicable assigned Agents/targets |
| C-015 | W5 | Parallel role-and-mistake storm — MANDATORY | C-015.01, C-015.02, C-015.03 | F exclusive + all applicable assigned Agents/targets |
| P-001 | W7 | Direct-path baseline — MANDATORY | P-001.01, P-001.02 | F measured campaign + E/assigned load hosts; G for egress |
| P-002 | W7 | Remote Access one-way throughput: User -> target — MANDATORY | P-002.01, P-002.02 | F measured campaign + E/assigned load hosts; G for egress |
| P-003 | W7 | Remote Access one-way throughput: target -> User — MANDATORY | P-003.01, P-003.02 | F measured campaign + E/assigned load hosts; G for egress |
| P-004 | W7 | Remote Access simultaneous full-duplex throughput — MANDATORY | P-004.01, P-004.02 | F measured campaign + E/assigned load hosts; G for egress |
| P-005 | W7 | Connection establishment rate / CPS — MANDATORY | P-005.01, P-005.02, P-005.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-006 | W7 | Concurrent active connections — MANDATORY | P-006.01, P-006.02, P-006.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-007 | W7 | Connect/request latency — MANDATORY | P-007.01, P-007.02 | F measured campaign + E/assigned load hosts; G for egress |
| P-008 | W7 | Mixed-service workload — MANDATORY | P-008.01, P-008.02, P-008.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-009 | W7 | Multi-host scale — MANDATORY | P-009.01, P-009.02, P-009.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-010 | W7 | Internet Access throughput and bidirectional application data — MANDATORY | P-010.01, P-010.02, P-010.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-011 | W7 | AI/MCP performance — MANDATORY for v2.4.0 | direct AI companion + actual full client receipt | F direct admin; M+Agent actual client separately |
| P-012 | W7 | Connection churn and reconnect storm — MANDATORY | P-012.01, P-012.02, P-012.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-013 | W7 | Soak / long-duration stability — MANDATORY | P-013.01, P-013.02, P-013.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-014 | W7 | Backup/restart/recovery under load — MANDATORY | P-014.01, P-014.02, P-014.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-015 | W7 | Aggregate all-host throughput and fairness — MANDATORY | P-015.01, P-015.02, P-015.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-016 | W7 | CPS while throughput and policy load are active — MANDATORY | P-016.01, P-016.02, P-016.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-017 | W7 | Recovery-time performance — MANDATORY | P-017.01, P-017.02, P-017.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-018 | W7 | Operational commands under load — MANDATORY | P-018.01, P-018.02, P-018.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-019 | W7 | Extended endurance profiles — OPTIONAL unless explicitly selected | P-019.01, P-019.02, P-019.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-020 | W7 | Network impairment characterization — MANDATORY when test infrastructure supports controlled impairment | P-020.01, P-020.02, P-020.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-021 | W7 | Saturation and post-saturation recovery — MANDATORY | P-021.01, P-021.02, P-021.03, P-021.04 | F measured campaign + E/assigned load hosts; G for egress |
| P-022 | W7 | Control-plane plus data-plane mixed pressure — MANDATORY | P-022.01, P-022.02, P-022.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-023 | W7 | Maximum available topology mixed-stress operation — MANDATORY | P-023.01, P-023.02, P-023.03 | F measured campaign + E/assigned load hosts; G for egress |
| P-024 | W7 | Continuous function-under-load collision matrix — MANDATORY | P-024.01, P-024.02, P-024.03, P-024.04, P-024.05, P-024.06, P-024.07, P-024.08, P-024.09 | F measured campaign + E/assigned load hosts; G for egress |
| X-001 | W8 | Exact cross-repository identity — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-002 | W8 | Plugin package and MCP declaration — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-003 | W8 | OAuth 2.1 / owner-consent flow — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-004 | W8 | MCP relay pass-through — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-005 | W8 | DRLink policy result passthrough — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-007 | W8 | Core vs Plugin acceptance separation — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-008 | W8 | OAuth concurrency and durable state — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-009 | W8 | Plugin OAuth state backup/restore — CONDITIONAL | external full profile only | M + allocated Agent/client; external conditional |
| X-010 | W8 | Real ChatGPT Plugin acceptance — CONDITIONAL when environment is available | external full profile only | M + allocated Agent/client; external conditional |

## Public paths: command, role, confirmation, owning user journey

Every path is mandatory for Direct CLI evidence in ALL_CLI_USER_JOURNEYS. For each path freeze valid subcommands, selectors, documented public flags, argument/default/boundary variants and wizard/REPL/direct forms from the runtime; use actual live help/completion before source reconciliation. A path with no effect argument must not be counted by help alone. Capture wrong-role and invalid input, cancellation and actual allowed effect; read-only at idle+load, state mutation 3 times per contract. Public --json/--yes are cross-cutting where supported; explicit exceptions remain TTY. Hidden legacy options are not public requirements. No private fixture values in the source catalog.

| CLI path | Role | Public flags from catalog | Confirmation | Owning scenario(s) |
|---|---|---|---|---|
| `show status` | any | — | none | O-001 |
| `show agent` | client | — | none | O-001 |
| `show managed-host-groups` | server | — | none | A-001 / O-004 |
| `show managed-host-group` | server | — | none | A-001 / O-004 |
| `show enrollments` | server | — | none | O-002 / O-003 / A-012 |
| `show enrollment` | server | — | none | O-002 / O-003 / A-012 |
| `set managed-host-group` | server | --description | none | A-001 / O-004 |
| `set enrollment` | server | — | none | O-002 / O-003 / A-012 |
| `set enrollment bulk` | server | — | none | O-002 / O-003 / A-012 |
| `set server` | server | — | none | A-018 / U-009 |
| `unset managed-host-group` | server | — | y_n | A-001 / O-004 |
| `unset enrollment` | server | — | y_n | O-002 / O-003 / A-012 |
| `unset server` | server | — | none | A-018 / U-009 |
| `system version` | any | — | none | O-001 |
| `system status` | server | — | none | O-001 |
| `system info` | client | — | none | O-001 |
| `system backup` | server | — | none | A-009 / S-010 |
| `system backup validate` | server | — | none | A-009 / S-010 |
| `system restore` | server | — | y_n | A-009 / S-010 |
| `system update product` | any | — | none | O-009 / A-019 |
| `system update engine` | any | — | none | O-009 / A-019 |
| `system update check-engine` | server | — | none | O-009 / A-019 |
| `system update check-rollback` | server | — | none | A-019 / A-020 |
| `system update rollback` | server | — | y_n | A-019 / A-020 |
| `system diagnostics` | any | --json, --verbose, --quiet | none | O-008 / S-008 |
| `system support-bundle` | any | --output | none | O-008 / S-008 |
| `system audit` | server | — | none | A-008 / A-017 |
| `system pause` | client | — | none | O-006 / O-005 / O-010 |
| `system resume` | client | — | none | O-006 / O-005 / O-010 |
| `system restart` | client | — | none | O-006 / O-005 / O-010 |
| `system autostart` | client | — | none | O-006 / O-005 / O-010 |
| `system autostart enable` | client | — | none | O-006 / O-005 / O-010 |
| `system autostart disable` | client | — | none | O-006 / O-005 / O-010 |
| `system uninstall` | any | — | y_n | O-011 / A-015 |
| `system history` | any | — | none | A-011 / U-013 |
| `system clear` | any | — | none | A-011 / U-013 |
| `menu` | any | — | none | O-001 |
| `help` | any | — | none | O-001 |
| `exit` | any | — | none | O-001 |
| `show remote-access` | server | — | none | A-004 / U-003 |
| `show internet-access` | server | — | none | A-005 / U-006 |
| `show ai-access` | server | — | none | A-006 / DA-01..DA-10 |
| `set remote-access` | server | — | conditional_y_n | A-004 / U-003 |
| `set remote-access enabled` | server | — | none | A-004 / U-003 |
| `set remote-access disabled` | server | — | conditional_y_n | A-004 / U-003 |
| `set internet-access` | server | — | conditional_y_n | A-005 / U-006 |
| `set internet-access enabled` | server | — | conditional_y_n | A-005 / U-006 |
| `set internet-access disabled` | server | — | conditional_y_n | A-005 / U-006 |
| `set ai-access` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `set ai-access enabled` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `set ai-access disabled` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `unset remote-access` | server | — | conditional_y_n | A-004 / U-003 |
| `unset remote-access policy` | server | — | y_n | A-004 / U-003 |
| `unset internet-access` | server | — | conditional_y_n | A-005 / U-006 |
| `unset internet-access policy` | server | — | y_n | A-005 / U-006 |
| `unset ai-access` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `unset ai-access policy` | server | — | y_n | A-006 / DA-01..DA-10 |
| `test remote-access` | server | — | none | A-004 / U-003 |
| `test internet-access` | server | — | none | A-005 / U-006 |
| `test ai-access` | server | — | none | A-006 / DA-01..DA-10 |
| `system revisions` | server | — | none | A-008 / A-017 |
| `system revision` | server | — | none | A-008 / A-017 |
| `system diff` | server | — | none | A-008 / A-017 |
| `system rollback` | server | — | y_n | A-008 / A-017 |
| `system export configuration` | any | — | none | O-007 / O-014 / A-010 |
| `test configuration` | any | — | none | O-007 / O-014 / A-010 |
| `system diff configuration` | any | — | none | O-007 / O-014 / A-010 |
| `system apply configuration` | any | — | y_n | O-007 / O-014 / A-010 |
| `unset mcp-server` | server | — | none | A-006 / DA-01..DA-10 |
| `unset mcp-server purge` | server | — | y_n | A-006 / DA-01..DA-10 |
| `system certificate` | server | — | none | U-009 / S-017 |
| `system certificate issue` | server | — | none | U-009 / S-017 |
| `system certificate import` | server | — | none | U-009 / S-017 |
| `system certificate renew` | server | — | none | U-009 / S-017 |
| `system certificate status` | server | — | none | U-009 / S-017 |
| `system certificate preflight` | server | — | none | U-009 / S-017 |
| `system certificate remote-service status` | server | — | none | A-018 / S-017 |
| `system certificate remote-service import` | server | — | none | A-018 / S-017 |
| `system certificate remote-service issue` | server | — | y_n | A-018 / S-017 |
| `system certificate remote-service renew` | server | — | y_n | A-018 / S-017 |
| `system certificate remote-service rollback` | server | — | y_n | A-018 / S-017 |
| `system certificate remote-service revoke` | server | — | y_n | A-018 / S-017 |
| `system certificate remote-service import-origin-trust` | server | — | none | A-018 / S-017 |
| `system certificate remote-service wildcard set` | server | — | none | A-018 / S-017 |
| `system certificate remote-service wildcard status` | server | — | none | A-018 / S-017 |
| `system certificate remote-service wildcard check` | server | — | none | A-018 / S-017 |
| `system certificate remote-service wildcard renew` | server | — | none | A-018 / S-017 |
| `system certificate remote-service wildcard remove` | server | — | y_n | A-018 / S-017 |
| `show network-objects` | server | — | none | A-002 / A-007 |
| `show network-object` | server | — | none | A-002 / A-007 |
| `show network-groups` | server | — | none | A-002 / A-007 |
| `show network-group` | server | — | none | A-002 / A-007 |
| `set network-object` | server | — | conditional_y_n | A-002 / A-007 |
| `set network-group` | server | — | conditional_y_n | A-002 / A-007 |
| `unset network-object` | server | — | y_n | A-002 / A-007 |
| `unset network-group` | server | — | y_n | A-002 / A-007 |
| `show service-objects` | server | — | none | A-003 / A-007 |
| `show service-object` | server | — | none | A-003 / A-007 |
| `show service-groups` | server | — | none | A-003 / A-007 |
| `show service-group` | server | — | none | A-003 / A-007 |
| `set service-object` | server | — | conditional_y_n | A-003 / A-007 |
| `set service-group` | server | — | conditional_y_n | A-003 / A-007 |
| `unset service-object` | server | — | y_n | A-003 / A-007 |
| `unset service-group` | server | — | y_n | A-003 / A-007 |
| `show permission-objects` | server | — | none | A-006 / DA-01..DA-10 |
| `show permission-object` | server | — | none | A-006 / DA-01..DA-10 |
| `show permission-groups` | server | — | none | A-006 / DA-01..DA-10 |
| `show permission-group` | server | — | none | A-006 / DA-01..DA-10 |
| `set permission-object` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `set permission-group` | server | — | conditional_y_n | A-006 / DA-01..DA-10 |
| `unset permission-object` | server | — | y_n | A-006 / DA-01..DA-10 |
| `unset permission-group` | server | — | y_n | A-006 / DA-01..DA-10 |
| `set managed-host` | server | — | none | A-001 / O-004 |
| `show managed-services` | server | — | none | A-001 / O-004 |
| `show managed-hosts` | server | — | none | A-001 / O-004 |
| `show managed-host` | server | — | none | A-001 / O-004 |
| `unset managed-host` | server | — | y_n | A-001 / O-004 |
| `show ai-identities` | server | — | none | A-006 / DA-01..DA-10 |
| `show ai-identity` | server | — | none | A-006 / DA-01..DA-10 |
| `set mcp-server` | server | — | none | A-006 / DA-01..DA-10 |
| `set ai-identity` | server | — | none | A-006 / DA-01..DA-10 |
| `unset ai-identity` | server | — | y_n | A-006 / DA-01..DA-10 |
| `show ai-access-log` | server | — | none | A-006 / DA-01..DA-10 |
| `show ai-access-log identity` | server | — | none | A-006 / DA-01..DA-10 |
| `show ai-access-log destination` | server | — | none | A-006 / DA-01..DA-10 |
| `show ai-access-log permission` | server | — | none | A-006 / DA-01..DA-10 |
| `show remote-services` | client | — | none | O-004 / U-002 |
| `show remote-service` | client | — | none | O-004 / U-002 |
| `set remote-service` | client | — | none | O-004 / U-002 |
| `unset remote-service` | client | — | y_n | O-004 / U-002 |
| `system execution` | any | — | conditional_y_n | A-011 / A-019 / DA-06 / DA-07 |
| `system synchronize` | client | — | none | O-006 / O-005 / O-010 |
| `set proxy` | client | — | none | U-006 / U-012 |
| `show proxy` | client | — | none | U-006 / U-012 |
| `unset proxy` | client | — | none | U-006 / U-012 |

## Public argument and example variants (auditor reconciliation)

Each catalog example is a static seed, not a command to execute literally. Replace sample resource names, paths and endpoints with assigned owned fixtures. The acting user discovers the path from installed CLI. Record each distinct valid variant and applicable role; wrong role, malformed/omitted/extra arguments, invalid enum, wrong selector, —help, completion and default confirmations are separate negative/discovery evidence. Inspect runtime tail grammar and UX for variants absent from examples; no source-only command counts as accessible.

| Path | Required/optional argument names; enumerated values | Public example variants |
|---|---|---|
| `show status` | none | show status |
| `show agent` | none | show agent |
| `show managed-host-groups` | none | show managed-host-groups |
| `show managed-host-group` | <GROUP> (required) | show managed-host-group edge |
| `show enrollments` | none | show enrollments |
| `show enrollment` | <ENROLLMENT> (required) | show enrollment enr_example |
| `set managed-host-group` | <GROUP> (optional); tail=any; enumerate from installed help | set managed-host-group edge ; set managed-host-group edge name edge-sites |
| `set enrollment` | <MODE> (optional): zero-touch, manual, bulk; tail=flags; enumerate from installed help | set enrollment ; set enrollment zero-touch ; set enrollment manual ; set enrollment bulk |
| `set enrollment bulk` | tail=flags; enumerate from installed help | set enrollment bulk |
| `set server` | public-hostname\|bootstrap-hostname\|publication-domain\|web-publishing (required): public-hostname, bootstrap-hostname, publication-domain, web-publishing; <value> (required); tail=any; enumerate from installed help | set server public-hostname frp.example.com ; set server bootstrap-hostname bootstrap.example.com ; set server publication-domain web.example.com ; set server web-publishing enabled review ; set server web-publishing enabled |
| `unset managed-host-group` | <GROUP> (required) | unset managed-host-group edge |
| `unset enrollment` | <ENROLLMENT-ID> (required) | unset enrollment 0011223344556677 |
| `unset server` | public-hostname\|bootstrap-hostname\|publication-domain (required): public-hostname, bootstrap-hostname, publication-domain; tail=any; enumerate from installed help | unset server public-hostname ; unset server bootstrap-hostname ; unset server publication-domain |
| `system version` | none | system version |
| `system status` | none | system status |
| `system info` | none | system info |
| `system backup` | <path> (optional); [encrypted] (optional): encrypted; tail=flags; enumerate from installed help | system backup ; system backup /var/lib/drlink/backups/b.tar.gz ; system backup /mnt/backup/server.sealed encrypted |
| `system backup validate` | <path> (required); tail=flags; enumerate from installed help | system backup validate /var/lib/drlink/backups/b.tar.gz |
| `system restore` | <path> (required); [withdraw-execution] (optional): withdraw-execution | system restore /var/lib/drlink/backups/b.tar.gz ; system restore /var/lib/drlink/backups/b.tar.gz withdraw-execution |
| `system update product` | tail=flags; enumerate from installed help | system update product |
| `system update engine` | tail=flags; enumerate from installed help | system update engine |
| `system update check-engine` | tail=flags; enumerate from installed help | system update check-engine |
| `system update check-rollback` | tail=flags; enumerate from installed help | system update check-rollback |
| `system update rollback` | tail=flags; enumerate from installed help | system update check-rollback ; system update rollback |
| `system diagnostics` | <SCOPE> (optional): control-plane, runtime, mcp; tail=flags; enumerate from installed help | system diagnostics ; system diagnostics mcp ; system diagnostics control-plane |
| `system support-bundle` | [PATH] (optional); tail=any; enumerate from installed help | system support-bundle ; system support-bundle /tmp/bundle.tgz |
| `system audit` | tail=any; enumerate from installed help | system audit ; system audit last 20 ; system audit managed-host ubuntu-prod ; system audit event backup.created |
| `system pause` | none | system pause |
| `system resume` | none | system resume |
| `system restart` | none | system restart |
| `system autostart` | none | system autostart |
| `system autostart enable` | none | system autostart enable |
| `system autostart disable` | none | system autostart disable |
| `system uninstall` | none | system uninstall |
| `system history` | none | system history |
| `system clear` | none | system clear |
| `menu` | none | menu |
| `help` | tail=any; enumerate from installed help | help ; help remote-services ; help workflows |
| `exit` | none | exit |
| `show remote-access` | tail=any; enumerate from installed help | show remote-access |
| `show internet-access` | tail=any; enumerate from installed help | show internet-access |
| `show ai-access` | <RULE> (optional); tail=any; enumerate from installed help | show ai-access ; show ai-access readonly-support |
| `set remote-access` | RULE (required); tail=any; enumerate from installed help | set remote-access <RULE> ; set remote-access block-partner mode blacklist source partner-office destination ubuntu-prod service ssh enabled ; set remote-access allow-partner mode whitelist source partner-office destination ubuntu-prod service ssh enabled expires 24h ; set remote-access enabled ; set remote-access disabled |
| `set remote-access enabled` | none | set remote-access enabled |
| `set remote-access disabled` | none | set remote-access disabled |
| `set internet-access` | RULE (required); tail=any; enumerate from installed help | set internet-access <RULE> ; set internet-access github-https mode whitelist source ubuntu-prod destination github service https enabled ; set internet-access github-https mode whitelist source ubuntu-prod destination github service https enabled expires 24h ; set internet-access enabled ; set internet-access disabled |
| `set internet-access enabled` | none | set internet-access enabled |
| `set internet-access disabled` | none | set internet-access disabled |
| `set ai-access` | RULE (optional); tail=any; enumerate from installed help | set ai-access ; set ai-access <RULE> ; set ai-access allow-ops source automation-ai destination production-servers permission operations enabled ; set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only paths '/var/lib/vendor/**' enabled ; set ai-access allow-read source automation-ai destination ubuntu-prod permission read-only paths '/var/lib/vendor/**' enabled expires 24h ; set ai-access enabled ; set ai-access disabled |
| `set ai-access enabled` | none | set ai-access enabled |
| `set ai-access disabled` | none | set ai-access disabled |
| `unset remote-access` | <RULE> (required); tail=any; enumerate from installed help | unset remote-access <RULE> |
| `unset remote-access policy` | none | unset remote-access policy |
| `unset internet-access` | <RULE> (required); tail=any; enumerate from installed help | unset internet-access <RULE> |
| `unset internet-access policy` | none | unset internet-access policy |
| `unset ai-access` | <RULE> (required); tail=any; enumerate from installed help | unset ai-access <RULE> |
| `unset ai-access policy` | none | unset ai-access policy |
| `test remote-access` | tail=any; enumerate from installed help | test remote-access source partner-office destination ubuntu-prod service ssh |
| `test internet-access` | tail=any; enumerate from installed help | test internet-access source ubuntu-prod destination github service https |
| `test ai-access` | tail=any; enumerate from installed help | test ai-access source automation-ai destination production-servers permission operations ; test ai-access source automation-ai destination ubuntu-prod permission read-only path /var/lib/vendor/app.log |
| `system revisions` | none | system revisions |
| `system revision` | <REVISION> (required) | system revision 12 |
| `system diff` | <REVISION_A> (required); <REVISION_B> (required) | system diff 12 13 |
| `system rollback` | <REVISION> (required) | system rollback 12 |
| `system export configuration` | FILE (required); tail=flags; enumerate from installed help | system export configuration drlink.yaml |
| `test configuration` | <file\|-> (required) | test configuration drlink.yaml ; test configuration - |
| `system diff configuration` | <file\|-> (required) | system diff configuration drlink.yaml ; system diff configuration - |
| `system apply configuration` | <file\|-> (required) | system apply configuration drlink.yaml ; system apply configuration - |
| `unset mcp-server` | none | unset mcp-server |
| `unset mcp-server purge` | none | unset mcp-server purge |
| `system certificate` | <OPERATION> (required): issue, import, renew, status, preflight, remote-service; tail=any; enumerate from installed help | system certificate issue ; system certificate import /path/fullchain.pem /path/privkey.pem ; system certificate renew ; system certificate status ; system certificate preflight ; system certificate remote-service status ; system certificate remote-service wildcard set cloudflare ; system certificate remote-service wildcard set cloudflare staging ; system certificate remote-service wildcard status ; system certificate remote-service wildcard check ; system certificate remote-service wildcard renew ; system certificate remote-service wildcard remove ; system certificate remote-service issue <FQDN> ; system certificate remote-service issue <FQDN> auto-renew ; system certificate remote-service renew <FQDN> <REVISION> ; system certificate remote-service renew <FQDN> <REVISION> auto-renew ; system certificate remote-service import /path/fullchain.pem /path/privkey.pem ; system certificate remote-service import-origin-trust <NAME> <CA> ; system certificate remote-service rollback <SCOPE> <REVISION> ; system certificate remote-service revoke <SCOPE> <REVISION> |
| `system certificate issue` | none | system certificate issue |
| `system certificate import` | <CERT> (required); <KEY> (required); CHAIN (optional) | system certificate import /path/fullchain.pem /path/privkey.pem |
| `system certificate renew` | none | system certificate renew |
| `system certificate status` | none | system certificate status |
| `system certificate preflight` | none | system certificate preflight |
| `system certificate remote-service status` | none | system certificate remote-service status |
| `system certificate remote-service import` | <CERT> (required); <KEY> (required); CHAIN (optional) | system certificate remote-service import /path/fullchain.pem /path/privkey.pem |
| `system certificate remote-service issue` | <FQDN> (required); auto-renew (optional): auto-renew | system certificate remote-service issue <FQDN> ; system certificate remote-service issue <FQDN> auto-renew |
| `system certificate remote-service renew` | <FQDN> (required); <REVISION> (required); auto-renew (optional): auto-renew | system certificate remote-service renew <FQDN> <REVISION> ; system certificate remote-service renew <FQDN> <REVISION> auto-renew |
| `system certificate remote-service rollback` | <SCOPE> (required); <REVISION> (required) | system certificate remote-service rollback <SCOPE> <REVISION> |
| `system certificate remote-service revoke` | <SCOPE> (required); <REVISION> (required) | system certificate remote-service revoke <SCOPE> <REVISION> |
| `system certificate remote-service import-origin-trust` | <NAME> (required); <CA> (required) | system certificate remote-service import-origin-trust <NAME> <CA> |
| `system certificate remote-service wildcard set` | <PROVIDER> (required): cloudflare; staging (optional): staging | system certificate remote-service wildcard set cloudflare ; system certificate remote-service wildcard set cloudflare staging |
| `system certificate remote-service wildcard status` | none | system certificate remote-service wildcard status |
| `system certificate remote-service wildcard check` | none | system certificate remote-service wildcard check |
| `system certificate remote-service wildcard renew` | none | system certificate remote-service wildcard renew |
| `system certificate remote-service wildcard remove` | none | system certificate remote-service wildcard remove |
| `show network-objects` | none | show network-objects |
| `show network-object` | OBJECT (required); [VIEW] (optional): references; tail=any; enumerate from installed help | show network-object <OBJECT> ; show network-object <OBJECT> references |
| `show network-groups` | none | show network-groups |
| `show network-group` | GROUP (required); [VIEW] (optional): references; tail=any; enumerate from installed help | show network-group <GROUP> ; show network-group <GROUP> references |
| `set network-object` | NAME (required); tail=any; enumerate from installed help | set network-object <NAME> ; set network-object office-admin type ip value 203.0.113.10 |
| `set network-group` | NAME (required); tail=any; enumerate from installed help | set network-group <NAME> ; set network-group approved-admins members office-admin,vpn-admin |
| `unset network-object` | OBJECT (required) | unset network-object <OBJECT> |
| `unset network-group` | GROUP (required) | unset network-group <GROUP> |
| `show service-objects` | none | show service-objects |
| `show service-object` | SERVICE (required); [VIEW] (optional): references; tail=any; enumerate from installed help | show service-object <SERVICE> ; show service-object <SERVICE> references |
| `show service-groups` | none | show service-groups |
| `show service-group` | GROUP (required); [VIEW] (optional): references; tail=any; enumerate from installed help | show service-group <GROUP> ; show service-group <GROUP> references |
| `set service-object` | NAME (required); tail=any; enumerate from installed help | set service-object <NAME> ; set service-object postgres type tcp port 5432 ; set service-object portal application https ; set service-object web8080 application http port 8080 |
| `set service-group` | NAME (required); tail=any; enumerate from installed help | set service-group <NAME> ; set service-group web-services members http,https |
| `unset service-object` | SERVICE (required) | unset service-object <SERVICE> |
| `unset service-group` | GROUP (required) | unset service-group <GROUP> |
| `show permission-objects` | none | show permission-objects |
| `show permission-object` | PERMISSION (required) | show permission-object <PERMISSION> |
| `show permission-groups` | none | show permission-groups |
| `show permission-group` | GROUP (required) | show permission-group <GROUP> |
| `set permission-object` | NAME (required); tail=any; enumerate from installed help | set permission-object <NAME> ; set permission-object read-only permissions host-info,process-read,file-read |
| `set permission-group` | NAME (required); tail=any; enumerate from installed help | set permission-group <NAME> ; set permission-group operations members read-only,operator |
| `unset permission-object` | PERMISSION (required) | unset permission-object <PERMISSION> |
| `unset permission-group` | GROUP (required) | unset permission-group <GROUP> |
| `set managed-host` | HOST (required); group\|remote-service (required): group, remote-service; <GROUP\|NAME> (required) | set managed-host ubuntu-prod group edge ; set managed-host ubuntu-prod remote-service https ; set managed-host ubuntu-prod remote-service portal service https publication fqdn enabled ; set managed-host <HOST> remote-service <NAME> move start hostname auto ; set managed-host <HOST> remote-service <NAME> move finish ; set managed-host <HOST> remote-service <NAME> move cancel |
| `show managed-services` | none | show managed-services |
| `show managed-hosts` | none | show managed-hosts |
| `show managed-host` | HOST (required); [VIEW] (optional): remote-services, agent, addresses; tail=any; enumerate from installed help | show managed-host <HOST> ; show managed-host <HOST> remote-services ; show managed-host <HOST> remote-services moves ; show managed-host <HOST> agent ; show managed-host <HOST> addresses |
| `unset managed-host` | HOST (required); group\|remote-service (optional): group, remote-service; <GROUP\|NAME> (optional) | unset managed-host ubuntu-prod ; unset managed-host ubuntu-prod group edge ; unset managed-host ubuntu-prod remote-service https |
| `show ai-identities` | none | show ai-identities |
| `show ai-identity` | IDENTITY (required) | show ai-identity <IDENTITY> |
| `set mcp-server` | <SETTING> (optional): hostname, mode, contact-email, acme-environment, acme-directory; tail=any; enumerate from installed help | set mcp-server ; set mcp-server hostname mcp.example.com ; set mcp-server mode auto-acme ; set mcp-server contact-email ops@example.com ; set mcp-server acme-environment staging |
| `set ai-identity` | <IDENTITY> (optional); ACTION (optional): rotate, revoke, authentication, oauth-redirect, approve, deny; tail=any; enumerate from installed help | set ai-identity chatgpt ; set ai-identity chatgpt approve <PENDING-ID> ; set ai-identity chatgpt deny <PENDING-ID> ; set ai-identity chatgpt rotate ; set ai-identity chatgpt revoke ; set ai-identity chatgpt authentication oauth ; set ai-identity chatgpt oauth-redirect https://localhost/callback |
| `unset ai-identity` | IDENTITY (required) | unset ai-identity <IDENTITY> |
| `show ai-access-log` | none | show ai-access-log |
| `show ai-access-log identity` | <IDENTITY> (required) | show ai-access-log identity <IDENTITY> |
| `show ai-access-log destination` | <DESTINATION> (required) | show ai-access-log destination <DESTINATION> |
| `show ai-access-log permission` | <PERMISSION> (required) | show ai-access-log permission <PERMISSION> |
| `show remote-services` | none | show remote-services |
| `show remote-service` | NAME (required) | show remote-service <NAME> |
| `set remote-service` | NAME (required); tail=any; enumerate from installed help | set remote-service <NAME> ; set remote-service ssh-access service ssh enabled ; set remote-service vendor-api destination this-host service vendor-fixed-tcp enabled ; set remote-service portal service https publication fqdn enabled |
| `unset remote-service` | NAME (required) | unset remote-service <NAME> |
| `system execution` | <ACTION> (optional): status, configure, withdraw, exception; <status\|approve\|withdraw> (optional); <HOST> (optional) | system execution ; system execution status ; system execution configure ; system execution withdraw ; system execution exception status ; system execution exception approve app-01 ; system execution exception withdraw app-01 |
| `system synchronize` | none | system synchronize |
| `set proxy` | <URL> (required) | set proxy http://10.10.10.100:8080 |
| `show proxy` | none | show proxy |
| `unset proxy` | none | unset proxy |

**Static inventory:** 116 original IDs, 102 CLI-only retained IDs, 354 criterion groups, 135 public command paths and 240 catalog example entries. All 10 Direct AI administration companion cells are additional requirements for the combined CLI campaign. Actual executed coverage remains NOT_RUN until installed-host receipts exist.
