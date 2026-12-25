# Data Relay Link 3.0 acceptance plan

> **Status:** plan for the 3.0 development candidate. It is not a result: write results
> with the exact commit, date, host and log location.
> **Authority:** gates come from `DATA_RELAY_ROADMAP.md` section 18. User journeys come
> from `FULL_USER_E2E_SCENARIOS.md`. This plan adds what is new in 3.0.

## 1. Rules

1. Test one commit. A later commit starts the affected stages again.
2. Record each item as PASS, FAIL or NOT_RUN. A simulated result never counts for an item
   that asks for a real host, client or person.
3. Use hosts, accounts, domains and certificates that belong to 3.0 only. Never use a
   host, service or account of a released line.
4. Install natively. Do not use containers.
5. Use the test hosts that the owner provides. Do not create virtual machines, and do not
   put 3.0 on a host that a released line is using.
6. Confirm the machine, not only its SSH alias or address. The scripts compare
   `FRP_E2E_SERVER_HOSTNAME` with the host before they change anything.

## 2. What is needed

| Resource | Used for | Minimum |
|---|---|---|
| Server host, disposable, systemd, public IP | install, upgrade, recovery, removal, privilege split | 1, Ubuntu 24.04, 2 vCPU, 4 GB |
| Second Server host | upgrade from the last stable release, restore on a new host | 1 |
| Agent hosts, disposable | real traffic, reboot, staged update | Linux 2, Windows 1, macOS 1 |
| DNS name and TLS certificate | single443, MCP, proxy sign-in | 1 name |
| Separate ChatGPT and Claude user accounts | AI account isolation | 2 people |
| Agent release signing key | staged Agent update | held by the release owner |
| Private Foundation packages of the candidate | Web package build | read access for the build |
| People who have not used the product | usability tasks | 5, and 2 for the two-person request |

## 3. Stages

Run them in order. Stop at a FAIL in stages 1 to 4, because later results would not count.

### Stage 0: without a test host

```text
bash tests/run-all.sh                                    on a disposable runner only
(cd web && npm run test:journey && npm run test:p0)
python3 tests/qualify-100-host.py --seconds 60 --out qualify-100.json
```

### Stage 1: native install and privileges

`tests/run-v30-native-install-acceptance.sh` does I-01 to I-05, I-07 to I-10 and R-05 on one
disposable Server host. I-06 is `tests/test-web-host-lifecycle.sh`.

| ID | Check | Expected |
|---|---|---|
| I-01 | Install Core without the Web package | CLI, MCP and all access planes work; no Web unit, account or port |
| I-02 | Install the Web package | Web starts on its own account; Core services are not restarted |
| I-03 | `systemctl show -p User,NoNewPrivileges,ProtectSystem` for each `drlink-*` unit | values of the shipped units |
| I-04 | Read the control database, CA key and allocator key as each service account | only `drlink-egress` can, and only the database (`SECURITY.md` section 3); of the other files it can read none with a secret except its own TLS key |
| I-05 | Kill the Web network frontend, then the Web core service | access, CLI and MCP keep working; both restart |
| I-06 | Stop the installer at each step (`tests/test-web-host-lifecycle.sh` lists them) | earlier files, units and accounts are back |
| I-07 | Remove the Web package | only Web files, units and accounts go; Core data stays |
| I-08 | Run an Agent install command on the Server host | refused with the reason; no Agent file; Core keeps working (one installation has one role) |
| I-09 | Remove everything, install again | no leftovers; clean first start |
| I-10 | Stop every service, then start the egress services first | all run; the egress account can read the database |

### Stage 2: upgrade and recovery

`tests/run-v240-to-v300-upgrade-e2e.sh` does R-01 to R-03 and the Server part of R-06. It
needs the published tag `v2.4.0`, one disposable Server host and one disposable Agent host.
With another 2.4 tree (`FRP_V240_TREE`) it is a rehearsal and cannot qualify a release;
`FRP_E2E_UPGRADE_REHEARSAL=YES` then runs the Server part on one host, without an Agent and
a reboot. The workflow `v30-native-install` does this on every push. For the MCP sign-in of R-01, set `FRP_E2E_PAUSE_FOR_AI_SIGN_IN=YES` and connect a real client when
it asks. R-04 needs a second Server host and is done by hand.

| ID | Check | Expected |
|---|---|---|
| R-01 | Upgrade the last stable release with rules, Hosts, AI Identities and an MCP sign-in | database schema 5; policy decisions are the same before and after; the MCP sign-in continues |
| R-02 | Break the upgrade after files are replaced and before services start | the old version runs again with its old database |
| R-03 | Start the old version against a schema 5 database | it refuses to start and changes nothing |
| R-04 | Back up, restore on a new host | Hosts reconnect; AI accounts, Proxy Users, webhooks and audit are there |
| R-05 | Cut power during a configuration change | the change is complete or absent; `PRAGMA integrity_check` is `ok` |
| R-06 | Reboot the Server and each Agent host | everything returns without help |

### Stage 3: access with real traffic

| ID | Check | Expected |
|---|---|---|
| T-01 | Remote Access allow and deny, each platform | `FULL_USER_E2E_SCENARIOS.md` U-001 to U-005 |
| T-02 | Internet Access allow and deny | U-006, U-012 |
| T-03 | Proxy User: curl, git, apt, a browser through `https://<server>:6104` | right password passes only what the rule lists; wrong, disabled or missing is 407; the plain port never asks |
| T-04 | Temporary Access ends while a connection is open | new connections are denied; the open one stays |
| T-05 | Emergency Cutoff from CLI, Web and management MCP | new access denied within the time of one policy reload; clearing brings back the same rules |
| T-06 | Host quarantine and approval | no new access while quarantined; services and ports are kept |

### Stage 4: AI accounts with separate people

Person A, person B and a third account C connect their own ChatGPT or Claude to one server.

| ID | Account and grant | Expected |
|---|---|---|
| M-01 | A: Host 1, look only | host information works; commands and files are denied |
| M-02 | B: Host 2, commands | commands work on Host 2 only |
| M-03 | C: Host 1, read files under one path | only that path; no write, no command |
| M-04 | D: not registered, then disabled, then expired | denied; the log says why |
| M-05 | A, B and C work at the same time for 10 minutes | no answer of another account; each log entry has the right identity and connection |
| M-06 | Disconnect one client of A | A's other client, B and C continue; the client asks A to sign in again |
| M-07 | Connect a second person through the same hosted client | an Admin is asked again; the first person's account is not used |

### Stage 5: scale

`python3 tests/qualify-100-host.py` on the reference Server, then with 100 Hosts and one
real Agent of each platform among them. Record latency and CPU; set limits from the
measured values.

The workflow `v30-native-install` runs the script with virtual hosts on every push. It
checks that no request, change or audit event is lost. A shared runner is not the reference
Server, so its latency and CPU set no limit.

### Stage 6: Web with people

| ID | Check | Expected |
|---|---|---|
| W-01 | Admin, Operator and Read Only sign in and open every page | each sees and can do only what `WEB_MANAGEMENT.md` lists |
| W-02 | MFA on, off, recovery | as documented; works without internet |
| W-03 | Two-person access request | requester cannot approve; approval creates one Temporary Access rule |
| W-04 | Five new users do the tasks of `UI_REDESIGN_NOVICE_USABILITY_PROTOCOL_2026-10-14.md` | its pass level |
| W-05 | Keyboard only, screen reader, phone width | every task of W-01 can be finished |

### Stage 7: staged Agent update

Sign one real Agent artifact, then run canary, pause on failure, resume and rollback on the
Agent hosts. This needs the release signing key.

### Stage 8: the same commit twice

Repeat stages 1 to 6 on clean hosts. The roadmap gate needs two full passes of one commit.

## 4. Record

```text
COMMIT=
DATE_UTC=
HOSTS=
STAGE_0..8=PASS|FAIL|NOT_RUN
FAILED_IDS=
NOT_RUN_IDS_AND_REASON=
LOG_LOCATION=
```
