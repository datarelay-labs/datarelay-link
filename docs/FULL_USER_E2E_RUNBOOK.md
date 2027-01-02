# DataRelay Link 2.4 — Full User E2E runbook

The one execution document for a Full User E2E run and for a narrower CLI diagnostic. For new runs only: a run that already started keeps its own frozen contract. 3.0 and the Web Console are out of scope.

This page is for the person or agent who controls the run. The acting user never reads it: that user starts from the installed `drlink` and its own help.

| Question | Where the answer is |
|---|---|
| What must be true for each scenario | [Contract](FULL_USER_E2E_SCENARIOS.md), [359 Direct criteria](CLI_ONLY_E2E_CRITERIA.md), [criteria of the AI roles](FULL_E2E_AI_CRITERIA.md) |
| Which wave, hosts, lock, predecessors, fixtures and minutes; host schedule and time | [Execution matrix](CLI_E2E_EXECUTION_MATRIX.md), generated from `tools/e2e_execution_plan.py` |
| Which user mission covers which command, form and criterion | [Mission matrix](CLI_E2E_INTEGRATED_MISSION_MATRIX.md), generated from `tools/cli_e2e_mission_plan.py` |
| How to run, stop and continue | This page |
| What was wrong in earlier versions | [Audit of the Full campaign](FULL_E2E_AUDIT_20261225.md), [CLI audit](CLI_E2E_AUDIT_20261225.md), [why earlier runs did not finish](CLI_ONLY_E2E_BLOCKER_AUDIT.md) |

## 1. One campaign, two roles

A release needs two complete Full runs, PASS1 and PASS2, each in its own new directory on the same unchanged candidate. Each run holds all Direct CLI work and all AI client work. A separate CLI run before them is not required and its results cannot be taken over.

| Part of the run | Size | Ledger |
|---|---|---|
| Direct CLI scenarios | 102 scenarios, 359 criteria | `direct-results.tsv`, `criteria.json` |
| Command forms and AI administration | 137 commands, 1,023 forms, 1,672 cells, DA-01 to DA-10 | `companion.json` |
| AI client work | 14 Full-only scenarios and the AI part of 14 mixed ones, 86 criteria | `ai-roles.json` |
| Result for the release gate | 116 rows and the command trace | `scenario-results.tsv`, `cli-command-traceability.tsv`, both derived |

- Nobody types a scenario verdict for the release gate. `checkpoint` computes the 116 rows from the ledgers at any time.
- Direct work never proves AI work, and AI work never proves Direct work. Each has its own lease and closes on its own.
- The CLI Feature/Scenario Reconciliation, the machine qualification, CI and the owner's release decision stay separate gates.

## 2. Hosts

Use only the hosts of the owner-private inventory. Do not create another host of any kind. Do not check reachability first: the first real action on a host shows whether it answers.

`python3 tools/e2e_execution_plan.py estate` compares the documented estate, the private inventory and the SSH aliases without contacting a host.

| Lane | Hosts | Use |
|---|---|---|
| Functional Server | frp-e2e-server | One Server for all Direct scenarios and all load windows |
| Linux Agents | ubuntu22, ubuntu24, ubuntu26, debian12, debian13, rocky8, rocky9, al2023 | Agents, LAN targets, protected sources, load sources. They share one site network with each other |
| Windows, macOS | frp-e2e-windows, frp-e2e-macos | The only proof for their platform. Real workstations: no reset beyond the product |
| MCP Server | mcp-link | AI administration (DA-01 to DA-06, DA-08, DA-10) and all AI client work. Nothing else runs there. An Agent host that the AI lane needs is enrolled there for that time and then returns |
| Proxy lane | dev-drproxy | Customer proxy and Egress checks. Policy changes there need the existing administrator sign-in |
| Off-site client | frp-e2e-aws | The only registered Agent host in another network. See section 7 |
| Recovery Server | none assigned | frp-e2e-linux114 is the candidate. The private inventory still lists it as reserved. See section 7 |
| Never a target | frp-e2e-kvm, frp-e2e-proxmox and its aliases, frp-e2e-rocky9-rescue, frp-e2e-client, drl-a019-* | Management, or reserved for another purpose |

The functional Server, the Linux guests' hypervisor and the controller are in one public network. A Linux guest is a real client for traffic, but it does not prove access from another network.

## 3. Start and run

Integrate these documents and tools into the final 2.4 candidate and regenerate its artifacts first. `verify` refuses a run whose contract is not in the candidate.

```sh
umask 077; mkdir -p "$RUN"            # new empty private directory outside /tmp
export DRLINK_E2E_HOST_INVENTORY=~/.config/drlink/e2e-hosts.json
python3 tools/full_e2e_campaign.py init --run-root "$RUN" --source-head "$HEAD" --pass-name PASS1
python3 tools/e2e_proof.py identity --run-root "$RUN" --on 'frp-e2e-server;frp-e2e-ubuntu22;mcp-link'
python3 tools/e2e_execution_plan.py next --run-root "$RUN"
```

`identity` reads `system version` on several hosts at once. A proof counts only when the last reading of each of its hosts, before the end of the action, names the candidate and the registered role. Run it again after every install, update or change of a Server; `system version` typed inside a proof counts too. A host without the product is a plain client or target.

Repeat until `next` is empty. Both kinds of work run side by side.

**Direct work**

```sh
python3 tools/e2e_scenario_lifecycle.py begin --run-root "$RUN" --scenario-id A-013 \
  --targets 'frp-e2e-server;frp-e2e-ubuntu22' --namespace "$NS" --prepare
# prepare the Agent; then take the Server only for the part that needs it
python3 tools/e2e_scenario_lifecycle.py lock --run-root "$RUN" --scenario-id A-013
# act as the user, save what was seen, use it for every assertion it proves
python3 tools/e2e_proof.py save --run-root "$RUN" --draft pool-1.json --proof receipts/pool-1.json
python3 tools/e2e_proof.py apply --run-root "$RUN" --proof receipts/pool-1.json \
  --criteria A-013.01,A-013.03,S-013.01,S-013.03,S-020.02
python3 tools/e2e_scenario_lifecycle.py unlock --run-root "$RUN" --scenario-id A-013 \
  --cleanup-evidence receipts/pool-restored.txt
python3 tools/cli_e2e_mission_plan.py check-close --run-root "$RUN" --scenario-id A-013
python3 tools/cli_only_e2e_inventory.py record --run-root "$RUN" --scenario-id A-013 --result PASS \
  --target 'frp-e2e-server;frp-e2e-ubuntu22' --installed-head "$INSTALLED" --actual-command "$TYPED" \
  --evidence receipts/pool-1.json --cleanup DONE --cleanup-evidence receipts/pool-clean.txt
# or, when a part is still open:
python3 tools/cli_only_e2e_inventory.py suspend --run-root "$RUN" --scenario-id A-013 \
  --continuation 'fill the Fixed TCP pool from the Windows Agent' --cleanup DONE --cleanup-evidence receipts/pool-clean.txt
```

**AI client work.** Entries are the Full-only scenarios (`U-007`) and the AI part of mixed ones (`AI-U-003`).

```sh
python3 tools/e2e_scenario_lifecycle.py begin --run-root "$RUN" --scenario-id U-007 \
  --targets 'mcp-link;frp-e2e-ubuntu26' --namespace "$NS"
python3 tools/e2e_proof.py save --run-root "$RUN" --draft claude-web-1.json --proof receipts/claude-web-1.json
python3 tools/full_e2e_campaign.py apply --run-root "$RUN" --proof receipts/claude-web-1.json --criteria U-007.A01,U-007.A03
python3 tools/full_e2e_campaign.py close --run-root "$RUN" --scenario-id U-007 --cleanup DONE --cleanup-evidence receipts/u007-clean.txt
python3 tools/e2e_scenario_lifecycle.py suspend --run-root "$RUN" --scenario-id U-007 \
  --continuation 'consent of the owner in ChatGPT Web' --cleanup DONE --cleanup-evidence receipts/u007-clean.txt
```

`close` computes the result of an entry from its criteria. `block` records a proven external limit for named criteria. A DA cell is recorded and closed with `tools/cli_e2e_companion.py record` and `close`.

**At any time, and at the end**

```sh
python3 tools/full_e2e_campaign.py checkpoint --run-root "$RUN"   # the 116 rows
python3 tools/full_e2e_campaign.py trace --run-root "$RUN"        # the command trace of A-016
python3 tools/full_e2e_campaign.py verify --run-root "$RUN"       # everything that would stop the release gate
python3 tools/full_e2e_campaign.py pair --run-root "$RUN1" --second-run "$RUN2"
```

`verify` uses the checks of `scripts/check-pre-release-exhaustive-gates.py` itself, so a gap shows on the first day and not after the last one. It never says that the product passed: a reviewer reads the evidence and that script decides. Write each finding into `ledger/findings.tsv`; `verify` lists a recorded failure without a row there.

A load scenario without an approved numeric limit passes or fails on its function. Its row says `PERFORMANCE_NUMERIC_QUALIFICATION=MEASURED_NOT_QUALIFIED`, as sections 12 and 16 of the contract ask. Report the number, do not judge it.

A conditional Plugin scenario (X) is left out only with `scope-out` and the link to a written owner decision about the product scope. A missing client, host or token is a blocker. P-020 closes as not applicable only with the documented proof that the infrastructure cannot create the impairment.

For a CLI diagnostic outside a release use `cli_e2e_companion.py init` (all commands) or `cli_only_e2e_inventory.py init` (102 scenarios) in a directory of its own.

### One action, one proof

A draft holds what the person or agent saw. `save` adds the run, candidate, lease and digests.

```json
{"scenario": "A-013", "persona": "administrator", "installed_head": "<40 hex digits shown by system version>",
 "start_state": "pool range read, two ports in use", "variant": "fill, refuse, free, reuse", "context": "idle", "found_by": "HELP",
 "repeat": {"kind": "cycle", "index": 1}, "started_utc": "…", "ended_utc": "…",
 "steps": [{"on": "frp-e2e-server", "typed": "drlink show managed-services", "exit": 0, "output": "receipts/pool-1/001.txt"}],
 "observed": {"frp-e2e-ubuntu22": "last port allocated, next one refused, freed port used again, SSH answered on it"},
 "final_state": "starting count restored"}
```

- `observed` names each host that showed the effect. A host that is not named there proves nothing.
- `found_by` says how the user found the command: `MENU`, `?`, `HELP`, `TAB`, `ERROR` or `DOC-RECONCILIATION`. A step can have its own. The release gate needs it for every command, and nobody remembers it at the end.
- A step can have `answer` (`no`, `end`, `yes`, `environment`) for a confirmation and `key: tab` for a Tab press.
- A load proof adds `load` with the case name, the warm-up, the steady window and the measured samples.
- `apply` finds the command forms by itself from the typed commands, exit codes and output. Nobody claims a form by hand, and a pattern never passes.
- `apply` can be repeated after a stop. It adds only what is missing.
- `--result FAIL --reason … --failed-forms …` records what went wrong. A failure seen after a PASS replaces it. A failure seen after the scenario was closed turns its row to FAIL.

The tool refuses a proof when the run, the candidate, the lease, the host, its role, the time, the background or the platform does not fit, when the Server was not held alone although the scenario needs it, or when no table names the scenario as a source for that criterion. Then run the action again under the right conditions. It cannot judge whether the observed effect is correct: that stays with the person or agent who saw it.

### Proof of an AI client

The draft of an AI entry adds the client and its calls, and one step with the access log of the Server:

```json
{"client": {"name": "Claude Web", "version": "2026-12-25", "surface": "claude.ai, owner account"},
 "calls": [{"utc": "…", "asked": "show me the project file on the build host", "identity": "claude-web", "destination": "build-host",
            "tool": "read_file", "operation": "read_file", "result": "ALLOW", "on": "frp-e2e-ubuntu26", "output": "receipts/claude-web-1/answer.txt"}],
 "steps": [{"on": "mcp-link", "typed": "drlink show ai-access-log identity claude-web --json", "exit": 0, "utc": "…",
            "output": "receipts/claude-web-1/log.txt"}]}
```

- Each call must have its own row in that log: same identity, destination, operation and result, inside the time of the proof. A call without a row is refused, so a screenshot or a text alone never passes.
- `tool` is the MCP tool that the client called. The log shows the same word, except `exec` for `job_start`, `job_poll`, `job_input` and `job_stop`. The run ends only after each of the 24 tools worked once for a real client.
- `result` is the word of the log (`ALLOW`, `DENY`, `DISPATCHING` for a started job, …) or `REFUSED` for a request that was turned away at login. The log has no row for that one; the client's own error is the proof.
- `on` is the test host that the call reached. Platform cells count only through it.
- The four clients are ChatGPT Web, Claude Web, Claude Code and Codex. Each has its own identity. An identity and a log row belong to one client for the whole run.
- The log shows the last 200 rows. Read it after each group of calls, during load for the sample.
- A machine client may do the load of P-011 after the owner consent of U-007 passed. It replaces no client cell.

### Mechanical forms

```sh
python3 tools/e2e_proof.py probe --run-root "$RUN" --scenario-id U-013 --on frp-e2e-ubuntu22 \
  --proof receipts/forms-ubuntu22-1.json --installed-head "$INSTALLED" --limit 40
```

`probe` types help, `?`, Tab, unknown words, wrong-role commands and JSON reads on the installed CLI of a leased host, three at a time. These forms read or must be refused. Forms that did not behave are listed under `review` and stay open: look at the output, then record a FAIL or type the form again. Later parts skip them; `--again` types them once more, for example after the candidate was installed. First discovery by the acting user, wizards, confirmations and every form that changes something are not automated.

## 4. Lanes, locks and time

| Lock | Meaning |
|---|---|
| shared | Up to four lanes at once, each with its own name prefix |
| shared, alone on Internet Access or enrollment | As shared, but one scenario at a time for that policy or for the ten unused tickets |
| shared with read-only work | The one-hour soak. Scenarios of class `read` run beside it, as section 12 of the contract asks; the tool refuses a proof of such a scenario that changed the Server |
| Server alone | Global policy, names and certificates, port exhaustion, outages, fleet and load |
| Server alone, may use the recovery Server | Restore, reinstall, update and injected failures |
| MCP Server | One AI entry or DA cell at a time, beside all lanes of the functional Server |

- `--prepare` leases only the hosts, `lock` takes the Server, `unlock` gives it back. Before `lock` and after `unlock` the scenario must not touch the Server. A PASS needs an action inside the locked time.
- One scenario has one lease, also when its platforms run side by side. `extend` adds a host when it becomes free, `release` returns a host whose part is finished.
- A successor starts on a platform as soon as its predecessor passed there. A sleeping macOS host stops only macOS work.
- Start Windows, macOS and Internet Access work first whenever the Server is shared. Only one lane can do each of them, and together with the locked scenarios they set the length of the run.
- One load case is 60 s of warm-up and 300 s of steady load with at least three measured samples, one in each third of the window. Each named case has its own window. The soak is 3,600 s without a break; a cut soak starts again from zero.
- P-018 and most rows of P-024 use the running load of P-013, P-022 or P-016. The contract allows rows to share a window; each row still needs its own action and effect.
- Planned disturbances belong to the same scenario. Repeat a window that an outside lane disturbed.
- Only P-011 has an approved numeric limit: the [acceptance contract](performance/MCP_ACCEPTANCE.md), p95 of 2 s in normal operation and 3 s in the initial phase. The numbers are read from `tests/mcp-performance-acceptance.json`. The earlier 550 ms are a long-term objective and no condition of 2.4.
- PASS of `run-real-e2e-matrix.sh`, `run-prod-qual-extended.sh` or a performance run is evidence for the scenarios that name it. It is not this Full User E2E: that needs two complete runs of the exact candidate in the ledgers of `full_e2e_campaign.py`.
- The matrix gives the planned hours. After the first ten scenarios use `e2e_execution_plan.py pace`: it measures each class and projects the rest. A run is never stopped because it takes longer than planned.

### Order of work

| Mission | First | Can run beside it |
|---|---|---|
| J0 discovery, J1 connect | First use on the Server, then enrollment on every platform | Reads and help on every enrolled host; DA-01 to DA-04 on the MCP Server |
| J2 services | Shared lanes with their own names; pool and Bundle races alone | Windows and macOS lanes as soon as they are enrolled; the first real AI client |
| J3 policy | Both directions with real allow and deny | Internet Access lanes on the protected sources; the four clients of U-007 |
| J4 names and certificates | Hostname settings, then DNS and certificates | Everything else while a DNS change spreads: `unlock` before waiting |
| J5 incidents | Outages with working traffic on every protocol | Preparation of the next exclusive scenario; AI parts |
| J6 maintenance | Update first, its state serves O-009; restore last | The recovery Server, when one is assigned |
| J7 load | Direct baseline, single cases, mixed load, soak | Reads during the soak; policy changes that belong to P-018, P-022, P-024 and C-007 |
| J8 close | Only what no earlier proof covers | Command forms that are still open |

## 5. Stop and continue

1. Apply each proof right after its action. Then a stop loses at most one action.
2. Start long work as a job on the host that runs it, and save job id, command, start time and log path in the receipt directory before waiting.
3. After a stop, run `next`, then `e2e_scenario_lifecycle.py status`. Do not repeat a change with an unknown result: read the state with `drlink` first.
4. The class of the scenario in the matrix says what to restore before the next action.
5. `e2e_scenario_lifecycle.py owners --run-root "$RUN"` lists which run holds which host. It sees only runs that use these tools. Before the first change on a Server read `system revisions`: a recent revision that this run did not make means that somebody else is using the host. Suspend and take other work.
6. `forget` frees the hosts of a run whose private directory no longer exists, after their state was read back.
7. Do not ask the owner again to continue. Stop only when `next` is empty and all leases are closed, or when every open item has a proven blocker.

A host in use, missing time or a login that has to be repeated never ends a scenario: suspend it, take other work and come back.

A product defect is recorded as FAIL. Finish the other criteria, do not change the product during the run, and hand over the findings afterwards. A scenario whose predecessor failed is still tried; use `FAIL_PRECONDITION` only when that failure makes its result impossible.

The tools also enforce these rules:

- A criterion passes only when each of its platforms has a PASS. The host decides which platform a proof covers. A platform without a registered host keeps the criterion open.
- A failure stays a failure for this Source HEAD. A later PASS needs `RETEST_AFTER_TEST_ERROR:` and the proof that the test was wrong. A product fix needs a new HEAD and a new run.
- A blocker needs `cause=…; attempted=…; error=…; alternative=…`. Missing time, a closed session, a host in use or an action not yet run is refused as a cause.
- `PARTIAL` needs passed work and a proven blocker. Unfinished work stays `IN_PROGRESS` and is suspended.
- A scenario closes only when every command form that it owns has a result, and passes only with the repetitions and load cases of the matrix.
- Failed cleanup holds back only the hosts named in `--failed-targets`. `recover` frees them after proof.
- When the process stops between the result and the end of the lease, the same `record` command finishes the close.

## 6. Checks added for current 2.4 functions

These 27 criteria extend the original scenarios. Each covers the platforms of its row in the ledger.

| Criterion | User goal, real proof, recovery |
|---|---|
| U-002.04 | New HTTP/HTTPS Service Object with application explicit: choose default hostname, explicit port, explicit hostname and public scheme; omitted fields preserve; same target works, truly different requests reach correct receiver. Unknown/generic TCP or old numeric port does not imply application. HTTP/HTTPS/RDP if supported/copy endpoint. Linux, Windows, macOS. |
| U-003.04 | Create one Rule that expires in a few minutes and one permanent Rule for another destination. The list shows absolute and remaining time. After expiry a new connection through the first is refused, the second still works, the Rule shows `expired` and not `disabled`. Extend it: access returns. A session opened before expiry is not claimed as ended. A BLACKLIST Rule refuses an expiry. |
| U-006.05 | Restricted native install/package/update workflow through permitted DRLink Server with direct upstream blocked on assigned host, no global OS proxy/repo mutation; apt/dnf/yum actual permitted downloads, hash and negative target deny; normal app restored. Use dedicated G where assigned; if provider unavailable classify only that case. |
| U-009.05 | Zero-touch single-line from actual Server, trusted first fetch and script integrity; wrong cert/server, tampered/truncated artifact, expiration/reuse deny before installation, fresh valid command enrolls once. No insecure fallback; observe unchanged identity/target state. Linux/Windows/macOS per actual support. |
| U-012.05 | Customer CONNECT proxy no proxy/plain/basic-auth supported variants, Direct and single443 where claimed. Missing dependency via Egress, allowed/denied destination, revoked/expired/closed grant, same-NAT unrelated host denied, no direct external attempt or token in logs. Use owned test proxy; configure/unset with CLI, verify traffic and restore. |
| O-002.04 | Zero-Touch with another SSH port on Linux, then an SSH login with an OS account of that Host (the enrollment itself takes no account name), with RDP on Windows where the report says truthfully whether RDP is ready, and through the customer proxy without and with login. The login is never in the command, output or log. |
| O-004.04 | Target listener actually down gives truthful health; turn target back on and confirm payload, no spurious HEALTHY from Agent presence; central and local CLI views match, endpoint unchanged. Windows and Linux; macOS if supported. |
| O-004.05 | From the Server create, disable, enable, edit and delete a Remote Service of a connected Agent. PENDING is not shown as working. Real HTTPS traffic after APPLIED. A local change at the same time is not overwritten and ends in FAILED with a reason. A disconnected Agent leaves the request pending. Another Agent never receives it. |
| O-013.06 | One-shot commands vs wizard/REPL, partial edits vs complete creation; `--json` read success and errors (schema, rc, no traceback), `--yes` valid explicit changes vs default No, no silent confirmation by inherited env; invalid options/missing arg rc2, role/refusal rc1. Restore/software rollback/uninstall remain real TTY and default cancel. |
| O-015.04 | Invalid nested choices, cancel/back/EOF/interruption; verify unchanged revision/no claimed allocation. Complete wizard fresh; actual effect matches equivalent direct command. Test wrong case duplicate vs intentional same-name update, not accidental replacement. |
| A-001.04 | Group A/B current membership add/remove/rename; group list/current counts, IDs stable; no endpoint/host retirement, same-name recreated group new identity, overlap explicitly displayed; independent users validate actual AI claims in companion/full lane. |
| A-005.05 | The same with a real application through Internet Access. When the last Rule of the WHITELIST expires, access is denied and never opened. |
| A-009.05 | Encrypted backup, valid validation and TTY restore to disposable test Server; wrong/missing passphrase or corrupt file refuses before mutation; no secret in command/logs; readback config/runtime and actual traffic. Keep prior archive separate. |
| A-009.06 | Restore with execution authority history: plain restore rejected if withdrawal required; reviewed `system restore ... withdraw-execution` and explicit TTY; local approval and restored AI rules disabled, old credentials not revived; reapprove intentional test identity only. Actual AI job checks companion lane. After it nothing returns by itself: each AI Identity needs `rotate`, each Rule `enabled` and each host its own approval. An AI Identity that the configuration had disabled stays DISABLED after `rotate`. |
| A-011.04 | On the Server, in an actual administrator PTY: `system execution status/configure/withdraw` for the accounts of the Server itself, and `set managed-host <HOST>`, AI execution accounts, for the OS accounts of a Managed Host; choose an existing nonadmin default, an alternative if approved, reject an invalid or nonexistent account or workdir, cancel unchanged, withdraw. On the Agent (Linux, and Windows with its native CLI): `system execution` and `status` only show, `withdraw` is the emergency stop that the Server cannot lift, `configure` lifts that stop and changes nothing without one; no account can be approved there. Separate live execution receipts. |
| A-015.04 | Install a Server in Enterprise single-443 mode as documented. Enroll Linux and Windows, use SSH and HTTPS, confirm that Agents need only TCP 443 for control, then return to Direct mode. Use the recovery Server when assigned. |
| A-018.04 | `set/unset server publication-domain`, `set server web-publishing enabled/disabled` and review; exact/wildcard DNS observed independently, wrong IP/NXDOMAIN no ready claim, occupied TCP80 truthful, 443 existing other endpoint unaffected. No automatic A/AAAA edits. Revert only owned publication settings. |
| A-018.05 | Auto naming host-service sanitized lower-case, collision numeric suffix, label length, manual short/full FQDN, reserved/ambiguous name denial; rename retains old mapping until verified, stale name never silently assigned to another host. Inspect stable ID/ACL/Agent and actual separate receiver. |
| A-019.04 | Prior installed nonempty Server/Agent, compare actual identities, public ports/DNS, ACLs, approval and traffic before update. Local unapproved execution is not implicitly elevated; explicit per-host 1–14 day exception only approved reviewed account/permissions/expiry; withdraw and verify. Approved state not silently inherited. |
| A-020.05 | Actual check-rollback, supported update then rollback; compare logical allocation vs timestamps and stale dead socket handling, never remove live socket. failure/interruption preserves real endpoints, actual jobs and service readiness. If original target was down, classify actual baseline, not false PASS. A product update after which Agents, Remote Services, names, Rules or AI commands do not come back returns to the earlier version by itself and says so. |
| S-017.05 | Real Cloudflare DNS-01 scoped token with secure input, staging if appropriate, issue/check/renew/remove; DNS challenge propagation and cleanup, unrelated records unchanged; wrong/expired token/provider failure retains valid cert without leakage. Real public trusted issuance is separate from staging and needs approved test zone; no substitute mock PASS. |
| S-017.06 | Scoped cert import/issue/renew/rollback/revoke, exact outranks wildcard; revoked/expired/invalid exact does not fall back. HTTPS origin trust/SNI/Host vs public scheme, passthrough rejects incompatible fields, bad chain/hostname fail closed. Existing independent traffic and certificate identity measured before/during/after. |
| S-017.07 | Port-to-FQDN move start, external verification, finish releases only original owned port, cancel keeps original; wrong DNS/unreachable target cannot finish; old connections and stable ID/ACL/port preserved on cancel. Agent offline changes refuse (no fallback to port). |
| S-024.08 | Mixed case collision, malformed path scope (relative, traversal, wildcard except supported patterns), wrong role, stale generation/selector, invalid args/flags, canceled destructive confirmation, truthful actionable next step; use only fixture paths and readback unchanged. |
| C-004.03 | Agent A active long HTTPS/WebSocket/download plus Agent B create/edit/restart/stop; A independent receiver/hash/sequence and error counters unchanged, no whole-server generation interruption. Repeat with origin TLS and legacy port route. |
| P-021.04 | Bounded test-only high rate on one approved test port/source (not public attack); compare unrelated port traffic during queue fullness, fairness, auth/deny, queue/drop reason summaries and recovery; no external targets. Preserve product limits, exact steady windows, measure CPU/p95 errors and no unauthorized connection. |
| P-024.09 | Real continuing independent HTTPS/WSS/download and port traffic during route/cert/Agent changes, own object mutation and controlled update window; observe legitimate configured interruption target vs unrelated stream, new admissions and final state. Separate policy-denied traffic. No blanket uninterruptible promise where contract permits interruption. |

### AI administration by CLI (DA-01..DA-10)

Real public commands on isolated test identities. A real AI call, OAuth sign-in and job effect belong to the Full User lane and are not claimed here. DA-02 needs a real client for the OAuth request; its other steps run without one.

| Cell | CLI user sequence | Required direct proof |
|---|---|---|
| DA-01 | `set mcp-server`, endpoint/hostname/mode/cert/ACME config, status/help, first-use guided and cancel; reuse existing valid TLS | visible settings/actual TLS check, failed apply unchanged; no external production service; real client discovery separately |
| DA-02 | `set ai-identity`, listed identity, OAuth selected, approve/deny pending, retry expired/not found; rotate/revoke/remove; static bearer if supported | CLI reflects verified/pending/error and credential lifecycle; actual OAuth callback/token invalidation separately `rotate` returns a revoked identity and the old credential stays refused; an identity disabled by configuration is listed DISABLED, `rotate` says so and does not enable it; approval of a revoked or disabled identity is refused and names the next command |
| DA-03 | permission Object/Group create, edit, references and safe deletion, built-in read-only/full-management; invalid capability/rule | show and test permission decisions, exact scope; no actual OS effect inferred |
| DA-04 | `set ai-access` direct + wizard, verified identity plus destination one host/group/all-trusted/server:self, path/expiry/job timeout. Explicit policy enabled/disabled/clear on isolated state, deny default, only whitelist | `test ai-access` positive/negative/role/path, `show ai-access ... impact`, log/filter and unchanged unrelated rules; real data operations independently |
| DA-05 | A and B independent identities/group rules; A current, add/remove/rename/move, overlapping membership, broad all rule interaction, deleted group recreated same name | `set/unset managed-host ... group ...`, `show managed-host-group`, `test ai-access` after each change; separate real client list/exec/read/queued/running revoke, B unaffected; do not assume instant running-lease expiry |
| DA-06 | `system execution configure/status/withdraw` on the Server for its own accounts, `set managed-host <HOST>`, AI execution accounts, for those of a Managed Host, and explicit rule `execution host-default` or allowed account/default; server:self separate; root only dual explicit approval | direct policy/grant reports allowed/denied; real benign command UID/default/alt/root with approved rule and host separately, no escalation on denial; path restrictions OS permissions On macOS the product says that AI operations do not run there and approves nothing |
| DA-07 | migration exception status/approve/withdraw named account/capabilities/1–14 days; invalid range, default no, expiration/restart and normal local approval | direct state before/after/expiry, approved scope exactly; real legacy job denied when exception absent, revoked or expired in separate client lane |
| DA-08 | async job timeout and log filtering, revoke rule/identity, remove group member, terminate active own job and descendants; another authorized identity stays | direct rule/lapse/audit readback; actual client start/poll/input/stop/lease/revoke and independently confirm no surviving own process; already completed effects not undone |
| DA-09 | export/test/diff/apply backup/restore of AI/admin settings with real secret protection; withdrawal history and rollback rejection | direct CLI no secrets, state safety and explicit reauthorization; actual old credential/job refused After a restore that withdrew execution: identities listed as revoked, approval names `rotate`, Rules disabled until `enabled`, no local approval left on any host |
| DA-10 | `unset mcp-server` vs purge, `unset ai-access policy`, unapproved identity, reference-safe deletion, CLI invalid/malformed/wrong role, exact log filters | review and actual removal only test instance/owned records; state and real TLS/client denial independent; restore next baseline. |

## 7. Open points of the estate

| Point | Effect | Who |
|---|---|---|
| No recovery Server is assigned. frp-e2e-linux114 needs `role: server`, `disposable: true` and the test role `recovery-server` in the private inventory | Rebuild scenarios use the functional Server and stop all other lanes. The matrix shows both times | Owner, one inventory row |
| No test zone and Cloudflare token are recorded | Only the criteria listed under fixtures in the matrix wait | Owner |
| frp-e2e-aws did not answer on 24 December 2026 (connection timed out) | A-018.04 and S-017.07 need a client in another network. mcp-link is in another network, but its role is MCP only | Test estate, then owner |
| On mcp-link `sudo` asks for a password (24 December 2026) | The tools cannot read or type `drlink` there. All AI entries and eight DA cells wait | Owner |
| frp-e2e-ubuntu24 is registered as an Agent but runs as a Server (24 December 2026) | `identity` reports it and its proofs are refused until the host was reinstalled as an Agent | Test estate, at the start of the run |
| Owner consent for the four AI clients | U-007 and the X scenarios wait at the consent page | Owner, about four short logins in each pass |
| frp-e2e-al2023-ext has an SSH alias and no inventory row | Not used. It is in the same site network and proves no additional platform | None |
| drl-a019-vm has an inventory row and no SSH alias | Not used. The A-019 baseline is installed on an assigned Server instead | None |

## 8. Final check

1. `next` is empty; no open lease, suspended entry or held-back host.
2. `checkpoint`, `trace` and `verify` run without a problem for each pass, then `pair`.
3. A reviewer who did not run the scenarios reads the evidence of every AI entry, of every load case and of a sample of the Direct proofs.
4. The final record of each pass takes its counts from `verify`. `scripts/check-pre-release-exhaustive-gates.py` decides.

No merge, deployment, release or 3.0 change follows from a run.
