# DataRelay Link 2.4 — CLI Full User E2E: finish-first runbook

Revision 2026-12-25, fourth edition — unified Full campaign. For new runs only. A run that already started keeps its own frozen contract. 3.0 and the Web Console are out of scope.

This page is for the person or agent who controls the run. The acting user never reads it: that user starts from the installed `drlink` and its own help.

| Question | Where the answer is |
|---|---|
| What must be true for each scenario | [Full contract](FULL_USER_E2E_SCENARIOS.md) and [criterion catalog](CLI_ONLY_E2E_CRITERIA.md) |
| Which wave, hosts, lock, predecessors, fixtures and minutes | [Execution matrix](CLI_E2E_EXECUTION_MATRIX.md), generated from `tools/e2e_execution_plan.py` |
| Which user missions, actions and effects, and which scenario may supply a proof for another | [Mission matrix](CLI_E2E_INTEGRATED_MISSION_MATRIX.md), generated from `tools/cli_e2e_mission_plan.py` |
| How to run, stop and continue | This page |
| Why earlier runs did not finish | [Blocker audit](CLI_ONLY_E2E_BLOCKER_AUDIT.md) |

## 1. One qualification campaign, three distinct views

**Release execution is Full User E2E PASS1 and PASS2, each on a fresh RUN_ID at one unchanged qualified candidate. Within each Full run execute Direct CLI, Direct AI administration and the genuine retained AI/MCP user roles as ONE integrated campaign. There is no mandatory separate 102-scenario CLI-only rehearsal or ALL_CLI pass before either Full pass.** The CLI subset and command-form completeness are measured inside each Full run, not obtained by copying an older CLI-only report.

| View | Contents inside the same fresh Full RUN | Authority |
|---|---|---|
| Direct projection | 102 original Direct CLI scenarios, 359 criterion groups, all assigned platform cells | Direct sidecar `ledger/direct-results.tsv`, `criteria.json`, actual action proofs |
| All CLI coverage | Same Direct work plus all 135 public paths, 1,007 forms, 1,655 role/platform cells and DA-01..DA-10 | `companion.json` and actual reviewed evidence |
| Full User E2E | 116 canonical rows, including 14 MCP-only/conditional IDs and all mixed-role AI substeps, actual role receipts | `ledger/scenario-results.tsv`, Full lifecycle, A-016/finding/cleanup ledgers, existing formal validators |

A separate CLI-only campaign is available **only for an explicitly requested narrower diagnostic**, not an additional release prerequisite. Never import PASS across separate RUN_IDs, even on the same HEAD. A Direct PASS cannot satisfy an actual AI/MCP role. Neither view substitutes for the separately mandatory runtime non-destructive CLI Feature/Scenario Reconciliation (FCS), machine qualification, CI, or owner release decision.

## 2. Hosts

Use only the hosts of the owner-private inventory. Do not create a virtual machine, container or cloud host. Do not check reachability first: the first real action on a host shows whether it answers.

`python3 tools/e2e_execution_plan.py estate` compares the documented estate, the private inventory and the SSH aliases without contacting a host.

| Lane | Hosts | Use |
|---|---|---|
| Functional Server | frp-e2e-server | One Server for all CLI scenarios and all load windows |
| Linux Agents | ubuntu22, ubuntu24, ubuntu26, debian12, debian13, rocky8, rocky9, al2023 | Agents, LAN targets, protected sources, load sources. They share one site network with each other |
| Windows, macOS | frp-e2e-windows, frp-e2e-macos | The only proof for their platform. Real workstations: no reset beyond the product |
| Proxy lane | dev-drproxy | Customer proxy and Egress checks. Policy changes there need the existing administrator sign-in |
| Off-site client | frp-e2e-aws | The only registered Agent host in another network. See section 7 |
| MCP lane | mcp-link only if explicitly assigned as a disposable dedicated MCP Server | Actual external AI client work and same-endpoint Direct setup; do not touch a production alias |
| Recovery Server | none assigned | frp-e2e-linux114 is the candidate. The private inventory still lists it as reserved. See section 7 |
| Never a target | frp-e2e-kvm, frp-e2e-proxmox and its aliases, frp-e2e-rocky9-rescue, frp-e2e-client, drl-a019-* | Management, or reserved for another purpose |

The functional Server, the Linux guests' hypervisor and the controller are in one public network. A Linux guest is a real client for traffic, but it does not prove access from another network.

## 3. Start and run a unified Full pass

First integrate the documentation and test-only tools into the final qualified **2.4 candidate** and regenerate its required artifacts/checksums. Record exact source/provenance HEAD, installed content HEAD and artifact hashes, contract digest and private host map. The documentation branch alone is not an installed candidate.

For release, initialize a fresh persistent private directory. For PASS2 choose a different directory and the same candidate, not PASS1's directory.

```sh
umask 077; mkdir -p "$RUN"            # new empty private directory outside /tmp
export DRLINK_E2E_HOST_INVENTORY=~/.config/drlink/e2e-hosts.json
python3 tools/full_e2e_campaign.py init --run-root "$RUN" \
  --source-head "$HEAD" --pass-name PASS1
python3 tools/e2e_execution_plan.py next --run-root "$RUN"
```

The initializer freezes one inventory, one source/contract, one lease registry, the 116-row canonical Full TSV, the Direct projection (102 IDs), the 359 criteria, 1,007 forms/1,655 cells, ten DA cells, and explicit actual AI groups. It never runs a product command or creates evidence of PASS. Add `--extended-soak` only if explicitly selected. Do not run the old Full generator or standalone CLI initializer on the same RUN.

Repeat until all applicable Direct, DA, form and actual AI work is dispositioned and cleanup verified:

```sh
# Reserve a safe existing host and use installed drlink as the acting user.
python3 tools/e2e_scenario_lifecycle.py begin --run-root "$RUN" --scenario-id A-013 \
  --targets 'frp-e2e-server;frp-e2e-ubuntu22' --namespace "$NS" --prepare
python3 tools/e2e_scenario_lifecycle.py lock --run-root "$RUN" --scenario-id A-013
python3 tools/e2e_proof.py save --run-root "$RUN" --draft pool-1.json --proof receipts/pool-1.json
python3 tools/e2e_proof.py apply --run-root "$RUN" --proof receipts/pool-1.json \
  --criteria A-013.01,A-013.03,S-013.01,S-013.03,S-020.02
python3 tools/e2e_scenario_lifecycle.py unlock --run-root "$RUN" --scenario-id A-013 \
  --cleanup-evidence receipts/pool-restored.txt

# Actual completed Direct role: existing checks validate all groups, forms, repeats, cleanup.
python3 tools/cli_e2e_mission_plan.py check-close --run-root "$RUN" --scenario-id A-013
python3 tools/cli_only_e2e_inventory.py record --run-root "$RUN" --scenario-id A-013 --result PASS \
  --target 'frp-e2e-server;frp-e2e-ubuntu22' --installed-head "$INSTALLED" --actual-command "$TYPED" \
  --evidence receipts/pool-1.json --cleanup DONE --cleanup-evidence receipts/pool-clean.txt
python3 tools/full_e2e_campaign.py checkpoint --run-root "$RUN"

# Direct-only roles (including O-013/O-014) close once, with explicit reason-coded AI N/A.
# For a real mixed role add --ai-receipt containing independently reviewed actual AI proof.
python3 tools/full_e2e_campaign.py finish --run-root "$RUN" --scenario-id A-013 \
  --use-case-id "$UC" --cleanup DONE --cleanup-evidence receipts/pool-clean.txt

# An incomplete role releases actual owned resources; keep the same RUN.
python3 tools/cli_only_e2e_inventory.py suspend --run-root "$RUN" --scenario-id A-013 \
  --continuation 'Complete the Fixed TCP pool action on the remaining platform' \
  --cleanup DONE --cleanup-evidence receipts/pool-clean.txt
```

In the unified campaign `cli_only_e2e_inventory.py record` seals the Direct role only. It **does not close the Full scenario lease or mark Full PASS**. `checkpoint` updates canonical Full rows from the Direct sidecar, keeping Full IN_PROGRESS until genuine applicable roles and cleanup are verified. A Direct role already completed can be suspended while waiting for a real AI client or host; re-open the same scenario when available, without re-executing valid Direct proof. Before preparing M, unlock/release F and other idle hosts as allowed; global state changes remain locked. Existing `finish-full` cannot bypass unified closure.

DA-01..06, DA-08 and DA-10 are scheduled on the actual explicitly assigned MCP Server in unified runs, so practical endpoint/identity/permission setup can also support the genuine AI workflows on that **same Server**. DA-07/09 follow existing update/restore lane on F/R as appropriate. Create only run-owned test resources; retain necessary setup until its AI dependent workflow ends, then clean up. Do not transfer one Server's auth/policy/traffic evidence to another Server. DA closure uses existing proof save/apply, exact form/step evidence, companion record and companion close. DA describes Direct administration, not external AI effects.

For Full-only original IDs U-007/U-011/A-006/C-006/P-011 and applicable X cases, reserve the actual M lane and complete the actual Direct setup plus independent AI persona. `finish` needs `--direct-receipt` **and** `--ai-receipt`; a DA summary without actual same-endpoint setup is insufficient. For mixed original IDs the Direct receipt is derived from the reviewed sidecar, and a separate actual `--ai-receipt` is required. Required AI scope cannot be marked N/A. Relevant conditionals are only resolved with explicit approved product-scope evidence, not missing infrastructure.

### Actual role receipt format (reviewer writes after real action)

The actual AI receipt or the actual Direct setup receipt for a Full-only scenario is a private JSON file. Include the exact frozen criterion IDs (consult `scenario-lifecycle.json`), not a generic prose PASS. Example fields below are placeholders, never actual evidence:

```json
{"run_id":"ACTUAL_RUN_ID","source_head":"ACTUAL_FULL_GIT_SHA","installed_head":"ACTUAL_INSTALLED_SOURCE_SHA",
 "scenario_id":"U-007","role":"ai","actor":"ACTUAL_TEST_PERSONA","client":"ACTUAL_SUPPORTED_CLIENT",
 "actual_action":"ACTUAL_USER_GOAL_AND_REQUEST","observed_effect":"ACTUAL_NATIVE_TARGET_EFFECT",
 "criteria":[{"id":"U-007.AI","result":"ACTUAL_OUTCOME","reason":"ACTUAL_NEGATIVE_OR_BLOCK_REASON_IF_NEEDED",
              "targets":["ACTUAL_OWNED_TARGET_ALIAS"],"evidence":"receipts/ACTUAL_AI_OBSERVATION.json"}],
 "client_witnesses":{"ChatGPT Web":"receipts/ACTUAL_CHATGPT_UI.json","Claude Web":"receipts/ACTUAL_CLAUDE_WEB.json",
                     "Claude Code":"receipts/ACTUAL_CLAUDE_CODE.json","Codex":"receipts/ACTUAL_CODEX.json"}}
```

Four distinct actual clients for U-007 follow UMCP-6/7 plus current supported owner/UI consent. No machine-only substitute. The role receipt verifier checks provenance, exact criteria, actual target lease and distinct evidence files/digests; it does not decide that an asserted effect was actually correct. The auditor must independently review actual client requests/results and real receiver/UID/deny/effect evidence. A missing actual client or consent is an explicit blocker, not N/A.

```sh
python3 tools/full_e2e_campaign.py finish --run-root "$RUN" --scenario-id U-007 \
  --use-case-id "$UC" --direct-receipt receipts/ACTUAL_DIRECT_SETUP.json \
  --ai-receipt receipts/ACTUAL_AI_ROLE.json --cleanup DONE --cleanup-evidence receipts/ACTUAL_CLEANUP.txt
python3 tools/full_e2e_campaign.py checkpoint --run-root "$RUN"
python3 tools/full_e2e_campaign.py status --run-root "$RUN"
python3 tools/full_e2e_campaign.py trace-draft --run-root "$RUN" > "$RUN/ledger/trace-review.json"
```

The trace draft references each exact Direct form/role/platform receipt (including DA-to-original scenario candidates) and leaves discovery source and retained AI trace for actual auditor reconciliation. Generate the existing canonical `cli-command-traceability.tsv` and findings/persona/process ledgers from reviewed proof; don't rerun the CLI solely to populate another reporting format. Same-endpoint, same-state proof must be checked before linking. `status` never awards release PASS. Final canonical evidence and the existing double-Full release validators remain mandatory.

Conditional P-020 uses actual documented unsupported-infrastructure proof, then `scope-out`. Optional Plugin X scenarios may be scoped out only if the owner explicitly approves the exact product/release scope, with a private JSON decision identifying RUN, source, scenario, owner decision reference, reason, and product-scope evidence; inability to obtain a client/host/token does not qualify. P-019 remains optional unless selected; mandatory P-013 one-hour soak stays. For a narrowed standalone CLI request only, use `cli_e2e_companion.py init` (all CLI) or `cli_only_e2e_inventory.py init` (102-ID subset) in its own separate diagnostic RUN. Neither substitutes for the Full campaign.

### One action, one proof

A draft holds what the person or agent saw. `save` adds the run, candidate, lease and digests.

```json
{"scenario": "A-013", "persona": "administrator", "installed_head": "<40 hex digits shown by system version>",
 "start_state": "pool range read, two ports in use", "variant": "fill, refuse, free, reuse", "context": "idle",
 "repeat": {"kind": "cycle", "index": 1}, "started_utc": "…", "ended_utc": "…",
 "steps": [{"on": "frp-e2e-server", "typed": "drlink show managed-services", "exit": 0, "output": "receipts/pool-1/001.txt"}],
 "observed": {"frp-e2e-ubuntu22": "last port allocated, next one refused, freed port used again, SSH answered on it"},
 "final_state": "starting count restored"}
```

- `observed` names each host that showed the effect. A host that is not named there proves nothing.
- A step can have `answer` (`no`, `end`, `yes`, `environment`) for a confirmation and `key: tab` for a Tab press.
- A load proof adds `load` with the case name, the warm-up, the steady window and the measured samples.
- `apply` finds the command forms by itself from the typed commands, exit codes and output. Nobody claims a form by hand, and a pattern never passes.
- `apply` can be repeated after a stop. It adds only what is missing.
- `--result FAIL --reason … --failed-forms …` records what went wrong. A failure seen after a PASS replaces it. A failure seen after the scenario was closed disqualifies the run.

The tool refuses a proof when the run, the candidate, the lease, the host, the time, the background or the platform does not fit, when the Server was not held alone although the scenario needs it, or when the [mission matrix](CLI_E2E_INTEGRATED_MISSION_MATRIX.md) does not name the scenario as a source for that criterion. Then run the action again under the right conditions. It cannot judge whether the observed effect is correct: that stays with the person or agent who saw it.

### Mechanical forms

```sh
python3 tools/e2e_proof.py probe --run-root "$RUN" --scenario-id U-013 --on frp-e2e-ubuntu22 \
  --proof receipts/forms-ubuntu22-1.json --installed-head "$INSTALLED" --limit 40
```

`probe` types help, `?`, Tab, unknown words, wrong-role commands and JSON reads on the installed CLI of a leased host. These forms read or must be refused. Forms that did not behave are listed under `review` and stay open: look at the output, then record a FAIL or type the form again. First discovery by the acting user, wizards, confirmations and every form that changes something are not automated.

## 4. Lanes, locks and time

| Lock | Meaning |
|---|---|
| shared | Up to four lanes at once, each with its own name prefix |
| shared, alone on Internet Access or enrollment | As shared, but one lane at a time for that policy or for the ten unused tickets |
| Server alone | Global policy, names and certificates, port exhaustion, outages, fleet and load |
| Server alone, may use the recovery Server | Restore, reinstall, update and injected failures |

- The lock of a scenario did not become weaker. What changed is how long it is held: `--prepare` leases only the hosts, `lock` takes the Server, `unlock` gives it back. Before `lock` and after `unlock` the scenario must not touch the Server. A PASS needs an action inside the locked time.
- One scenario has one lease, also when its platforms run side by side. `extend` adds a host when it becomes free, `release` returns a host whose part is finished.
- A successor starts on a platform as soon as its predecessor passed there. A sleeping macOS host stops only macOS work.
- One load case is 60 s of warm-up and 300 s of steady load with at least three measured samples, one in each third of the window. The contract asks for samples, not for three windows. Each named case has its own window. The soak is 3,600 s without a break; a cut soak starts again from zero.
- P-018 and most rows of P-024 use the running load of P-013, P-022 or P-016. The contract allows rows to share a window; each row still needs its own action and effect.
- Planned disturbances belong to the same scenario. Repeat a window that an outside lane disturbed.
- Only P-011 has an approved numeric limit (p95 of 550 ms or less). The [last measurement](performance/CONCURRENT_AI_CALLS_20261224.md) missed it, so expect a FAIL there until the product changes. Other completed load cases without an approved limit end as `FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED`: correct work under load is still PASS or FAIL, only the number is not judged.
- The matrix gives the planned hours for each result. After the first ten scenarios use `e2e_execution_plan.py pace`: it measures each class and projects the rest. A run is never stopped because it takes longer than planned.

### Order of work

| Mission | First | Can run beside it |
|---|---|---|
| J0 discovery, J1 connect | First use on the Server, then enrollment on every platform | Reads and help on every enrolled host |
| J2 services | Shared lanes with their own names; pool and Bundle races alone | Windows and macOS lanes as soon as they are enrolled |
| J3 policy and AI administration | Both directions with real allow and deny | Internet Access lanes on the protected sources |
| J4 names and certificates | Hostname settings, then DNS and certificates | Everything else while a DNS change spreads: `unlock` before waiting |
| J5 incidents | Outages with working traffic on every protocol | Preparation of the next exclusive scenario |
| J6 maintenance | Update first, its state serves O-009; restore last | The recovery Server, when one is assigned |
| J7 load | Direct baseline, single cases, mixed load, soak | Reads and policy changes that belong to P-018, P-022, P-024 and C-007 |
| J8 close | Only what no earlier proof covers | Command forms that are still open |

## 5. Stop and continue

1. Apply each proof right after its action. Then a stop loses at most one action.
2. Start long work as a job on the host that runs it, and save job id, command, start time and log path in the receipt directory before waiting.
3. After a stop, run `next`, then `e2e_scenario_lifecycle.py status`. Do not repeat a change with an unknown result: read the state with `drlink` first.
4. The class of the scenario in the matrix says what to restore before the next action.
5. `e2e_scenario_lifecycle.py owners` lists which run holds which host. It sees only runs that use these tools. Before the first change on a Server read `system revisions`: a recent revision that this run did not make means that somebody else is using the host. Suspend and take other work.
6. `forget` frees the hosts of a run whose private directory no longer exists, after their state was read back.
7. Do not ask the owner again to continue. Stop only when every runnable Direct/form/DA and applicable actual AI role is dispositioned with cleanup, or every open item has a proven blocker. An empty CLI-only view does not mean Full is complete.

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
| O-002.04 | Zero-Touch with another SSH account and port on Linux, with RDP on Windows where the report says truthfully whether RDP is ready, and through the customer proxy without and with login. The login is never in the command, output or log. |
| O-004.04 | Target listener actually down gives truthful health; turn target back on and confirm payload, no spurious HEALTHY from Agent presence; central and local CLI views match, endpoint unchanged. Windows and Linux; macOS if supported. |
| O-004.05 | From the Server create, disable, enable, edit and delete a Remote Service of a connected Agent. PENDING is not shown as working. Real HTTPS traffic after APPLIED. A local change at the same time is not overwritten and ends in FAILED with a reason. A disconnected Agent leaves the request pending. Another Agent never receives it. |
| O-013.06 | One-shot commands vs wizard/REPL, partial edits vs complete creation; `--json` read success and errors (schema, rc, no traceback), `--yes` valid explicit changes vs default No, no silent confirmation by inherited env; invalid options/missing arg rc2, role/refusal rc1. Restore/software rollback/uninstall remain real TTY and default cancel. |
| O-015.04 | Invalid nested choices, cancel/back/EOF/interruption; verify unchanged revision/no claimed allocation. Complete wizard fresh; actual effect matches equivalent direct command. Test wrong case duplicate vs intentional same-name update, not accidental replacement. |
| A-001.04 | Group A/B current membership add/remove/rename; group list/current counts, IDs stable; no endpoint/host retirement, same-name recreated group new identity, overlap explicitly displayed; independent users validate actual AI claims in companion/full lane. |
| A-005.05 | The same with a real application through Internet Access. When the last Rule of the WHITELIST expires, access is denied and never opened. |
| A-009.05 | Encrypted backup, valid validation and TTY restore to disposable test Server; wrong/missing passphrase or corrupt file refuses before mutation; no secret in command/logs; readback config/runtime and actual traffic. Keep prior archive separate. |
| A-009.06 | Restore with execution authority history: plain restore rejected if withdrawal required; reviewed `system restore ... withdraw-execution` and explicit TTY; local approval and restored AI rules disabled, old credentials not revived; reapprove intentional test identity only. Actual AI job checks companion lane. After it nothing returns by itself: each AI Identity needs `rotate`, each Rule `enabled` and each host its own approval. An AI Identity that the configuration had disabled stays DISABLED after `rotate`. |
| A-011.04 | `system execution status/configure/withdraw` in actual local administrator PTY on supported Server/Agent; choose existing nonadmin default, alternative if approved, reject invalid/nonexistent account/workdir, cancel unchanged, withdraw status; Windows native CLI same contract where supported; separate live execution receipts. |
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
| DA-06 | local `system execution configure/status/withdraw` and explicit rule `execution host-default` or allowed account/default; server:self separate; root only dual explicit approval | direct policy/grant reports allowed/denied; real benign command UID/default/alt/root with approved rule and host separately, no escalation on denial; path restrictions OS permissions On macOS the product says that AI operations do not run there and approves nothing |
| DA-07 | migration exception status/approve/withdraw named account/capabilities/1–14 days; invalid range, default no, expiration/restart and normal local approval | direct state before/after/expiry, approved scope exactly; real legacy job denied when exception absent, revoked or expired in separate client lane |
| DA-08 | async job timeout and log filtering, revoke rule/identity, remove group member, terminate active own job and descendants; another authorized identity stays | direct rule/lapse/audit readback; actual client start/poll/input/stop/lease/revoke and independently confirm no surviving own process; already completed effects not undone |
| DA-09 | export/test/diff/apply backup/restore of AI/admin settings with real secret protection; withdrawal history and rollback rejection | direct CLI no secrets, state safety and explicit reauthorization; actual old credential/job refused After a restore that withdrew execution: identities listed as revoked, approval names `rotate`, Rules disabled until `enabled`, no local approval left on any host |
| DA-10 | `unset mcp-server` vs purge, `unset ai-access policy`, unapproved identity, reference-safe deletion, CLI invalid/malformed/wrong role, exact log filters | review and actual removal only test instance/owned records; state and real TLS/client denial independent; restore next baseline. |

## 7. Open points of the estate

| Point | Effect | Who |
|---|---|---|
| No recovery Server is assigned. frp-e2e-linux114 needs `role: server`, `disposable: true` and the test role `recovery-server` in the private inventory | Rebuild scenarios use the functional Server and stop all other lanes. The matrix shows both times | Owner, one inventory row |
| No test zone and Cloudflare token are recorded | Only the criteria listed under fixtures in the matrix wait | Owner |
| frp-e2e-aws did not take part in the last recorded fleet runs of 13, 14 and 20 December | A-018.04 and S-017.07 need a client in another network. mcp-link is in another network, but its role is MCP only | Test estate, then owner |
| frp-e2e-al2023-ext has an SSH alias and no inventory row | Not used. It is in the same site network and proves no additional platform | None |
| drl-a019-vm has an inventory row and no SSH alias | Not used. The A-019 baseline is installed on an assigned Server instead | None |

## 8. Final check

Before a result is reported: all current applicable Full rows and Direct/form/DA cells are reconciled; no open lease/suspended scenario/held-back host; all actual AI roles have their own receipts. Inspect unified status, existing authoritative CLI and Full summaries and external canonical release validator. New PASS2 gets a fresh RUN_ID on the same unchanged candidate. Existing FCS remains mandatory. A documentation commit is never the product Source HEAD. No merge, deployment, release or 3.0 change follows from this run.
