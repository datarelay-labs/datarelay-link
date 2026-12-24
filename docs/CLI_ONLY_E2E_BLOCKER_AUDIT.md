# Data Relay Link v2.4.0 — CLI-only E2E executable-blocker audit

**2026-12-24 reconciliation:** New-run execution is in the [finish-first runbook](CLI_E2E_FINISH_FIRST_RUNBOOK.md). Audit of the c00ff504 catalog found the CLI scenario lifecycle initializer excluded O-013/O-014 via obsolete AI_ONLY membership despite their retained direct-only IDs. The test-tool fix uses MCP_ONLY and a regression verifies both can begin, record all criteria and close; no installed product behavior is changed. The additional groups are prospective, not historical PASS. The second review of the same day is at the end of this page. G remains reserved for its explicit dedicated scope; neither unique SSH alias nor historical host inventory alone authorizes mutation.

**Audit date:** 2026-11-25 (historical October findings retained)
**Source contract:** `docs/FULL_USER_E2E_SCENARIOS.md` (116 original IDs)
**Derived executable contract:** `docs/CLI_ONLY_E2E_SCENARIOS.md` (102 in-scope IDs, 14 `EXCLUDED_AI_MCP`)
**Generation guard:** `python3 tools/generate_cli_only_e2e_contract.py --check`
**Repository execution authority:** current explicit user instruction > ACTIVE Work Packet > execution profile > repository rules. Default `CHATGPT_CHAT`.
**Product scope:** Data Relay Link **v2.4.0 includes MCP Bridge/AI Access**. Their exclusion is limited to this separate CLI-only test, and the original Full User E2E remains mandatory for release.
**Audit status:** Contract and environment-risk analysis, **not a claim that the 100 live scenarios have run or passed**.

## 1. Critical separation: test start vs scenario result vs release

- `CLI_TEST_START`: start every independent authorized, safe public-CLI scenario immediately. No global `LAB_GO`, seven-host readiness, full CI, MCP/OAuth readiness, completed FCS, user-operated AI actor, complete numeric SLO, or fresh VM/snapshot gate.
- `SCENARIO_RESULT`: a scenario is PASS only with real observed public CLI/action/traffic, correct negative cases, exact installed candidate identity, performance where applicable and verified run-owned cleanup. If a true dependency is absent, block **only** affected criteria and continue other work. Do not use scripted/mock PASS as a substitute.
- `EXECUTABLE_SCOPE_COMPLETE`: all runnable work has been exhausted, and every remaining incomplete subcriterion has an accurate FAIL/PARTIAL/NOT_RUN/BLOCKED reason with current evidence. This does **not** equal product PASS.
- `ALL_APPLICABLE_CLI_E2E_PASS`: every applicable mandatory CLI-only criterion passes on the exact qualified HEAD, no unresolved functional or performance/traffic/cleanup defect.
- `FULL_USER_E2E_PASS` and release: **not obtainable** from this test. Full 116-ID Direct+AI/MCP contract, exact-HEAD CI and two full passes remain separate.

## 2. Blocker disposition catalog

Classification: **RUNTIME** = current real dependency may block only dependent action; **TOOL** = actual executor/tool inability; **DENIAL** = a current authorization/safety refusal for the exact operation; **QUALIFICATION** = cannot claim specified PASS but other tests can run; **NOT_GLOBAL** = older/artificial requirement explicitly removed; **SCOPE_EXCLUSION** = not an E2E failure; **PRODUCT_RESULT** = actual observed product failure, not an environmental excuse.

| ID | Potential blocker and source criteria | Affected scenarios / scope | Decision and execution-safe treatment | Classification |
|---|---|---|---|---|
| B01 | Historic Codex-only executor clauses / full independent AI actors | All CLI-only; FCS companion | `CHATGPT_CHAT` is default implementer and may run an independent user workflow. AI actors are **not required** for CLI-only. Do not disturb an existing Codex process, worktree, RUN_ID, test resource or candidate. | NOT_GLOBAL |
| B02 | Full-product MCP Bridge / OAuth / ChatGPT account and UI availability | Seven core AI-only IDs; nine X IDs; full 116 release | 16 IDs are `EXCLUDED_AI_MCP`. MCP stays a **v2.4.0 product feature** and full release prerequisite; not a CLI-only environment blocker. | SCOPE_EXCLUSION |
| B03 | FCS 15/15 full Direct+AI, full release pass or full FCS first | CLI-only 100; FCS 13 direct | FCS is separate and **read-only**. `FCS_CLI_ONLY` has 13 direct criteria and 2 AI/MCP exclusions. State-changing CLI functional E2E starts separately without waiting for FCS or AI success. | NOT_GLOBAL |
| B04 | `LAB_GO`, `phase-state.json`, all host readiness, full CI, VM certification, mandatory snapshot | All groups | Diagnostic metadata only; never a global admission gate. Test each eligible host/criterion independently. | NOT_GLOBAL |
| B05 | Source checkout dirty, remote/main branch drift or candidate HEAD differs from installed binary | All 100 PASS qualifications | Record source HEAD, installed Server/Agent HEAD and artifact identity separately. Tests may observe a pinned installed version, but **must not PASS another candidate**. No dirty-source rebuild for qualification. | QUALIFICATION |
| B06 | Active shared Codex actor/lock/ports/policies, old RUN_ID, frozen evidence | All mutable scenarios; particularly O/A/C/P | Inventory owners and shared resources once. Use separate worktree/RUN_ID/fixtures. A real conflict blocks only resource-sharing steps. Never kill, steal, rewrite or reset the other actor. | RUNTIME |
| B07 | Full `clean-room` host-wide uninstall/reset requirement copied from Full User E2E | Install/reinstall-only O-011/A-015/A-019, selective others | Prospective per-RUN_ID cleanup for CLI-only. Preserve other workers, management SSH, frozen ledgers and external data. Fresh-install tests need an *individually authorized disposable host*; absent fixture blocks only that lane. | NOT_GLOBAL |
| B08 | Historical B014 Functional Server uninstall / old certificate/native denial | A-015; affected native/tls action only | Old denials are **not permanent**. Check current authorization and retry normally on same approved tool/target; a renewed denial must not be rerouted through another actor, host, command, identity or security bypass. Record verbatim error. | DENIAL when current |
| B09 | Remote terminal / PTY/Tab/wizard/interactive confirmation not supported | O-001, U-010, U-013, O-015, S-024, relevant CLI variants | Use legitimately available native interactive terminal first. Tool inability blocks *interactive* substep only. Static help, one-shot CLI, other real workflows continue; scripted PTY tests are supplemental, not persona PASS. | TOOL |
| B10 | Actual SSH/DNS/management route, credentials or host unreachable | U-001/U-009, O-002/O-003/O-006/O-010, C-001..005/C-007..014 and native matrix | Use verified owner-approved SSH inventory; record target/port/route/exit. A failed **management path** is not proof of a broken Data Relay Link tunnel. No alternate route to bypass a current denied effect. Missing one host blocks only dependent all-host assertions. | RUNTIME |
| B11 | No verified functional Server, healthy enrolled Agent, or exact transport/datapath | U-001..005/U-008, O-002..005, C and P dependencies | Verify only required roles, state, identity, service port and live application traffic. Repair supported product setup on approved test estate when safe; otherwise mark `FAIL_PRECONDITION` or `BLOCKED_ENVIRONMENT` with exact root cause. | RUNTIME |
| B12 | Real LAN target, published service, privileged SSH/SCP/SFTP account or reachable target listener absent | U-001..005, O-004/O-005, S-008/S-015/S-022, C/P | Stage ordinary run-owned target services with approved methods; record actual receiver and SHA256. Do not substitute an unrelated localhost smoke or management reverse tunnel for user traffic. | RUNTIME |
| B13 | Zero-Touch entry reachability, locator or enrollment unavailable | U-009, O-002/O-003, A-012/A-018, S-017 | Fixed eight-character entry target uses the same public/private HTTPS form. Separate downstream authentication, artifact integrity and automatic first-claim enrollment remain in scope; initial unverified execution is not a security PASS. Missing dependencies block only affected substeps. | RUNTIME |
| B14 | Functional Server/FQDN and MCP-only Server routing split | U-009, A-018, S-017; other functional groups | Honor owner-fixed server roles. Split **criterion**, not entire mixed scenario; use frp-e2e-server for general DNS/FQDN, lifecycle and load; do not run those on the MCP-only Server or use it as an alternate denied operation target. | RUNTIME |
| B15 | Protected-host real proxy configuration, NAT source or Internet allowlist | U-006/U-012, A-005, C-005, P-010 | Configure process-scoped/standard app proxy; test real `curl`, `wget`, `git`, `apt` through proxy and DENY paths. Preserve/restore existing `NO_PROXY`, APT settings and prior policy; do not loosen destination policy or invent public source identity. | RUNTIME |
| B16 | Fresh/prior-stable installer, artifact digest, stateful backup, rollback fixture unavailable | O-009/O-011, A-009/A-015/A-019/A-020, S-009/S-010/S-021, P-014 | Stage exact, immutable, approved fixtures; preserve original state and ownership. If a specific artifact/privileged lifecycle effect cannot be safely obtained, mark **only** affected install/upgrade/restore scenario; run independent others. | RUNTIME |
| B17 | systemd/native Windows/Rocky/macOS host, privilege, autostart or reboot route unavailable | O-006/O-010/O-011, A-015/A-019, C-001/C-002/C-012/C-013, platform matrix | Record claimed support level and current native host. Missing platform ≠ product bug or all-host blanket failure; actual per-platform qualification remains incomplete. Reboot/uninstall only on authorized disposable estate. | RUNTIME |
| B18 | Object/Policy permission, reference, atomic edit or negative-case dependency | U-003, A-001..005/A-007/A-008/A-010/A-013/A-014/A-017, S-001/S-002/S-014/S-018/S-020/S-024/S-025 | Use namespaced public CLI objects and actual source/port allow/deny verification. Lack of a prerequisite is attributable to that scenario, not an excuse to skip other policies or negative tests. | RUNTIME |
| B19 | Availability of isolated target fault injection without harming shared management | S-007..009/S-015/S-017/S-021/S-022, P-017/P-020/P-021/P-023/P-024 | Perform only authorized/run-owned target flaps/network impairment; never change shared firewall, external DNS, SSH daemon or production policy for convenience. If `tc`/`iptables`/`nft` denied/unavailable, block that narrow impairment mode, retain supported tests. | RUNTIME/DENIAL |
| B20 | All-host simultaneous topology unavailable or insufficient independent resources | C-001..015 (except C-006), P-009/P-015/P-016/P-023/P-024 | Use **all genuinely suitable available** hosts and maximum safe logical parallelism. No new 5/10/30/50 host tiers required. Preserve measured topology ceiling; missing required host-dependent concurrency stays PARTIAL/BLOCKED, while single-host results remain valid only for their narrower assertions. | RUNTIME |
| B21 | Real performance generator, instrumentation or receiver checksums not available | P-001..010, P-012..018, P-020..024 | Stage run-owned workloads and paired observations. Record throughput, CPS, successful/attempted connection rate, latency p50/p95/p99, CPU/RSS/FD and SHA256. Missing measurement blocks its numeric/functional subcriterion only; incomplete measurements must not be PASS. | RUNTIME |
| B22 | No approved numeric SLO or direct-path comparable baseline | P-001/P-005/P-007/P-008/P-015/P-016/P-017/P-020/P-021 | Continue all functional traffic and measurements. Report `MEASURED_NOT_QUALIFIED` for numeric qualification if SLO unknown, not `BLOCKED_ENVIRONMENT` or invented numeric PASS. Direct baseline truly unavailable has its own `FAIL_PRECONDITION`/measurement gap. | QUALIFICATION |
| B23 | Soak time and persistent worker termination receipts | P-013, P-019 | True mandatory P-013 **60s warmup, 300s applicable steady cases, 3,600s soak** after real data path works; start qualified process independent of chat session and preserve all timestamps/terminal resource observations. An active PID or earlier contaminated/short run is not PASS. **P-019 8h/24h is optional until explicitly selected.** | QUALIFICATION/RUNTIME |
| B24 | Other functional lanes collide with load and shared FRP process; invalid resource isolation | C-007/C-008/C-009/C-014/C-015, P-012/P-014/P-018/P-022/P-023/P-024 | Parallelism only for independent resources/processes; distinct port numbers do **not** guarantee independent shared frpc/frps state. Serialize shared process mutations and retain genuine collision windows when required. Do not silently contaminate functional soak or reuse contaminated PASS. | RUNTIME |
| B25 | Console shows exit 0 with ERROR or wrong role/no TTY; source grammar mismatch | O-001/O-012/O-015, U-010/U-013, A-016, S-006/S-014/S-024 | Real public CLI user error is **FAIL/UX finding**, not environment/tooling blocker, unless actual terminal incapable of performing required interaction. Preserve stdout/stderr/exit and next-step discoverability. | PRODUCT_RESULT |
| B26 | Evidence directory, secrets, ledger or final GitHub Issue write/readback | All scenarios; final reporting | Initialize private persistent 0700/0600 RUN_ID evidence, redact credentials before logging. A final GitHub reporting tool failure is `GITHUB_REPORT_STATUS=BLOCKED_TOOLING` **separate from product outcome** and not a reason to suspend independent CLI scenarios. | TOOL |
| B27 | Candidate release gates (full double E2E, full FCS, CI, freeze, artifacts, owner acceptance) | Release only, **not CLI test start** | Strict release PASS remains separate and requires actual full 116-ID MCP/AI testing and two same-HEAD runs. Direct-only completion cannot authorize merge, tag, release, prod deployment or publishing. | NOT_GLOBAL |
| B28 | Refused tool request, e.g. broad host-inventory/SSH/sudo combined query security classification | Only the exact attempted operation | Record exact tool, target, error and scope; retry only normally when policy/current conditions permit, no evasion. Other approved remote/GitHub reads and small commands continue. Tool discovery success must not be rewritten into “all remote access unavailable.” | TOOL/DENIAL |

## 3. Actual observed environment snapshot (historical evidence ≠ current blocker)

At review time the GitHub repository and Remote Desktop Commander on **dev-drlink** were accessible. An independently running `codex --profile drlink-cli-e2e-handoff` process was observed in the **separate** `chatgpt-zt-short-command-integrated-20261015` worktree. The current documentation worktree is independent and not an installed system qualification candidate.

The existing private Codex `RUN_STATUS.md` (2026-10-16, 4a89fce2 source) reported some **historical test conditions**, including a Primary Agent DNS management path failure, missing/unqualified native platforms, an earlier exact-operation B014 refusal, absent numeric SLO, an insufficient direct WAN baseline, incomplete paired resource observations, genuine load reset/error intervals and an incomplete P-013 evidence window. Those records cannot be promoted to PASS, nor do they establish that all listed host/tool restrictions persist **now**.

A previous combined Desktop Commander inventory/SSH/sudo request received a platform security-classification refusal, whereas other remote terminal and GitHub operations succeeded. Treat that error as a **specific attempted operation**, not a blanket inability to test.

**No new functional E2E was executed as part of this documentation-only audit.** Live root cause, installed candidate/OS host readiness and individual platform-denial currency remain **to be established per affected action**. The tests must continue through all independent eligible scenarios without a global gate.

## 4. Remaining legitimate impediments to 100/100 CLI PASS

Full unqualified CLI-only PASS may still be prevented by exact candidate mismatch, active worker sharing the same target resources, genuinely unreachable required native hosts, public DNS/bootstrap prerequisites for their particular scenarios, fresh prior-stable upgrade/uninstall state, a presently refused dangerous operation, missing measurement/SLO qualification, a required 3,600-second properly observed soak, unverified parallel resource isolation, or observed product/traffic failures.

These are **scenario-specific evidence/qualification problems**, not reasons to postpone starting the entire 100-scenario test. A clean end state distinguishes `EXECUTABLE_SCOPE_COMPLETE` from `ALL_APPLICABLE_CLI_E2E_PASS` and lists every remaining scenario/subcriterion by ID.

## 5. Mandatory no-regression checks for contract changes

- Parent `FULL_USER_E2E_SCENARIOS.md` stays all **116** original IDs with v2.4.0 AI/MCP coverage; it is not weakened, rewritten as a CLI-only PASS or discarded.
- Generated direct contract must retain **100** original non-AI/MCP scenario bodies, their negative cases, real lifecycle, concurrency and performance, plus the original platform matrix and non-AI/MCP command variants. It may remove only 16 wholly AI/MCP IDs and narrowly identified mixed substeps.
- Candidate v2.4.0 authoritative `PRODUCT_MASTER.md` / `VERSION_POLICY.md` includes MCP Bridge and AI Access. Excluding them from a direct-only run does not redefine supported features.
- No globally blocking `LAB_GO`, repeated approval, imaginary host, full AI mirror, FCS completion, clean-room reset or release gate is inserted into CLI-only start.
- Current safety/authorization denial, privacy/secret handling, genuine prerequisites, fail-closed security, 60/300/3600 measurement requirements and honest PASS evidence remain intact.

## 6. November 25 corrective actions and actual observed history

Read-only comparison of 27 historical 116-row ledgers found 83 of 100 CLI IDs with at least one historical PASS, not a current-candidate qualification. The November 25 ledger (702d039) has PASS 5, PARTIAL 24, FAIL 3, BLOCKED_ENVIRONMENT 1, NOT_RUN 67. The November 22 Claude report included 61 inherited PASS records; these are historical observations, not same-HEAD acceptance.

- Product findings requiring affected regression: U-013 BrokenPipeError, A-010 export cannot be validated (carried evidence), S-002 incomplete rule creation persists state. U-012 distinct outbound Fixed TCP listener is claimed in CONTROLLED_EGRESS.md but actual public configuration path was not demonstrated. Do not relabel any of these N/A.
- Previously documented blocked host/approval conditions are not timeless. Use the assigned functional Server and its owner-mapped public FQDN. No SSH, ping, port, host-key, or readiness preflight. Observe prerequisites inside actual scenario actions. Preserve current security enforcement.
- No missing hypothetical fourth host, excluded AI/MCP substep, optional 8h/24h run, or absent numeric SLO may stop independent work. Native platform and numeric performance qualifications are separate and must remain truthful.
- The criterion catalog and resumable ledger distinguish group-level results and remaining work; same-HEAD evidence reuse is explicit. Historical receipts are never promoted to new-candidate PASS.
- Keep the strict release gate, actual negative cases, 60/300/3600-second windows, data integrity and cleanup unchanged.

### Corrective implementation disposition (2026-11-25)

- S-002: the noninteractive bare policy command previously fell through to legacy incremental creation; reject it with actionable one-shot guidance before any mutation. Interactive wizard remains available. Test both Remote and Internet Access with unchanged revision and no created rule.
- A-010: the retained export receipt contains an invalid single-character CIDR display placeholder from a legacy incomplete object. Export now refuses a non-representable empty or multi-value object before writing a misleading configuration file, names the object and instructs the operator to complete or remove it explicitly. Valid configurations round-trip. Existing data is never silently erased or fabricated. Retest actual legacy fixture after an authorized operator correction; do not count this error-path fix as the live A-010 PASS.
- U-013: handle early pipe close in Server Settings output and retain normal stdout flush handling; verify the public system status pipeline, not only the control CLI unit.
- U-012: the Product Master section 28 decision and final CLI Master section 9 define Fixed TCP as a Service Object subtype, with endpoint allocation by Remote Service. CONTROLLED_EGRESS.md section 17 additionally claims a distinct outbound listener, but legacy fixed-tcp CRUD is not canonical public CLI. The runtime and legacy DB table alone are not user-surface evidence. Reconcile the product-level contract before adding a separately managed outbound listener (including validation, policy, reference safety, activation, backup/restore and Bundle round-trip). Do not re-enable obsolete CRUD or substitute inbound Fixed TCP traffic. Until reconciled, report the missing claimed public path as a finding and complete the other U-012 substeps.

### U-012 scope reconciliation

The Product Master is explicitly the governing public contract; CONTROLLED_EGRESS.md is a target architecture with implementation qualification pending. The distinct outbound listener is therefore not an independently qualified public v2.4 feature. Clarified both canonical Full User E2E and the generated CLI-only projection without deleting any scenario or changing the original conditional where-supported requirement. Group U-012.03 requires an actual candidate catalog/claim applicability receipt; if claimed or supported, real traffic and public provisioning are mandatory. This is not an E2E PASS or an implementation of the target listener. Preserve the target for separate product design and qualification.


## 7. December 6 finish-first / host-role review

The current 116-parent / 100-CLI / 321 criterion-group inventory was checked for original-ID and catalog coverage. Existing scenario bodies and mandatory repetitions/durations remain unchanged. Historical evidence used for corrective design (not current-candidate qualification): the Nov 25 CLI ledger (702d039: 24 PARTIAL, 1 BLOCKED, 67 NOT_RUN), Nov 28 Full User ledger (0ee814b: 68 PARTIAL, 8 management-path blocked, 35 NOT_RUN), and existing per-scenario/recovery procedures.

| Repeated cause observed in retained receipts | Corrective execution policy |
|---|---|
| U-010/O-004/A-002/A-003/A-004/A-005/A-007/S-010/S-014: initial read-only, negative or easy variant exercised; remaining variants unstarted | Freeze full criterion catalog, resume IN_PROGRESS, require each group disposition before terminal parent. |
| O-008/O-012/O-015/A-001/S-006/C-002: disconnected/missing Agent or no clean independent fixture | Map all configured aliases to role and canonical resource. Assign suitable KVM/native fixtures; run actual dependent action, resolve self-caused setup, retain concrete blocker only when unavailable. |
| A-008/A-009/A-011/A-017: mutable shared Server or another actor's lease | Reserve scoped resource ownership and an exclusive Server window; preserve other workers; complete independent lanes concurrently. |
| C-008/C-012 versus P-013: reboot/recovery competed with live Soak on same Agent | Do not interrupt another scenario's measurements; allocate independent guest or serialize resource reuse. Required deliberate collisions remain within their scenario. |
| O-004/S-008/A-018/U-006: stale target listener, stopped Agent or changed setting contaminates next action | Verify owned process/fixture cleanup and expected baseline restoration; quarantine affected resources until recovery. |
| Full User Direct PASS with missing AI/MCP receipt | Preserve genuine separate roles; CLI-only excludes only designated AI/MCP parts. Full User requires separate actual mirror; no silent PASS. |
| P cases: numeric thresholds absent, incomplete duration or receiver evidence | Distinguish functional completion from numeric qualification; finish mandatory 60/300/3600 windows and receiver integrity; optional unselected 8h/24h is not a blocker. |
| A-010/S-018 and actual product error or failed prerequisite | FAIL/FAIL_PRECONDITION with receipt, not PARTIAL; complete unaffected checks, freeze finding and retest affected behavior after fix. |

Every new registry-bound RUN_ID has a scenario lifecycle ledger and unique namespace/resource leases. A clean handoff or verified quarantine/recovery receipt is required; a genuine partial close never converts unresolved coverage into product PASS. The scheduler is auditor bookkeeping, not a live user, global test-start gate, or proof of cross-run exclusivity. The actual product path remains to be tested on the selected candidate; historical results remain immutable.

**Owner follow-up (2026-12-06):** Existing configured native hosts are the complete test estate. No substitute test environment other than the configured native hosts, no new host, sandbox fixture, preparation backup/snapshot/old-state restore or repetitive authorization gate. Finish, clean, reset/reinstall and reuse disposable hosts; busy/dirty test fixtures are scheduling/cleanup work, not a missing-host blocker. Retain product backup/restore and security assertions and actual current external enforcement.

**Flow re-audit (2026-12-06):** distinguish actual operation dependencies from aggregate qualification. Resolve omitted functional Server and MCP endpoints from the existing private role inventory; no A-019/ChatGPT evidence or fleet-wide connection precheck can halt independent functional tests. Missing required evidence remains non-PASS at final qualification. The Linux supporting profile runner uses phase-scoped failure boundaries, native listener cleanup, and parallel fleet traffic checks. Full profiles that change shared Server state remain queued. Cooperating RUN_IDs coordinate resource ownership on the controller; existing external actors still require actual ownership awareness. No new test-start approval or substitute infrastructure. A 3600s Soak is retained for qualification; shorter exploratory measurements cannot PASS it.

## 8. December 24 second review: why no run finished

Source: 55 ledgers in `drlink-validation` and `.drlink-e2e-runs` from 10 October to 13 December. 41 use the scenario result format and were counted, 14 use the older Full User format, and two more could not be read by the test account. No run has a result for every scenario. The best runs reached 66 and 61 PASS of 100. In the counted runs 13 mandatory CLI scenarios never passed: O-002, A-016, A-019, A-020, S-021, S-024, U-013, P-012, P-016, P-017, P-021, P-023 and P-024. The counts describe history, not the current candidate.

1,001 rows give a reason. One row can name several causes.

| Cause | Rows | What made it repeat | Correction in the tools |
|---|---|---|---|
| Other variants of the scenario were not executed | 677 | One result for a scenario, with nothing that showed which platform was missing | Each criterion lists its platforms. A PASS from one Linux host leaves Windows and macOS open |
| Load windows, soak or missing numeric limit | 183 | Work that passed was filed as not qualified. Load ran beside other lanes | `FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED` ends a completed case without an approved limit. Load needs the Server alone |
| Product defect | 183 | A later retry replaced the first result | Every attempt is kept. A failure stays for this Source HEAD |
| Public name, DNS or certificate missing | 149 | Found in the middle of a run | Fixtures are listed with the criteria that need them. All others run |
| Windows or macOS missing | 143 | A lease could only be closed with a final result. A sleeping host therefore forced PARTIAL | `suspend` frees the hosts and keeps the scenario open |
| Earlier package for the update test missing | 104 | An older release was expected | The baseline is the 2.4 package named in VERSION_POLICY.md |
| Session, tool or time limit | 101 | The reason was accepted as a blocker | Refused as a cause. `next` starts with open work |
| Server in use by another lane | 81 | All scenarios outside a list of 21 took the Server alone | The lock comes from the plan. 37 of 102 scenarios can share the Server |

Defects found in the tools and corrected with a regression test:

1. A criterion passed without Windows or macOS, although the scenario requires them.
2. An unfinished scenario could not release its hosts without a final result.
3. A stop between the scenario row and the end of the lease left the lease open for ever: the repeated command was refused because the row had already passed.
4. A later PASS replaced an observed failure without a trace.
5. A blocker accepted any text, also "no time".
6. Failed cleanup of one Agent held back the shared Server and stopped every lane.
7. DA-01..DA-10 and the command forms had no ledger and could not reserve the Server, so `ALL_CLI_USER_JOURNEYS` could not be decided.
8. A-016 was assigned to the first wave although it can only close after the last one.

Defects found in the documents and corrected:

1. The "complete" command list in section 14 of the full contract missed 19 of 135 public command paths: hostname certificates, wildcard certificate, software rollback, `system execution`, the Agent proxy and `show managed-services`.
2. Rule expiry, Remote Services managed from the Server, Zero-Touch options and Enterprise single-443 mode had no criterion.
3. The planned time was two windows of 8 to 12 hours. The plan now adds up to about 81 hours for one pass with one Server.
4. The execution procedure called the AWS and Windows Agents protected, while the inventory assigns them as test hosts.
