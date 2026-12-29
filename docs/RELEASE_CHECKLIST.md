# Data Relay Link — v2.4.0 Release Checklist

> **Purpose:** Exact-HEAD stable qualification checklist
> **Rule:** A checked item requires retained evidence. Architecture documentation is not implementation evidence.

Authoritative classification of remaining gates is in `docs/RELEASE_VALIDATION.md`.
Do **not** tag a tree whose `PROJECT_VERSION` does not match the intended immutable tag.

FRP_VERSION=0.72.1

Published tags are immutable. Preparing the 2.4.0 immutable tag is a later qualification step. Published tags remain immutable and must never be moved, recreated, retargeted, or deleted.

## NRA batch execution note (2026-12-13)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) requires a single integrated candidate after NRA-0–5 and consolidated audit/fix, then NRA-6 qualification. Do not run a separate whole-product regression/soak/Full User E2E after every subtask; use targeted development tests and necessary CI. This note changes scheduling only: every applicable checklist item and the two complete Full Real E2E PASS runs on the same exact HEAD remain mandatory. No item may be checked using planned architecture, stale evidence or unexecuted tests. No release/merge authority.

**2026-12-14 expanded inventory (source closed):** NRA-1A/2A/2B/3A/4A are source-integrated at approved hybrid boundaries; NRA-5A/4B are CLOSED/RETAIN. Integrated packaging, correctness/performance measurement, native OS lifecycle, mixed load/soak and actual user/client acceptance remain qualification work. No existing scenario, release gate, real-host requirement or independently requested E2E lane is changed. The [roadmap](DATA_RELAY_ROADMAP.md) is the single scope inventory.

## 1. Candidate identity

- [ ] MCP response times of the exact candidate meet [`performance/MCP_ACCEPTANCE.md`](performance/MCP_ACCEPTANCE.md): three runs with 100 Agents, one with 30, and the one-hour mixed load.
- [ ] `PROJECT_VERSION=2.4.0`.
- [ ] Candidate identity is an exact-SHA development build, or an optional `2.4.0-rc.N` / `preview` build. Preview/RC is not mandatory.
- [ ] `SOURCE_HEAD` is the exact 40-character SHA.
- [ ] Branch/worktree recorded.
- [ ] Worktree clean.
- [ ] Remote synchronized.
- [ ] Product and FRP versions recorded separately.
- [ ] Historical tags unchanged.
- [ ] `v2.4.0` does not already point elsewhere.

Evidence:

```text
RELEASE_VERSION=
RELEASE_CHANNEL=
SOURCE_HEAD=
BRANCH=
WORKTREE=
WORKTREE_CLEAN=
REMOTE_SYNCED=
UPSTREAM_ENGINE_VERSION=
CONTROL_DB_SCHEMA_VERSION=
```

## 2. Architecture scope

- [ ] `CONTROL_PLANE_ARCHITECTURE.md` matches implementation.
- [ ] SQLite is authoritative control-plane state.
- [ ] No dual authoritative JSON state remains.
- [ ] Network Object / Network Group model implemented.
- [ ] Service Object / Service Group model implemented.
- [ ] Permission Object / Permission Group model implemented.
- [ ] Managed Host / DRLink Agent model implemented.
- [ ] Managed Host address inventory implemented.
- [ ] Agent-owned Remote Service model implemented.
- [ ] Remote Access BLACKLIST / WHITELIST policy implemented.
- [ ] Internet Access is WHITELIST-only and deny-by-default; BLACKLIST is rejected/fails closed.
- [ ] AI Access/MCP included and implemented (`MCP_INCLUDED_IN_V2_4_0=YES`).
- [ ] Real ChatGPT owner/UI authentication on a currently supported full-MCP plan/surface is a mandatory v2.4.0 release gate.
- [ ] ConfigurationBundle included in the v2.4.0 stable target.
- [ ] direct CLI, AI-generated CLI, and ConfigurationBundle share one Change Plan/mutation engine.
- [ ] ConfigurationBundle is an idempotent change set, not a second SSOT.
- [ ] Zero-Touch ticket issuance is server-bounded to max 10/request and max 10 active unused, unique single-use tickets.

## 3. SQLite control plane

- [ ] `/var/lib/drlink/drlink.db` is authoritative.
- [ ] Foreign keys enabled.
- [ ] WAL configured.
- [ ] Synchronous durability policy configured.
- [ ] Busy timeout configured.
- [ ] Trusted schema disabled where supported.
- [ ] `schema_migrations` is authoritative migration ledger.
- [ ] Unsupported newer schema fails closed.
- [ ] Integrity/foreign-key validation implemented.
- [ ] Corruption handling is fail closed.

Evidence:

```text
CONTROL_PLANE_DB=
SQLITE_SETTINGS=
SCHEMA_MIGRATION_FRAMEWORK=
DB_CORRUPTION_FAIL_CLOSED=
```

## 4. Object model

- [ ] Network Object CRUD for IP / CIDR / FQDN.
- [ ] Registered Managed Hosts appear as Network Objects of type Managed Host.
- [ ] Network Group CRUD and flat membership semantics.
- [ ] Service Object / Service Group CRUD.
- [ ] Permission Object / Permission Group CRUD.
- [ ] Immutable internal identity and rename/reference preservation where applicable.
- [ ] Managed Host lifecycle remains under Managed Host commands.
- [ ] Internet Access destination rejects Managed Host directly or through a Network Group.
- [ ] Context-invalid group assignment fails as a whole.
- [ ] Referenced Object/Group deletion blocked.

## 5. Endpoint inventory

**A list of the Agent's local addresses is excluded from 2.4** (owner decision, December 28, 2026; CA-310, CA-359, requirements R12-28, R12-29 and R13-10). It is not supported, so it is neither passed nor tested here, and it does not block 2.4. See CONTROL_PLANE_ARCHITECTURE section 14. What 2.4 does instead has to hold:

- [ ] Network membership uses the address that the Server observes for the Agent's connection.
- [ ] Loopback, link-local, multicast and other special addresses do not count for membership.
- [ ] Two Managed Hosts behind one NAT address are told apart by their identity: a rule that names one of them does not apply to the other.
- [ ] No document or command says that an Agent reports its local addresses.

## 6. Remote Services

- [ ] Remote Service changes apply on the owning Agent Host; a change from the Server is a request that stays PENDING until the Agent has applied it.
- [ ] Each Remote Service binds one destination and one Service Object.
- [ ] TCP and Fixed TCP Service Objects are supported; UDP Remote Service is rejected.
- [ ] Another-host destination uses the current Agent Host as Relay Host.
- [ ] Endpoint identity remains stable across restart, temporary disconnect, disable/enable, and same-pool-class edit.
- [ ] Unreachable but valid targets become DEGRADED rather than being silently deleted.
- [ ] Destination/Service Object edits run policy-impact analysis.

## 7. Remote Access policy

- [ ] Remote Access initial state is No Policy / No Rules / effective ALLOW.
- [ ] Internet Access initial state is No Policy / No Rules / effective DENY.
- [ ] AI Access initial state is No Policy / No Rules / effective DENY after authentication.
- [ ] BLACKLIST: matching enabled Rule DENY; no match ALLOW.
- [ ] WHITELIST: matching enabled Rule ALLOW; no match DENY.
- [ ] Rules have no ordering and no per-rule ALLOW/DENY action.
- [ ] Remote Access Policy Reset removes Mode/Rules and restores ALLOW; Internet Access / AI Access Policy Reset removes Mode/Rules and restores DENY ALL.
- [ ] Remote Access Enforcement DISABLED preserves Mode/Rules and makes policy effective ALLOW ALL.
- [ ] Internet Access / AI Access Enforcement DISABLED preserves Mode/Rules but is effective DENY ALL.
- [ ] Effective access also requires an enabled/reachable Remote Service.
- [ ] Policy changes apply immediately to new connections.
- [ ] An open connection that a policy change no longer allows ends, within the time that SECURITY.md section 10 gives for its way: public port, hostname, Internet Access and Fixed TCP, AI job. Connections that are still allowed stay.

## 8. Internet Access policy/security

- [ ] Internet Access WHITELIST-only / fail-closed semantics are proven independently from Remote Access.
- [ ] Internet Access source may use Managed Host only with address-backed runtime identity; source ambiguity/NAT mismatch fails closed under WHITELIST; destination rejects Managed Host directly or through a Group containing one.
- [ ] FQDN destinations.
- [ ] Explicit public Host/CIDR destinations where supported.
- [ ] server-side DNS.
- [ ] DNS rebinding resistance.
- [ ] validated exact-IP connect.
- [ ] SSRF/private/local/metadata protection.
- [ ] IP-literal bypass protection.
- [ ] wildcard boundary safety where supported.
- [ ] CONNECT/SNI binding where applicable.
- [ ] ECH behavior fails safely where validation depends on SNI.
- [ ] malformed proxy/TCP input fails closed.
- [ ] resource/time limits.
- [ ] Fixed TCP uses same policy authority.

## 9. Policy-impact analysis

- [ ] Object value add/remove impact.
- [ ] Object Group membership impact.
- [ ] Rule content/enable impact.
- [ ] Policy Mode / Enforcement impact.
- [ ] Remote Service destination/Service Object impact.
- [ ] Managed Host address membership impact.
- [ ] AI permission/target/path impact.
- [ ] Access broadening identified.
- [ ] Access narrowing identified.
- [ ] Effective-action changes identified.
- [ ] Interactive broadening defaults to No.

## 10. Optimistic concurrency / transactions

- [ ] Mutable entities have row-version protection or equivalent.
- [ ] Stale wizard commit rejected.
- [ ] No lost update.
- [ ] Security mutation transaction includes revision/audit records.
- [ ] Partial mutation not reported as success.

## 11. Revision and audit

- [ ] Every control-plane mutation has revision ID.
- [ ] Actor/action/entity/result captured.
- [ ] Before/after summary bounded.
- [ ] Policy impact recorded.
- [ ] Secret/raw payload leakage prevented.
- [ ] `system audit` works.
- [ ] `system revisions` works.
- [ ] revision diff works if claimed.
- [ ] rollback only claimed if qualified and creates a new revision.

## 12. Runtime generation

- [ ] Runtime policy compiled from DB.
- [ ] Activation atomic.
- [ ] Remote policy generation records DB revision.
- [ ] Internet policy generation records DB revision.
- [ ] AI policy generation records DB revision.
- [ ] Generation mismatch surfaced.
- [ ] Unsafe mismatch fails closed.
- [ ] Status never calls a divergent plane simply Healthy.

## 13. Backup / restore / migration

- [ ] Live WAL DB backed up with SQLite Online Backup/equivalent.
- [ ] Required config/trust/secrets/provenance included.
- [ ] Naive `cp` not documented as live backup method.
- [ ] Restore validates archive and DB integrity.
- [ ] Restore validates foreign keys/schema.
- [ ] Restore preserves secure owner/mode.
- [ ] Runtime artifacts regenerated from DB.
- [ ] Runtime generation verified after restore.
- [ ] Upgrade migration has pre-upgrade backup.
- [ ] Failed migration does not leave ambiguous authority.

## 14. MCP / AI Access

- [ ] MCP Bridge runs on server.
- [ ] No per-endpoint MCP server required.
- [ ] Current official MCP spec/SDK re-verified before implementation freeze.
- [ ] Supported remote MCP transport qualified.
- [ ] Authentication binds a stable AI Identity.
- [ ] Anonymous privileged MCP access denied.
- [ ] Credential revoke/rotation works.
- [ ] Target = Network Object / Network Group.
- [ ] Permission = Permission Object / Permission Group.
- [ ] AI Access is WHITELIST-only and deny-by-default; authentication remains mandatory but never grants authorization by itself.
- [ ] AI Rules have no ordering and no per-rule ALLOW/DENY action.
- [ ] `exec` enforcement.
- [ ] `read_file` enforcement.
- [ ] `write_file` enforcement.
- [ ] `upload_file` enforcement.
- [ ] `download_file` enforcement.
- [ ] path scopes resist traversal/symlink bypass appropriate to platform.
- [ ] exec timeout/resource handling.
- [ ] true read-only policy requires `exec=false` in tests/docs.
- [ ] each new tool call evaluates current policy.
- [ ] unrelated policy edits do not implicitly kill running operations; tracked native Server jobs are cancelled on loss of effective grant/account eligibility, with subsequent calls denied; Managed Host lifecycle remains unchanged.
- [ ] AI activity audit attributable to principal/target/rule/revision.
- [ ] real ChatGPT owner/UI on a currently supported full-MCP plan/surface OAuth Authorization Code / consent completes through the public MCP endpoint.
- [ ] ChatGPT owner/UI tool discovery succeeds after authentication.
- [ ] one AI Access policy-allowed operation succeeds through the supported ChatGPT owner/UI.
- [ ] one intentionally out-of-scope operation is denied through the supported ChatGPT owner/UI.
- [ ] machine-side MCP/OAuth conformance evidence is retained separately and does not substitute for owner/UI acceptance.
- [ ] retained ChatGPT owner/UI evidence is bound to the exact provenance HEAD, source HEAD, bootstrap-server artifact SHA256, and public HTTPS `/mcp` endpoint.
- [ ] the owner/UI `mcp_endpoint` exactly matches the `public_mcp_endpoint` retained by both exact-candidate qualification passes and the combined qualification evidence package.
- [ ] owner/UI evidence capture time is at/after the exact provenance commit and not implausibly in the future.
- [ ] qualification records missing/stale/incomplete ChatGPT owner/UI evidence as `BLOCKED` before Real E2E begins and never ends as PASS without it; the independent functional tests continue.
- [ ] stable attestation revalidates the actual owner/UI evidence payload and derives acceptance/hash/HEAD instead of trusting free-form PASS/hash inputs.
- [ ] stable v2.4.0 attestation requires protected GitHub Environment `stable-release-owner-ui` approval; caller input cannot synthesize `trusted_owner_ui_review=PASS`.
- [ ] protected owner/UI approval is bound to the exact prevalidated owner/UI evidence SHA256; digest mismatch fails closed.
- [ ] `stable-release-owner-ui` has at least one required reviewer and administrator bypass is disabled.
- [ ] denied, cancelled, skipped, or unconfigured protected owner/UI review fails closed before stable attestation proceeds.
- [ ] Existing candidate support claims have actual-client evidence (Claude Web where claimed); the UMCP candidate must satisfy the mandatory four-client item below.
- [ ] For the Rust-native Universal MCP candidate, ChatGPT Web, Claude Web, Claude Code and Codex each pass actual-client OAuth, discovery, allowed/denied calls, reconnect/refresh/revoke and applicable operation parity. Other clients are out of scope; no inferred support. Complete UMCP-1–7 including removal of obsolete Python public MCP paths and package/upgrade/rollback evidence. See [roadmap](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30).

Evidence:

```text
MCP_BRIDGE=
MCP_AUTH=
MCP_HOST_ROUTING=
MCP_CAPABILITY_ENFORCEMENT=
MCP_FILE_SCOPE=
MCP_AUDIT=
MCP_REAL_E2E=
CHATGPT_OWNER_UI_USER_AUTH=
CHATGPT_OWNER_UI_TOOL_DISCOVERY=
CHATGPT_OWNER_UI_ALLOW_DENY=
```

## 14.1 ConfigurationBundle and retained AI/MCP behavior

- [ ] canonical `configurationBundle` mapping with `context: server|agent` validated; unsupported top-level formats rejected without mutation.
- [ ] file input validated.
- [ ] standard-input copy/paste validated.
- [ ] no top-level `apply` root introduced; stable direct roots unchanged.
- [ ] `test configuration` is non-mutating.
- [ ] diff is generated against authoritative current state.
- [ ] identical reapply returns `NO CHANGE`.
- [ ] omission preserves resources; deletion requires explicit absent state.
- [ ] multi-resource apply is one authoritative transaction.
- [ ] reference/security validation occurs before commit.
- [ ] revision conflict aborts without partial mutation.
- [ ] broadening/destructive confirmation uses existing impact engine and defaults No.
- [ ] export is redacted and excludes tickets/secrets/private keys.
- [ ] direct CLI and equivalent bundle have semantic parity.
- [ ] ordinary CLI and ConfigurationBundle acceptance is performed directly by the operator; no external AI configuration adviser or mirror is required.
- [ ] retained AI Identity/Access, OAuth, and Native MCP behavior is qualified separately in applicable scenarios.
- [ ] a Server Bundle with Remote Services of an Agent is refused; a managed Remote Service request stays `PENDING` until the Agent has applied it.
- [ ] applying a Bundle creates no enrollment and no secret.
- [ ] Zero-Touch issuance request max = 10.
- [ ] active unused Zero-Touch tickets max = 10.
- [ ] each ticket is unique/single-use and consumed atomically.
- [ ] default TTL = 1 hour; max TTL = 24 hours.
- [ ] Linux/macOS/Windows generated entry follows the canonical command fields and public/private HTTPS parity; retry preserves the enrolled identity.
- [ ] eight-character Bootstrap filename is distinct from confidential enrollment credentials; server retains verifier/hash and lifecycle metadata.
- [ ] expired/revoked tickets release capacity without disconnecting enrolled clients.
- [ ] YAML/CLI/API cannot override server ticket ceilings.

## 15. Single current product model

- [ ] `registry.json` no longer authoritative.
- [ ] `egress-control.json` no longer authoritative.
- [ ] only current typed Object, Group and Access Policy resources are accepted and discoverable; no compatibility-only alternate public mutation path.
- [ ] old v2.4 MCP exclusion removed from version/release code.
- [ ] release manifest schema no longer forces `mcp_included=false` for 2.4.x.
- [ ] release manifest generator/checkers/tests aligned to target.
- [ ] generated candidate manifest says `mcp_included=true` only when feature is actually included.

## 16. CLI UX and product-surface reconciliation

- [ ] `CLI_FEATURE_SCENARIO_RECONCILIATION=PASS` using `CLI_FEATURE_SCENARIO_RECONCILIATION.md`; this is a runtime non-destructive Feature ↔ CLI/retained-AI-MCP ↔ Operator Workflow audit separate from Full User E2E. Every applicable feature/FCS requires 100% Direct-user coverage; retained AI/MCP evidence is required only for the product surfaces specified by the canonical FCS contract. Ordinary CLI and ConfigurationBundle workflows do not require an external AI configuration adviser or mirror. Scripts/harnesses are supplemental evidence only. The audit uses read-only runtime evidence plus catalog/parser/docs/isolated tests and never changes assigned product state.
- [ ] `CLI_PRODUCT_SURFACE_RECONCILIATION=PASS` is satisfied by the same exact-candidate reconciliation evidence.
- [ ] reconciliation records the exact executed `TEST_CONTRACT_FILE_SHA256`, uses a committed contract (`TEST_CONTRACT_DIRTY=NO`), and passes single-run coordination; no concurrent run writes the same evidence/report surface.
- [ ] `execution-lanes.tsv` and `docs-example-ledger.tsv` are complete and their derived counts/surfaces match the final summary/release JSON.
- [ ] every Product Master capability has a justified public CLI/menu/installer lifecycle mapping.
- [ ] every installed runtime command maps to a current product capability and canonical documentation.
- [ ] every required lifecycle variant is discoverable from public help/?/completion/menu without memorized hidden syntax.
- [ ] root help, `?`, Tab, menu, `help commands`, command-specific help, and errors expose the same supported surface; no supported command requires memorization.
- [ ] every behavior-changing setting/subcommand has an explicit disposition; family-level parsing alone does not count as coverage.
- [ ] no duplicate public mutation path exists for the same operation without an explicit product reason.
- [ ] current product, architecture, release checklist and generated tests use one contract; the legacy policy model and retired bundle schema are not executable or prescribed.
- [ ] beginner AI Access target is implemented and verified (including first/second AI, independent host enrollment, explicitly reviewed owner scope, native server-self boundary, and deny-by-default).
- [ ] unreleased/greenfield v2.4 exposes no compatibility-only root-bypass alias or executable obsolete hidden grammar.
- [ ] installer completion text, enrollment instructions, diagnostics, update recommendations, and recovery text point only to current canonical commands or exact documented installer actions.
- [ ] active documentation examples use canonical public grammar or an explicitly justified installer-only lifecycle.
- [ ] no supported workflow ends with a non-actionable recovery instruction or legacy alias.
- [ ] destructive subvariants have effect-appropriate leaf-level `risk`/confirmation metadata and isolated regression coverage matching the canonical confirmation mode (`y_n`, `conditional_y_n`, interactive-only, or intentionally `none`); the reconciliation itself does not execute them on assigned runtime state.
- [ ] when confirmation is required, default-No/cancel is mutation-free and automation-safe; commands explicitly documented as interactive-only fail closed without a TTY, while other documented stdin-confirmable flows are not incorrectly treated as TTY-only.
- [ ] privilege/readability ERROR paths return non-zero and are not misreported as wrong-role errors.
- [ ] empty-list output explicitly distinguishes zero items from failure rather than silent RC=0 success.
- [ ] status/version/provenance surfaces are mutually consistent and do not expose retired state models as current.
- [ ] final reconciliation records `RUNTIME_MUTATION_ATTEMPT_COUNT=0`; cleanup proves zero audit-owned temporary process/file residue and does not remove pre-existing product resources.
- [ ] Server root = Managed Hosts / Network Objects / Service Objects / Remote Access / Internet Access / AI Access / System / Help / Exit.
- [ ] Agent Host root = Remote Services / Agent / Configuration / System / Help / Exit.
- [ ] Direct roots = show/set/unset/test/system/menu/help/exit.
- [ ] Managed Host / Network Object terminology consistent.
- [ ] Remote Service terminology consistent.
- [ ] Service Object Wizard presets are clear and are not exposed as standalone public resources.
- [ ] Plane-appropriate Mode and Enforcement state are visible; Internet/AI never display fail-open defaults.
- [ ] `test` explains effective policy outcome without ordered-rule semantics.
- [ ] Tab context filters invalid Object types.
- [ ] broadening confirmation visible.
- [ ] stale edit failure visible.
- [ ] backend/internal FRP helpers not leaked.
- [ ] REPL vs shell hints correct.

## 17. Version/reference integrity

- [ ] one product version SSOT.
- [ ] development/preview/stable identity correct.
- [ ] `system version` includes exact HEAD and separate FRP version.
- [ ] control DB schema/version visible.
- [ ] pre-tag bootstrap/install refs exact SHA/immutable RC.
- [ ] no future nonexistent stable-tag URL.
- [ ] no mutable fallback for qualified install.
- [ ] release manifest matches actual candidate bytes/features.

## 18. Local and CI validation

- [ ] targeted regressions pass.
- [ ] static/syntax validation pass.
- [ ] DB/migration tests pass.
- [ ] policy compiler/evaluator tests pass.
- [ ] CLI/PTY regression pass.
- [ ] lifecycle regression pass.
- [ ] security regression pass.
- [ ] MCP unit/integration pass.
- [ ] full local suite pass.
- [ ] GitHub CI pass.
- [ ] source/dist parity pass.
- [ ] secret scan pass.
- [ ] public metadata scan pass.

## 19. Real environment validation

- [ ] fresh server install.
- [ ] fresh client install.
- [ ] Zero-Touch.
- [ ] reboot/autostart.
- [ ] update/migration.
- [ ] backup/restore.
- [ ] uninstall zero-residue where purge requested.
- [ ] reinstall.
- [ ] Remote Access SSH/HTTP/HTTPS/TCP as claimed.
- [ ] Custom TCP ordinary bidirectional traffic passes; the v2.4 half-close limitation is documented and is not claimed as supported: `CUSTOM_TCP_HALF_CLOSE=UNSUPPORTED_FRP_0_72_1`.
- [ ] ROUTED LAN target.
- [ ] Internet Access curl/wget/git/apt.
- [ ] denied Internet traffic cannot escape.
- [ ] multi-host matrix.
- [ ] MCP real operation on private/closed target.
- [ ] real ChatGPT owner/UI on a currently supported full-MCP plan/surface connects to the public MCP endpoint.
- [ ] ChatGPT owner/UI OAuth Authorization Code / consent completes successfully.
- [ ] ChatGPT owner/UI tool discovery succeeds.
- [ ] one policy-allowed operation succeeds through the supported ChatGPT owner/UI.
- [ ] one intentionally out-of-scope operation is denied through the supported ChatGPT owner/UI.
- [ ] machine-side MCP/OAuth evidence and owner/UI evidence are both retained; neither is substituted for the other.

Platform evidence:

```text
Ubuntu 22.04=
Ubuntu 24.04=
Ubuntu 26.04=
Debian 12=
Debian 13=
Proxmox VE (compatibility, assigned scope)=
Rocky Linux 8=
Rocky Linux 9=
Amazon Linux 2023=
macOS Apple Silicon=
Windows 10=
```


### Continuous execution and finding accumulation

A single finding, mismatch, scenario failure, or test failure MUST NOT stop the suite. Record the finding and its evidence, then continue every remaining check that is safe and independent. Exhaust all executable checks before the suite reports its aggregate result.

Stop or skip only the specific downstream check when continuing it would be unsafe, would corrupt shared state/evidence, requires an unavailable mandatory dependency or explicit owner action, or is technically impossible because its prerequisite failed. Mark that check `BLOCKED` or `NOT_RUN` with the exact reason and continue all other independent checks. Do not remediate product/source findings inline during a frozen audit pass; finish the pass first, then remediate findings as one phase and rerun the required pass.


### Qualification execution order

Use this order for v2.4 release closure. **CLI Feature/Scenario reconciliation and FULL_USER_E2E defect convergence are the top priority. Do not freeze a candidate or spend the main workstream on broad CI/SBOM/provenance while defects are still being found.**

1. [ ] Run the complete CLI Feature/Scenario reconciliation and finish all safe/independent checks.
2. [ ] Batch-fix every actionable in-scope defect from that run and execute targeted deterministic regressions.
3. [ ] Rerun the complete CLI Feature/Scenario reconciliation. Repeat 1-3 until the latest full run has zero new/unresolved in-scope defects.
4. [ ] Run the complete FULL_USER_E2E contract and finish all safe/independent scenarios.
5. [ ] Batch-fix every actionable in-scope defect from Full User E2E and execute targeted deterministic regressions.
6. [ ] Rerun every exhaustive contract invalidated by the fixes. Keep alternating remediation and complete reruns whenever either contract discovers another defect.
7. [ ] Declare `PRODUCT_QUALITY_CLOSURE=PASS` only when the latest complete CLI reconciliation and FULL_USER_E2E runs both have zero new/unresolved in-scope product defects and zero unresolved actionable usability findings.
8. [ ] Freeze one final candidate only after step 7, then run final exact-HEAD CLI reconciliation and FULL_USER_E2E PASS1/PASS2 on the unchanged HEAD.
9. [ ] Execute A-019 and remaining release-specific qualification.
10. [ ] Run final exact-head CI, automated regression, SBOM, artifact, provenance, governance, attestation and protected approvals.
11. [ ] Perform final release audit; merge/tag/publish only if every required gate is green.

During steps 1-7, CI is optional advisory/targeted feedback and must not block independent quality work. Any real bug found at any severity is fixed before convergence unless deterministic evidence proves it is not a product defect or is outside the canonical product scope. A source/product/doc change after final freeze invalidates affected final evidence and returns the workflow to the quality loop.

## 20. Mandatory pre-release exhaustive gates and Double Full Real E2E

- [ ] `CLI_FEATURE_SCENARIO_RECONCILIATION=PASS` on the same exact candidate before PASS1 starts.
- [ ] `FULL_USER_E2E PASS1=PASS` and `FULL_USER_E2E PASS2=PASS` are both retained on that same exact HEAD.
- [ ] `PRODUCT_QUALITY_CLOSURE=PASS`: the reconciliation and FULL_USER_E2E have no known in-scope product defect and no unresolved actionable product/usability improvement. This closes product-quality work only; it does not mean `RELEASE_READY=YES`.
- [ ] `python3 scripts/check-pre-release-exhaustive-gates.py --gate all` passes before automated release qualification starts.
- [ ] `.engineering/release.yaml` has `preflight_required: true` and uses the same exhaustive-gate validator.
- [ ] `CLI_PRODUCT_SURFACE_RECONCILIATION=PASS` on that same reconciliation evidence.
- [ ] reconciliation evidence records zero feature/CLI gaps, runtime-only CLI, duplicate/legacy/hidden paths, discovery/dead-end gaps, installer-guidance mismatches, destructive-confirmation/metadata drift, ERROR-with-RC0 cases, state/doc/example/role mismatches, workflow blockers, audit-owned cleanup residue, and `RUNTIME_MUTATION_ATTEMPT_COUNT=0`.
- [ ] no CLI/product/documentation surface change occurred after the reconciliation; otherwise rerun it before PASS1/PASS2 count.
- [ ] `FULL_REAL_E2E_PASS_1=PASS`
- [ ] `FULL_REAL_E2E_PASS_2=PASS`
- [ ] `PASS1_HEAD==PASS2_HEAD`
- [ ] `PASS1_HEAD==FINAL_QUALIFIED_HEAD`
- [ ] PASS1 terminal `summary.json` records `final_status=PASS`, exact unchanged HEAD, required evidence paths, and no mandatory FAIL/BLOCKED/NOT_RUN gate.
- [ ] PASS2 terminal `summary.json` records the same guarantees independently on the same exact HEAD.
- [ ] PASS1/PASS2 summary SHA256 values are retained in `qualification-evidence.json`.
- [ ] `scripts/check-release-qualification-evidence.py` revalidates the combined package on the exact tag/provenance HEAD.
- [ ] stable release-attest derives PASS1/PASS2/final HEAD and qualification evidence SHA256 from the validated package; there are no caller-supplied free-form PASS HEAD inputs.
- [ ] protected GitHub Environment `stable-release-qualification` has at least one required reviewer and administrator bypass is disabled.
- [ ] protected qualification approval records `PASS` and the exact prevalidated qualification evidence SHA256 from the same workflow run.
- [ ] stable binding rejects missing protected qualification approval or any reviewed/package SHA256 mismatch.
- [ ] no product/dependency change between passes.
- [ ] no tracked commit is created after PASS2; the immutable tag is that same provenance HEAD.

Any change resets the pass counter.

## 21. Artifacts

- [ ] artifacts built from `FINAL_QUALIFIED_HEAD`.
- [ ] artifact SHA256 recorded.
- [ ] manifest exact source HEAD/ref/FRP version/features correct.
- [ ] `features.mcp_included=true` whenever the v2.4.0 candidate bytes contain MCP Bridge/AI Access; this flag records feature presence, not qualification status.
- [ ] no secret/private lab metadata.
- [ ] final stable artifacts immutable.

## 22. Documentation

- [ ] README matches qualified behavior.
- [ ] `DOCUMENTATION_INDEX.md` correctly classifies canonical, operator, qualification, historical, and internal documents.
- [ ] Product Master matches qualified behavior.
- [ ] Control Plane Architecture matches implementation and contains no current-behavior first-match/per-rule-ALLOW-DENY drift.
- [ ] CLI Master, CLI IA, and CLI Reference match tested grammar and semantics.
- [ ] `CONFIGURATION_BUNDLE.md` matches the qualified canonical parser/schema and Server/Agent context boundaries.
- [ ] Installation and upgrade guides use immutable-source/release references appropriate to the release channel.
- [ ] Remote Access guide matches Remote Service ownership, endpoint lifecycle, and BLACKLIST/WHITELIST behavior.
- [ ] Internet Access guide matches tested security behavior.
- [ ] AI Access/MCP guide matches qualified authentication, permission, and interoperability behavior.
- [ ] Troubleshooting guide matches tested failure/recovery behavior.
- [ ] Security doc current.
- [ ] Version policy current.
- [ ] Changelog only lists qualified scope.
- [ ] ConfigurationBundle/AI copy-paste examples use canonical public CLI only.
- [ ] known limits current.

## 23. Publication

Only after all gates:

- [ ] create immutable `v2.4.0` tag on final qualified HEAD.
- [ ] verify remote tag resolves to same HEAD.
- [ ] publish GitHub Release/artifacts/checksums/manifest.
- [ ] publish final release notes.
- [ ] atomically update stable channel.
- [ ] update public docs metadata.
- [ ] verify clean public install/bootstrap.

## 24. Final record

```text
RELEASE_VERSION=2.4.0
FINAL_QUALIFIED_HEAD=
FINAL_STATUS=PASS|PARTIAL|FAIL
RELEASE_READY=YES|NO
TAG_CREATED=YES|NO
RELEASE_PUBLISHED=YES|NO
STABLE_CHANNEL_UPDATED=YES|NO

CONTROL_PLANE_DB=
NETWORK_OBJECT_MODEL=
MANAGED_HOST_MODEL=
REMOTE_SERVICE_MODEL=
REMOTE_ACCESS_POLICY=
INTERNET_ACCESS_POLICY=
AI_ACCESS_POLICY=
POLICY_IMPACT_ANALYSIS=
REVISION_AUDIT=
RUNTIME_GENERATION_CONSISTENCY=
BACKUP_RESTORE=
MCP_REAL_E2E=
MCP_INCLUDED_IN_V2_4_0=YES
CHATGPT_OWNER_UI_USER_AUTH_ACCEPTANCE=REQUIRED
CHATGPT_OWNER_UI_USER_AUTH_STATUS=PASS|BLOCKED
CONFIGURATION_BUNDLE=
CONFIGURATION_DIRECT_CLI_PARITY=
ZERO_TOUCH_BOUNDED_BATCH=
CLI_PRODUCT_SURFACE_RECONCILIATION=PASS|FAIL
CLI_PRODUCT_SURFACE_EVIDENCE=
PRODUCT_QUALITY_CLOSURE=PASS|FAIL
FULL_REAL_E2E_PASS_1=
FULL_REAL_E2E_PASS_2=

UNRESOLVED_P0=
UNRESOLVED_P1=
UNRESOLVED_P2=
BLOCKERS=
```

`FINAL_STATUS=PASS` is invalid if any mandatory applicable gate lacks retained evidence.

## Pending IE/AP release acceptance

For source-integrated IE/AP, require exact-candidate restricted-network installation, proxy isolation, update/reboot, denial and real Remote Access evidence defined in Full User E2E. No new proxy engine or port, no direct fallback, no trust downgrade. Installed acceptance remains open until those receipts exist.

## UEI release gate additions (target)

Before marking UEI complete, require documented final architecture and all-path document/public-surface reconciliation, exact source/derived artifact integrity, real native account/HOME/ownership/OS-permission checks, supported-platform containment and offline expiry/revocation/restart, mixed-version/upgrade/downgrade/rollback/restore deny-floor, default/optional-account UX and actual authorized/denied MCP operations. Preserve all existing full real/user E2E and release gates; no source/fixture-only PASS or implicit production approval.
