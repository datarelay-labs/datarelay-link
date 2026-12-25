# Data Relay Link Roadmap

> **Status:** Living roadmap aligned to the v2.4.0 Control Plane / Policy / MCP architecture
> **Product Master:** `PRODUCT_MASTER.md`
> **Public model:** `DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md`

## P0 Unified Execution Identity (UEI) — owner decision 2026-12-16

**Status: UEI-1 design baseline established; UEI-2/3 bounded source implementation closure, integrated qualification pending. No installed qualification.** [Issue #45](https://github.com/datarelay-labs/datarelay-link/issues/45#issuecomment-7764789291) and [NRA coordination #302](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7764790369) supersede the 2026-11-28 Server-self-only direction. Preserve existing integrated Web work at clean checkpoint `3c720e80`, all active PRs and pending Next Action; no parallel product implementation branch. [UEI design](CONTROL_PLANE_ARCHITECTURE.md#unified-execution-identity-uei-target) and [document reconciliation](UEI_DOCUMENT_RECONCILIATION.md) govern the pre-implementation gate.

| Work package | Outcome / gate | Status |
|---|---|---|
| UEI-1 | Selected existing privileged owner + account-scoped native launcher, Linux containment/watchdog evidence; pre-implementation target docs synchronized, actual generated/runtime interfaces follow implementation | DESIGN_BASELINE_READY |
| UEI-2 | Common account/grant, protected Agent approval, signed File/Process and bounded Native Command dispatch via existing JobSupervisor verified on isolated Linux fixtures; renewable Async Job, Server-self lifecycle, public surfaces and cutover integrated in source. Exact-candidate qualification pending | SOURCE_IMPLEMENTED |
| UEI-3 | Bounded native Command containment, signed short renewal, pre-exec lease deadline, process-local durability fencing and Linux owner watchdog/dependency integrated in source; actual signed transport-loss/reconnect fixture passed; watchdog-bound renewable native long-job primitive verified; signed renewable attempt verified; Async Job start/poll/input/stop integrated and signed fixture verified; installed qualification, independent bounded output spool fixture verified; native stdin lease boundary and durable receipt/retirement recovery fixture verified; Server-self common supervisor adapter and Rust/control owner watchdog verified through actual isolated native HTTP MCP and systemd; protected Server approval generation transaction and canonical native unit/runtime-directory source integrated; actual isolated crash/restart and withdrawal verified; shared local operator setup and public Rule CLI/Wizard/Bundle source connected and targeted regression verified; retained compatibility floor and reviewed quiescent withdrawal recovery (full DR and automatic rollback fixture verified); installed-updater pre-bootstrap floor v2 checks and verified Native owner global legacy admission cutover implemented and targeted fixtures passed; unknown execution history and interrupted restore fail closed with retained evidence and operator recovery; software rollback cannot replace approval generation. Installed candidate/full surface qualification pending | SOURCE_IMPLEMENTED |
| UEI-4 | One integrated audit/freeze, exact-HEAD CI, native OS/VM qualification, existing full real/user E2E, performance and final doc/surface parity | PENDING |

Link is not IAM/PAM/PEDM. Configure one existing default OS account per host, optional alternatives only when needed. Preserve existing AI Identity, AI Access, OAuth, CLI, Wizard, OS environment and permissions. Do not change Agent service account, prepend sudo, modify HOME alone, repair ownership after execution, create duplicate runtime/policy, or grant implicit root/SYSTEM. No production, account-permission change or release authorization. No feature implementation before UEI-1 document gate; no source-only claim of installed support.

### Owner-approved execution sequence — 2026-12-17

Close the admitted source inventory, then progress in four large work
packages. Do not add speculative runtime, IAM, or automatic disaster-recovery
scope. WP1 closes the bounded supported UEI source implementation (not installed
acceptance); WP2 reconciles existing integration lanes/PRs, audits source,
builds one canonical development candidate and runs exact-candidate CI and
functional/security checks; WP3 measures and tunes against the existing
30/100-Agent, MCP latency and Egress CPU thresholds; WP4 qualifies native
install/upgrade/rollback/restore, public surfaces, four MCP clients and
the required long-running/two same-HEAD Full Real E2E gates.
Mandatory failures found during WP2–4 remain required fixes, not invitations
to expand feature scope. Release and production changes are not authorized.

Recovery policy: a restore never brings execution authority back that cannot be
verified. When the current history is missing or unreadable, or an interrupted
UEI journal remains, a plain restore fails closed with RECOVERY_REQUIRED and
`system restore FILE withdraw-execution` is the way out: it waits until no
earlier AI command can still run and restores with every approval, credential
and AI rule withdrawn. Backups, journal and the earlier state are preserved. No
automatic reconstruction or replay of unknown execution authority. (The audit of
2026-12-25 found that a lost database could not be restored at all.)

## Current owner decision — integrated Native Runtime Architecture (NRA-0–6; expanded 2026-12-14 KST)

**Status: ACTIVE — owner-approved Rust implementation scope CLOSED at final source audit (2026-12-14); integrated development package, performance, platform and installed acceptance remain open. NOT installed-qualified or released.** Canonical tracker [#302 / original NRA-0–6](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7672280146), [ACTIVE Work Packet](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7672563312), existing draft PR #349. Preserve independent #347/#339/#342/#331/#332/#328/#329 work and frozen candidates. No competing implementation lane.

**Verified first-batch checkpoint:** development package `c1414072dbe1afc73020c6787142e511454d540e`, native source `b4ddff2d`, native CI [49180188173](https://github.com/datarelay-labs/datarelay-link/actions/runs/49180188173) Linux x86_64/ARM64 and macOS ARM64 successful; GLIBC 2.28 ABI 8/8; package/provenance/SHA256/SBOM verification passed. Native Egress relay, accept registry and bounded HTTP framing/body I/O; existing Rust MCP HTTP/OAuth plus bounded private control exchange; POSIX process/pipe/pidfd/input lifecycle; Python FRP Supervisor and job condition improvements are implemented in the candidate. Preserve these implementations and evidence. Egress worker remains opt-in, not the installed default. First-batch implementation/package completion is not completion of the expanded inventory, performance or product qualification.

### Final owner-approved Rust source scope closure (2026-12-14 KST)

The owner selected the final disposition before the remaining qualification:
complete all implementation omissions within the existing selected Rust scope,
then close the porting inventory rather than reopening migrations during
performance tuning. The final source re-audit is recorded in
[`NRA_FINAL_RUST_SOURCE_AUDIT_20261214.md`](NRA_FINAL_RUST_SOURCE_AUDIT_20261214.md).
The only additional implementation omission identified in this review was the
Agent process listing still using unbounded Python capture; `b88bc6de` integrates
the existing Rust bounded child I/O and shares the 200-line result contract with
the Server-self worker. Native Egress, MCP, Management/Agent transport, FRP
Access transport and selected File/Process execution are source-complete at
their approved hybrid boundaries. No new crate or duplicate authority.

**Final retention decisions for this development cycle:** keep Python
Port Allocator control logic, SQLite transaction/schema authority (SQLite
native C), Claim/Completion state and policy, nonce management, CLI/configuration,
audit and existing native crypto backend. Keep official Go FRP; keep the
existing TLS Installation Grant Relay and Windows PowerShell/C# Job Object
executor, installer/recovery and account-sensitive compatibility paths.
NRA-5A and NRA-4B are CLOSED/RETAIN, not deferred Rust implementation backlog.
The Egress Worker implementation is complete but remains explicit opt-in;
existing FFI default and approved rollback/unsupported-platform compatibility
remain until the separate qualification/activation decision. Do not interpret
the hybrid transport as a complete Rust rewrite of the TLS/HTTP parser or
Python policy. No new porting target without a new explicit scope decision.

Continue the integrated correctness, development bundle/provenance, measured
performance and installed acceptance work. A test-discovered defect in an
admitted path remains a required fix, not a new migration project.
The 500/550ms MCP latency gates and -30% Egress Worker CPU target remained
unchanged at that time; since 2026-12-25 the MCP gate of 2.4 is the
[acceptance contract](performance/MCP_ACCEPTANCE.md) and 550 ms is the
long-term objective. No final performance, installed acceptance or release PASS is
claimed by source scope closure.

### Owner sequencing refresh — four large work packages (2026-12-14 KST)

1. **Remaining structural implementation:** complete admitted Rust integrations and known source-level correctness/lifecycle defects, request-owned DB handling and shared bounded spool maintenance, result-state CAS, and nonsecret load diagnostic instrumentation. Keep Python authority, full live DB validation and durable nonce semantics; no speculative capacity change, whole-product rewrite or new policy store. Add regression code but defer running it until the implementation inventory is closed; perform syntax/compile/static checks only during this owner-requested batch.
2. **Integrated build and correctness campaign:** audit the complete implementation, reuse unchanged verified native artifacts, regenerate development package/SHA/SBOM, then run affected/full functional, security, protocol and compatibility checks once. Fix actual failures without weakening gates.
3. **Performance campaign and measured tuning:** actual Allocator TLS 30/100-Agent and real-policy mixed load, 25s held claims, Egress CPU/throughput/RSS and bottleneck attribution; preserve latency and CPU thresholds. Tune only from measured findings and requalify affected checks.
4. **Installed acceptance:** exact frozen candidate on authorized native hosts, install/upgrade/rollback, actual client interop, overload/reconnect and 3600s/planned 24h soak, surface reconciliation and two same-HEAD Full Real E2E passes. Release remains separately authorized.

The owner explicitly requests completing the implementation batch before tests and tuning. Prior package `15a23bed`, 200 passed checks/1 skip and the three-target asset CI remain historical exact-candidate evidence. Prior load returned 82 payloads but failed durable completion assertion and missed the 550ms ceiling; spool CAS fix `96d8592d` has five focused passes. No new performance PASS or package qualification is implied by source edits.

### Completeness re-audit implementation closure (2026-12-14 KST)

The read-only re-audit at a52dde3e identified missing native path observability
and a missing explicit shared Claim work bound. Implement both before tuning.
The new Egress Worker private readiness contract is DRNE4 READY and its
telemetry reports actual queued payload bytes (not RSS, allocator capacity,
or kernel buffers), peak pending payload, and active relay tasks. The broker
also reports effective mode, active/peak admitted sessions and actual native
accept/connect/ClientHello/HTTP operation counts. Non-native selection and
account-alias compatibility remain explicit. No new public health endpoint,
sensitive log values or telemetry-dependent authorization/forwarding.
Native Claim admission and continuation use one claim-specific bound;
a full gate returns SERVER_BUSY before DB/nonce mutation, with the original
global connection limit and bounded TLS/parser ingress retained. A native
two-slot TLS fixture verifies Completion, signed Heartbeat and Health while
initial Claim work and resumed Claim work are held, verifies unused refused
nonces and exact signed responses. This is application-work isolation, not
guaranteed transport admission during arbitrary unauthenticated ingress
saturation. Retain explicit legacy compatibility and delayed Egress Worker
default activation pending installed qualification and owner scope.
Old package a52dde3e cannot be used with the new Worker readiness contract:
rebuild canonical native assets and derived development package together.

### Reconciled Claude/ChatGPT audit and additional implementation scope

The Claude audit of 2026-12-13 examined `17645af6afd228a014ad19914b2af47bd0d645af` (#339), supplementary `c1e5864bba7e88c824310df19194b54502634f91` (#347). Original read-only report SHA256 `5e33ef67ffb4a68d44b62ffe75f51167f4daa990b3b1ce4843ce7e66be7a55cb`, verified against the actual report on dev-drlink on 2026-12-14. The report's AF_UNIX relay and SQLite measurements are historical, not installed TCP/TLS qualification. It explicitly did not deeply analyze Inbound Access Plugin or Port Allocator; #332 already provided the MCP Rust front end. The supplemental ChatGPT source audit at `c1414072` identifies the remaining runtime paths below. Preserve the shared conclusion: native data-plane transport and bounded execution helpers, not a wholesale rewrite or duplicate Python authority.

| ID | Priority | Current disposition / implementation and acceptance contract |
|---|---|---|
| NRA-0 | P0 | SOURCE INTEGRATED: added fixed-cardinality selection/usage and fallback-reason counters for file/framing/listener/deadline, actual selected-account file-worker path, bounded service-log snapshots, Egress effective mode, broker and Worker active sessions and actual pending payload/high-water bytes via private DRNM v1 metrics channel. No new public endpoint or payload logging. Exact-source assets and installed resource/traffic qualification remain. |
| NRA-1 | P0 | First-batch async Egress worker, native accept and HTTP body I/O wired; **NRA-1A source integrated**. Preserve HTTP/CONNECT/Fixed TCP semantics and explicit legacy rollback. |
| NRA-1A | P0 | SOURCE INTEGRATED (2026-12-14; focused tests, not installed/qualified). Native Egress connection setup: replace Python per-candidate Happy Eyeballs threads/10ms polling with bounded async validated-IP dial, loser closure, timeout/cancellation and exact connected peer binding. Move bounded CONNECT ClientHello framing/parsing and avoidable buffer copies into the existing native runtime where appropriate; canonical hostname/SNI binding, DNS/SSRF, policy/revision/revocation and audit remain Python-owned. No DNS re-resolution, extra public listener, TLS termination or policy bypass. Integrate both HTTP and Fixed TCP setup; test address family racing, caps, failure, cancellation, malformed/fragmented ClientHello and fail-closed semantics. |
| NRA-2 | P0 | Reuse #331/#332 Native MCP and I2 control transport, no second MCP HTTP/OAuth implementation. Four-client and actual parity/rollback/recovery qualification remain open. **NRA-2A/2B source integrated at the TLS-preserving hybrid boundary; qualification OPEN**. |
| NRA-2A | P0 | SOURCE INTEGRATED (2026-12-14): Linux native accept, bounded ingress and continuation pools, native Held Claim for both close/keep-alive request forms and native exact decrypted frame read/write. A held response explicitly closes; ordinary short HTTPS requests may keep alive. Retain one existing TLS/HTTP parser and Python signed authority; no second TLS implementation. Native Management Server transport: inspect and reuse current authenticated management endpoints in `server/frp-port-allocator.py` and bounded listener; async ingress, bounded framing/dispatch and event-driven Held Claim wait, claim-specific work gate shared by new and resumed claims, reserving four non-claim application slots in the existing 32-slot limit (scaled for small fixtures); preclassification TLS ingress remains shared and bounded, not an arbitrary flood guarantee; single authoritative Python handler for identity, signed request/response MAC, nonce/replay, policy and durable job/state/audit. Preserve actual Direct/single-443 paths, TLS roles, CA/SNI, timeouts, existing endpoint/body/error contracts, cancellation/recovery and old supported Agent compatibility. No new public port, route, credential or state authority. Test saturated claims with completions, disconnect, exact one execution, replay, revoke and trust negatives. |
| NRA-2B | P0 | SOURCE INTEGRATED (2026-12-14, hybrid TLS-preserving transport): actual AI Agent and Lifecycle worker scopes, native bounded decrypted framing, one reusable HTTPS connection/context for unchanged pinned CA/identity/proxy, short idle retirement; fresh context for platform default/lab trust, compatibility for non-native platforms and one-shot CLI. Existing stdlib TLS/CONNECT/HTTP parser remains authoritative; no full Rust TLS rewrite. Native Agent communication transport: replace repeated urllib opener/TLS-context creation and avoidable connection churn in `lib/drlink_mgmt_sync.py` and Agent loop with bounded reusable native transport and event-based receive/wait. Reuse supported platform trust and customer proxy selection, explicit Direct no-ambient-proxy behavior, request signatures and response MAC, fresh auth, nonce and attempt ownership. No automatic mutation replay, direct upstream/download fallback, TLS bypass, credential exposure or OS-wide proxy change. Connection reuse is allowed only under identical trust/proxy/identity context; invalidate on changes. Preserve rollback and supported native platforms; test signed Claim/Completion/heartbeat, reconnect, CA/proxy changes and fault/negative cases. |
| NRA-3 | P1 | Python FRP Supervisor and POSIX job notification improvements implemented; retain official Go FRP, fresh heartbeat, durable recovery and no blanket supervisor rewrite. **NRA-3A source integrated; qualification OPEN**. |
| NRA-3A | P1 | SOURCE INTEGRATED (2026-12-14): existing loopback AccessServer selects native accept, reusable bounded ingress, exact native request/response frame transfer. Existing HTTP/JSON parser, DB readers, full integrity/revision and policy/audit authority retained. Native FRP Access Plugin transport: bounded HTTP reception, concurrency and request transfer for existing FRP callbacks (including NewUserConn) in `server/frp-access-plugin.py`; reuse current transport/security boundaries and one authoritative Remote Access policy decision. Preserve BLACKLIST/WHITELIST semantics, exact allowed/denied result and audit correlation, configured endpoints, FRP callback protocol and failure behavior. No FRP fork, additional public port or native policy copy. Test real callback shape, saturation, timeout, malformed data and current policy changes. |
| NRA-4 | P1 | Existing POSIX native process I/O and durable JobSupervisor integrated; retain Windows Job Object, account selection, process tree and metadata authority. **NRA-4A selected Full Control/Agent source integrated; qualification OPEN**. |
| NRA-4A | P1 | SOURCE INTEGRATED (2026-12-14): shared native descriptor file operations on Agent and approved Server-self Full Control account child; native one-shot mode in the existing MCP binary, direct bounded ps for process query. Retain the separate restricted Server-local policy worker and account-sensitive rule aliases for explicit compatibility; no blanket executor rewrite. Native File/Process Worker: replace repeated Python interpreter startup for approved bounded file/read/write/list and process query helpers in `lib/drlink_mcp_full_control.py` / existing Executor. Reuse existing child/stream runtime, approved OS identity and scoped file path checks. Preserve exact operation/error taxonomy, symlink/traversal protections, byte/page quotas, audit, cancellation, timeout, cleanup and no privilege expansion; no parallel policy engine, persistent privileged shell or full executor rewrite. Integrate existing Server/Agent paths where applicable; verify allowed/denied/missing paths, process identity, bounds and OS permissions. |
| NRA-5 | P2 | SOURCE STRUCTURAL CHECKPOINT (2026-12-14): AI Claim/Completion share a single request-owned nonce snapshot inside the existing registry lock; ordinary unexpired admission reads and persists once. Existing expiry, cap, replay horizon and durable JSON schema remain. Startup expiry skips a busy registry lock and defers to authenticated traffic; missing response MAC is rejected before AI mutation, restoring the existing signed-response contract. Python SQLite, DNS validation, policy, nonce and audit remain authoritative. Remaining transaction/scheduling/DB contention tuning follows measured qualification. No database replacement, parallel state store or durability relaxation. |
| NRA-5A | Final retain | CLOSED / RETAIN — existing management TLS Installation Grant Relay for this development cycle. Existing CONNECT, CA/SNI verification, HTTP Upgrade, grant/session/revocation checks and idle/byte handling operate on the actual TLS objects; raw socket handoff is not equivalent. No open migration task in this cycle. Existing Direct/Single-443 and enrollment/Agent/repository contracts remain in NRA-6 qualification; no new proxy, public port, fallback or trust change. |
| NRA-4B | Final retain | CLOSED / RETAIN — existing Windows PowerShell/C# executor and Job Object (KILL_ON_JOB_CLOSE), bounded capture, signed claim/completion and existing unsupported asynchronous-operation contract. No measured Windows startup/working-set/handle evidence justifies full rewrite in this batch. Actual Windows qualification remains required; no open migration task in this cycle. No installer/recovery port or Windows feature change. |
| NRA-6 | Mandatory | After additional implementation inventory closure and conditional dispositions, cross-component audit/fix, rebuild canonical native assets/package once, freeze exact candidate, then one integrated functional/security/performance/compatibility campaign, bug fixes and tuning, actual native OS install/update/rollback, 3600s and planned 24h stability, real-policy mixed load, overload/FD/handle/reconnect and actual four MCP clients. Retain mandatory two complete same-HEAD Full Real E2E PASS release gate. No synthetic/historical substitute. |

**Owner sequencing:** additional five areas (NRA-1A, NRA-2A, NRA-2B, NRA-4A, NRA-3A) form one source implementation batch in the existing NRA worktree. Resolve shared interface and conditional scope early. Compile and run minimum affected deterministic interface/security regression tests and incremental source commits during implementation; no repetitive performance benchmarks, complete regression/soak, package regeneration or manual full CI before the integrated source freeze. Existing in-flight CI may finish; triage genuine findings without duplicate dispatch. Completed first-batch evidence stays scoped to its exact SHA. Do not treat latency or CPU as a gate to begin the next port; after all selected paths are wired, audit, regenerate assets/provenance/package, run consolidated tests and tune verified defects. Independent owner-selected E2E lanes remain independent.

**Architecture boundary:** Python retains CLI/configuration, identity/authentication, policy/AI Access, durable jobs, nonces, SQLite and audit as sole authority. Rust owns selected asynchronous Egress, MCP, Management/Agent and FRP Access transport and bounded file/process execution runtime. Existing authorized OS account selection, TLS/CA/signature/MAC, versioned authenticated local IPC, exact peer/revision binding, fail-closed, no replay and rollback remain unchanged. Official FRP is Go; Shell/PowerShell install/recovery and existing Windows Job Objects remain. No external infrastructure or redundant runtime/policy implementation.

**Measurement context:** at first-batch `c1414072`, signed isolated 30/100-Agent fixtures each completed 82/82 reads; 30-call p95 2.162–2.582s / 5.202–6.086s, queue p95 143.65 / 1534.5ms. Test Identity Store and 1s Held Claim are not the production allocator. This supports prioritizing management/Agent runtime but does not prove a specific causal bottleneck. Connected TCP 32×8MiB×3 per mode: Python/FFI/worker CPU 6.2766/3.7704/3.5633 s/GiB; worker 43.2% below Python and 5.5% below FFI, not the 30% FFI target. Isolated data-plane measurements, not actual-policy full-path gains. Preserve original #302 p95 500ms preferred, 550ms ceiling and conditional 600ms only under prior owner conditions; no threshold relaxation. Prior Claude AF_UNIX and SQLite tail evidence and #304 soak/#331 parity remain historical evidence, not qualification of the expanded candidate. No schedule commitment from the original 11–13 week estimate.

**Performance fixture correction:** Managed MCP benchmarking now defaults to the actual isolated Allocator HTTPS path with pinned fixture CA, production registry/durable nonce/MAC verification, native accept and deferred claims. Preserve the prior in-memory HTTP fixture via `--management-path legacy_http`; compare only like-for-like scope and never equate these disposable tests with installed mixed-load qualification.

**한국어 실행 원칙 (2026-12-14):** 기존 1차 Rust 구현·패키징 결과는 해당 HEAD의 증거로 보존한다. 추가 전환 대상 5개(Egress 연결 설정, Management API, Agent 통신, File/Process Worker, FRP Access Transport)를 기존 NRA 작업에 통합하여 먼저 모두 구현한다. Grant Relay와 Windows 전체 재작성은 조건부 검토이며 보안/권한/TLS 변경은 승인된 범위를 넘지 않는다. 구현 중 필수 컴파일·집중 계약/보안 검증만 수행한다. 통합 감사·패키징 이후 전체 기능·성능 테스트와 튜닝, 실제 플랫폼 및 장시간 E2E를 일괄 수행한다. 기존 Python 단일 권위와 Go FRP, 보안 및 동일 HEAD 2회 Full Real E2E 조건은 유지한다.

## 1. Roadmap principle

Finish foundations that would be expensive to replace after stable release. Defer features that can be added later without changing those foundations.

Foundation to finish before v2.4.0 stable:

```text
SQLite authority
immutable Managed Host / Agent identity
Network Objects / Groups
Service Objects / Groups
Permission Objects / Groups
Managed Host address inventory
Agent-owned Remote Services
BLACKLIST / WHITELIST Remote Access policy
deny-by-default WHITELIST Internet Access policy
AI Identity + deny-by-default WHITELIST AI Access / MCP Bridge
revisions / audit
runtime generation
backup / migration
canonical CLI nouns
ConfigurationBundle + shared Change Plan
canonical CLI and ConfigurationBundle workflows; retained Native MCP behavior is separately scoped
bounded Zero-Touch issuance (max 10/request and active unused)
short-only Zero-Touch launcher (ZT-P0-CONTRACT-20261026, owner revision 2026-11-24)
```

Can remain later work:

```text
Web UI
central SaaS management
external DB / HA
large-fleet orchestration
SIEM/reporting
broad vendor destination catalogs
```

### P0 — fixed short Zero-Touch entry (implemented in PR #370; native qualification of the final candidate open)

1. Replace customer-facing commands with the fixed eight-character root-path entry templates in `ZERO_TOUCH_REGRESSION_CONTROL.md`; same form for public/private HTTPS, no prerequisite or extra fields.
2. Implement locator lifecycle, platform selection, multi-stage downloads and idempotent retry. Keep configuration and all later-stage verification outside the customer command.
3. Establish automatic first-claim enrollment and preserve downstream authentication, artifact integrity and signed service destinations. The initial unauthenticated execution risk is recorded, not a passed security gate.
4. Regenerate artifacts, update structural tests, validate native Linux/macOS/Windows, exact-HEAD CI and real external enrollment/service E2E before qualification.

### P0 — mandatory Server-mediated Agent installation and optional customer proxy (implemented in PR #370, native matrix open; owner decision 2026-12-12)

Two features only; reuse the existing Internet Access / Controlled Egress engine and Agent lifecycle. No new forward/reverse proxy engine, package catalog, dependency resolver, package verification engine, mirror, cache, or new public listener/port. Preserve the normal agentless Internet Access contract and existing FRP engine. Direct and Enterprise single-443 are both in scope, using their configured existing endpoints (Direct normally control 443 / management 6099; single-443 443). No forced mode switch.

**Mandatory in both Direct and Enterprise single-443:** every Agent product-related network download uses its configured DRLink Server, irrespective of general Internet reachability or customer proxy selection. There is no direct-upstream mode, opt-out, or fallback. Customer CONNECT proxy is an independent optional first hop to DRLink only. Reuse the configured management HTTPS endpoint for installation egress; Direct retains configured management/control ports (normally 6099/443), Enterprise uses 443. Do not introduce an extra public Egress port. Use one configured customer-facing FQDN for entry, management, artifacts and control where single-host deployment is required; detect and report inconsistent endpoint authorities rather than silently switching mode, host or trust.

**Implementation gap at the time of design (PR #344, inspected 2026-12-12 at `7db0fc9e`; closed by the later commits of that PR, which PR #370 contains):** Server-local Agent/FRP artifacts and enrolled product update already exist. The signed Agent grant API and shell helper exist but the dependency installer does not call the helper; pre-enrollment authorization without Python is missing. The current grant returns the existing HTTP Egress listener and creates observed-source-IP Internet Access rules; these are not a qualified same-management-endpoint transport or per-session authorization across shared NAT. The API accepts repository endpoints from the caller, and currently requires WHITELIST mode. Resolve these gaps in the existing IE-1/IE-2 work, not by enabling ordinary Internet Access or exposing another port. No runtime or E2E completion is inferred from this design.

| WBS | Minimum deliverable | Status |
|---|---|---|
| IE-1 | Complete Bootstrap/Enrollment grant before Python or Agent identity exists, and signed Agent grant for update/repair. Bind actual download sessions to grant identity, not NAT IP; server-authorized exact repository FQDN/port scope, expiry, cancellation, completion and revocation including live session closure. Reuse Egress checks/datapath without changing ordinary user Internet Access policy or requiring it to be enabled. | Implemented (`lib/drlink_install_grant.py`, `lib/drlink_install_transport.py`); native matrix open |
| IE-2 | Make Server-mediated downloads mandatory in both modes: connect existing apt/dnf/yum and installer helpers to authenticated management HTTPS transport; keep Server-local verified Agent/FRP artifacts, update/repair/reinstall and engine update on the same authority; reject external URL overrides/redirects on normal Agent paths. Scope proxy to installer processes, including no_proxy and package-manager config precedence. Native OS dependency resolution and signature checks unchanged. | Implemented; native matrix open |
| AP-1 | Optional per-Agent customer HTTP CONNECT proxy (including Basic authentication); existing Zero-Touch wizard adds optional proxy URL, initial download uses it, installer persists only local Agent settings; existing direct command unchanged. | Implemented; the login step of an authenticating proxy and the Windows Agent followed on 2026-12-24 (`lib/frp_zero_touch.py`, `windows/lib/FrpCustomerProxy.ps1`) |
| AP-2 | Use that setting for management, installer/update and FRP control (existing `transport.proxyURL`); add Agent-only `set proxy <URL>`, `show proxy`, `unset proxy`; preserve identity, services, port allocations and proxy setting across restart, synchronize and update. | Implemented on Linux and macOS (`lib/drlink_agent_proxy.py`) and Windows (`windows/lib/FrpCustomerProxy.ps1`) |
| IE/AP-TEST | Native supported OS matrix, both modes, missing dependencies, no proxy/customer CONNECT/Basic proxy, install/update/repair/reboot, deny and shared NAT isolation, no direct upstream attempts, no new public port, real SSH/RDP/HTTP/HTTPS as applicable. | Planned / existing partial evidence is not full acceptance |

First implementation action: prove a minimal authenticated transport from the pre-dependency Bootstrap to the existing Egress engine over configured management HTTPS (443 or configured management port). When a customer proxy is present, it connects only to the DRLink endpoint, not arbitrary repositories. An installation-scoped loopback adapter or existing HTTPS/WSS ingress adaptation may be used only as a thin transport to the same Egress engine if required; no second policy engine or reverse file relay. Validate initial downloader/runtime availability, HTTPS CONNECT chaining, FRP TCP/WSS proxy compatibility, TLS trust, and endpoint routing before selecting the smallest viable adapter. Do not assume plain HTTP proxy chaining works or that current agentless source-IP rules authenticate enrollment. Do not open a new public port or weaken existing trust to make a test pass.

Acceptance additions: Both modes must pass with direct upstream access blocked and only configured DRLink endpoints allowed (plus pre-existing customer DNS/time infrastructure as needed). Verify no additional Egress listener exposure, no external DNS lookup by the installer for upstream downloads where proxy-side resolution applies, no direct upstream attempt even on failure, no OS-wide proxy/repository edits, and no residual grant. Exercise missing dependencies on native supported apt/dnf/yum hosts, manual/Zero-Touch, partial repair/reinstall, product and engine update, normal Internet-connected host still using Server, same-NAT unrelated host deny, expired/revoked grant and active-session closure, server unavailable/invalid TLS/digest/redirect, actual remote service traffic. macOS retains documented preinstalled prerequisites; do not silently install Xcode/Homebrew. Windows retains native prerequisites and hash-before-execute. AL2 compatibility only. Existing exact-HEAD and real-host qualification rules remain; no previous result is reclassified.

Execution order: queue after admitted active work without repinning or taking over existing candidates; do not claim implementation or qualification from this roadmap. Canonical product decision: [Product Master](PRODUCT_MASTER.md); protocol and security: [Controlled Egress](CONTROLLED_EGRESS.md), [Deployment Modes](DEPLOYMENT_MODES.md), [Security](SECURITY.md); CLI: [CLI Reference](CLI_REFERENCE.md); acceptance: [Full User E2E](FULL_USER_E2E_SCENARIOS.md).

### P0 — Upgrade reliability and backward compatibility (OPEN, Issue #328)

Preserve existing enrolled identities, service references, reservations, CA
trust, and CLI compatibility; do not replace the product or silently weaken
trust. The incident-remediation workstream is coordinated in Issue #328.

- UR-01/02: reproduce field failures and unify endpoint role/trust checks.
- UR-03/04/05: reuse transactional snapshots and authoritative signed Server
  references; add durable recovery, idempotent versioned migrations, and
  observed/desired state convergence without guessing ambiguous bindings.
- UR-06/07: Windows update/run-state failure taxonomy, execution preflight,
  actionable diagnostics and verified recovery; never change Defender policy.
- UR-08: isolated Windows native Rust supervisor PoC after the contracts stabilize.
- UR-09/10: persistent current 2.4-line native update cohorts (v2.3.0 upgrade retired by owner 2026-11-30) and exact-artifact
  acceptance receipts integrated with the existing release gates. CI success
  alone does not qualify a release.
- UR-11: MCP file operations distinguish authorized absence from denied access;
  preserve authorization, OS account boundaries, path checks, and audit.

## 2. Phase DL-0 — proven relay foundation

**Status:** Existing foundation; preserve while redesigning control plane.

Includes:

```text
official fatedier/frp
Zero-Touch / Manual Enrollment
immutable Managed Host / Agent identity
multi-service relay
public-port reservation
Linux/macOS/Windows Agents
lifecycle/update/diagnostics/support bundle
```

Do not fork FRP.

**State of the phases (2026-12-24, candidate PR #370, not merged):**

| Phase | State |
| --- | --- |
| DL-0 to DL-10, DL-12A | Implemented in the candidate and covered by the automated regression |
| DL-11, DL-12 | In use; the complete CI run waits for the `structure-lint` baseline decision |
| DL-13 to DL-15 | Open: two complete multi-host Real E2E runs, qualification of one exact HEAD, publication |

What was run on which HEAD, and what was not run, is recorded in [#230](https://github.com/datarelay-labs/datarelay-link/issues/230).

## 3. Phase DL-1 — control-plane architecture closure

**Status:** Complete. The architecture is implemented; its documents are kept with the code.

Required:

```text
CONTROL_PLANE_ARCHITECTURE.md
Product Master alignment
CLI IA alignment
Security alignment
Version/release governance alignment
MCP inclusion decision aligned
```

No stable tag during this phase.

## 4. Phase DL-2 — SQLite control-plane implementation

**Status:** Implemented. SQLite is the control-plane authority.

Implement:

```text
/var/lib/drlink/drlink.db
schema_migrations
system_meta
config_revisions
revision_snapshots
audit_events
runtime_generations
```

Required properties:

```text
foreign keys
WAL
synchronous durability
busy timeout
trusted_schema off
transactional mutation
optimistic concurrency
integrity checks
unsupported-schema fail closed
```

## 5. Phase DL-3 — Object and endpoint model

Implement:

```text
objects
object_values
object_group_members
clients
managed_endpoints
endpoint_addresses
client_groups
client_group_members
client_tags
```

Acceptance:

```text
typed Network/Service/Permission Objects and flat Groups
no Source/Destination object duplication
context-valid static Network Objects
reject unsupported nested Groups
context validation
Managed Host lifecycle ownership
no silent identity rebinding
Managed Host local address inventory
reference-protected deletion
```

## 6. Phase DL-4 — Remote Service / Service Object model

Internal storage may retain compatibility table names such as `published_services` and `service_presets`, but they do not define the public model.

Acceptance:

```text
Agent Host owns Remote Service mutation
single destination + one Service Object
TCP and Fixed TCP Remote Service
UDP Remote Service rejected
Relay Host semantics for another-host destination
stable endpoint identity
policy-impact analysis on destination/Service Object changes
Service Object Wizard presets are creation conveniences, not public resources
```

## 7. Phase DL-5 — Remote Access policy

Implement the shared policy infrastructure and the Remote Access BLACKLIST / WHITELIST evaluator/compiler. Internet Access and AI Access reuse infrastructure but have stricter WHITELIST-only semantics.

Acceptance:

```text
Remote Access: No Policy / No Rules = effective ALLOW
Remote Access: BLACKLIST match DENY / no match ALLOW
Remote Access: WHITELIST match ALLOW / no match DENY
rule enable/disable
no rule ordering
no per-rule ALLOW/DENY action
Policy Reset semantics
Enforcement disable/enable
impact analysis
flow test/explain
Remote Service + reachability intersection
```

Only canonical Remote Access policy is public; no alternate legacy policy path.

## 8. Phase DL-6 — Internet Access policy

Replace legacy Internet Profile authoritative policy with Network/Service Objects plus a WHITELIST-only, deny-by-default Internet Access policy model.

Preserve/harden protocol boundary:

```text
HTTP forward proxy
HTTPS CONNECT
server-side DNS
SSRF/special-address protection
DNS rebinding resistance
CONNECT/SNI binding
controlled wildcard semantics
public Host/CIDR explicit policy
Fixed TCP through same authority
resource limits
safe audit
```

Acceptance includes curl/wget/git/apt Real E2E plus denied-traffic escape tests. Release-blocking invariants are: No Policy = DENY, disabled enforcement = DENY ALL, BLACKLIST rejected/fails closed, and only an enabled matching WHITELIST Rule may allow Internet traffic.

## 9. Phase DL-7 — revision/audit/runtime compiler

Implement one mutation pipeline:

```text
validate
→ impact
→ confirm
→ transaction
→ revision/audit
→ compile
→ atomic activate
→ verify generation
```

Acceptance:

```text
system audit
system revisions
runtime revision status
compiler failure surfaced
generation mismatch fail closed where required
```

Rollback may be added only if its semantics are fully transactional and qualified.

## 10. Phase DL-8 — backup / restore / migration

Implement SQLite Online Backup/equivalent consistent snapshot.

Acceptance:

```text
backup during WAL activity
config/trust/secret recovery
restore integrity + FK checks
schema compatibility
runtime regeneration
permissions/ownership
pre-upgrade backup
migration rollback/failure safety
```

Legacy JSON is migration input only, not dual authority.

## 11. Phase DL-9 — MCP Bridge / AI Access

**Status:** Included in v2.4.0 target.

**Current release blocker:** Real ChatGPT owner/UI OAuth Authorization Code/consent, tool discovery, one policy-allowed operation, and one expected policy denial must be retained as release evidence from a plan/surface that officially supports full MCP at evidence-capture time. Machine-side MCP/OAuth conformance is required but does not clear this user-authentication gate by itself.

Implement server-side MCP Bridge plus:

```text
AI Identity backing state
AI Access Rules
Network Object / Network Group targets
Permission Object / Permission Group references
direct-file scopes / per-identity target account grants and default
AI sessions / activity
```

Targets:

```text
Network Object
Network Group
```

Minimum capabilities:

```text
exec
read_file
write_file
upload_file
download_file
```

Additional discovery:

```text
list_hosts
get_host
get_system_info
list_processes
```

Security:

```text
current official MCP spec
modern supported remote transport
authenticated HTTPS
strong AI Identity binding
per-invocation authorization
least privilege
path scopes
exec timeout/process controls
audit
no per-host MCP server requirement
```

Real interoperability is required for each client explicitly claimed supported. AI Access is release-blocking deny-by-default: authentication alone never authorizes a tool, No Policy = DENY, disabled enforcement = DENY ALL, BLACKLIST is rejected/fails closed, and only an enabled matching WHITELIST Rule may authorize a capability.

### AI Access beginner UX convergence — owner direction 2026-11-25

**Status:** Main integration completed in PR #318 (including #315); source CLI/menu/help/completion, shared MCP setup and separate AI Access Rule workflow implemented. Automated regression and exact installed-product qualification are distinct: remaining Web parity, installed upgrade/rollback and real user E2E must be verified against the exact candidate before release. No stable release qualification is claimed.

Maintain and qualify the canonical [AI Access workflow](AI_ACCESS_MCP.md) and [CLI information architecture](Data%20Relay%20Link%20CLI%20Information%20Architecture.md). Remove competing public command/menu paths, not security controls or persisted state. WBS: (1) reconcile catalog/parser/help/completion, (2) shared MCP setup/readiness wizard, (3) AI Identity onboarding and credential lifecycle, (4) separate AI Access Rule wizard and permission profiles, (5) CLI/Web parity, (6) persisted-state upgrade and failure/rollback, (7) focused regressions, surface reconciliation and real user E2E on exact candidate. Each item requires actual evidence, not document-only PASS.

### Historical Native Server execution-account convergence — owner direction 2026-11-28 (superseded by UEI 2026-12-16)

**Historical status:** accepted Server-self-only design at the time; the restriction to Server-self is superseded by P0 UEI. Retain historical milestones and evidence, not the retired scope as current policy. Canonical contract: [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract). Do not implement separate competing modes or expand into new gateway/sandbox infrastructure.

1. Rule schema, deterministic complete-grant authorization, local execution ceiling and lossless non-widening migration.
2. Guided single review: default user, multiple additional existing users, explicit root/default, direct-file scopes, account/target validation; equivalent CLI/Bundle and existing Web surface.
3. Historical 2026-11-28 scope: effective account discovery, optional run_as and cwd on native Server only; retained Agent execution. This scope restriction is superseded by UEI.
4. UID/GID/HOME/file ownership, Git and jobs; root only when expressly granted; current grant/owner checks, audit, denial diagnostics and tracked-job revocation.
5. Installer/upgrade/rollback and exact-candidate tests: ordinary natural-language development + administration, root-only, read-only, denied root/account/cwd, multi-identity, overlapping rules, new trusted host with no additional Agent setup, migration and genuine ChatGPT connection. Reuse existing U-007, U-011, A-006 and C-006 IDs; do not mark PASS from documentation or synthetic tests.

### Rust Native Universal MCP Bridge & Server — owner decision 2026-11-30

**Status: CANDIDATE IMPLEMENTED on draft PR #332 (2026-12-01); NOT accepted, released or deployed. UMCP-6 four-client actual E2E and the production cutover remain NOT_RUN.** Follow-on to [LPERF #302](https://github.com/datarelay-labs/datarelay-link/issues/302), coordinated with #328 and the existing DL-9 release gates. No new product version or release is implied. The mandatory supported-client target is exactly **ChatGPT Web, Claude Web, Claude Code, Codex**. Other clients are outside this workstream, not implicitly supported. One standard Streamable HTTP/HTTPS endpoint; no client-specific bridge, extra client-side installation or proprietary transport.

Reference the verified Rust OAuth/HTTP design and test contracts in [ISOC Universal MCP OAuth PR #15](https://github.com/isoc-labs/isoc-authenticated-web-mcp/pull/15) (runtime source 70dfaffc02ad60ff374d1d760a3bd82b3a1b9506); inspect actual source and licensing before reuse. Do not transplant ISOC site sessions or its independent identity database.

| WBS | Deliverable | Exit condition |
|---|---|---|
| UMCP-1 | Rust native server foundation (Axum/Tokio or verified equivalent); inventory existing public routes, tools, schemas, protocol revisions, errors, state ownership and packaging | Baseline contract and Python-vs-Rust parity fixtures; one public endpoint, compatible modern and negotiated classic MCP handshake, bounded async I/O |
| UMCP-2 | Standard OAuth, PKCE S256, DCR, CIMD, static registration and existing credential modes | Strict native loopback host/path matching with port-only flexibility at authorization; exact actual redirect at token exchange; public-client metadata/auth-method interoperability, HTTPS exact-match, issuer/resource binding, refresh/revoke, consent, malicious URI/SSRF/replay negatives; preserve existing approvals and credential modes |
| UMCP-3 | Existing Control Plane integration | One authority for AI Identity, AI Access, token/approval state, policy, jobs, audit and SQLite; explicit authenticated local interface (e.g. permission-restricted Unix socket), no direct duplicate DB writer or authorization bypass; per-call current permission/ownership/OS-account checks; existing Server executor and Agent/FRP paths unchanged |
| UMCP-4 | Integrate existing Rust runtime and retire redundant FFI/worker logic in MCP server | Reuse applicable bounded streaming, admission, result paging and cancellation semantics; keep Agent native helpers and unrelated egress implementation; no duplicate production MCP dispatcher |
| UMCP-5 | Performance and security regression | Same workload and hardware baseline vs Rust, CPU/RSS/p95/p99/concurrency, file/output integrity, timeouts, cleanup, denied operations and #302 resource/latency acceptance; report measured results, not assumed gains |
| UMCP-6 | Four-client actual E2E | Each named client on public trusted HTTPS: fresh OAuth, existing reconnect, discovery, allowed/denied tool, Server and Managed Host operations within grants, file/command results, refresh/revoke/relogin; test independent identities and no cross-account access; record exact version, source, evidence and limitations; synthetic tests do not substitute |
| UMCP-7 | Upgrade, rollback, and legacy retirement | Same-state upgrade from actual previous binary, preserve credentials/identity/rules/durable job records and audit/host reservations; drain or cancel transient native Server jobs safely before restart, never replay commands, public TLS/Nginx routes and non-MCP vhosts, Zero-Touch and relay operation. Verify package/install/doctor/restart/backup/rollback and exact-head CI plus applicable user gates. After parity and rollback rehearsal, remove obsolete Python public MCP HTTP server, superseded OAuth/dispatch branches, fallback selectors, duplicate CLI paths, stale tests/docs and packaging references; keep required shared Python authority, Agent helpers and supported data migrations. No silently selectable old server in final candidate; rollback via verified previous artifact and current compatible state, never restore revoked credentials. |

The Rust process owns MCP transport, protocol negotiation, OAuth HTTP handling and validation of incoming protocol/authentication messages. The boundary must preserve existing approval/credential semantics and avoid double processing or forwarding the same command twice. The existing Python Control Plane remains the sole durable authorization/state authority; define its narrow integration contract before moving OAuth logic, and remove superseded code only once no caller depends on it. A full Control Plane, Agent, CLI, TLS certificate lifecycle or FRP rewrite is not required. Keep one public endpoint and one current policy implementation. Production deployment, release and security-policy changes remain separately governed.

**Concrete retirement inventory (initial source review, not deletion authorization):** replace `server/drlink-mcp-bridge.py` and the public HTTP/JSON-RPC/worker entry points in `lib/drlink_mcp_bridge.py` with the native service; update `server/drlink-mcp-bridge.service` and installer/project-file manifests rather than leave a parallel public server. Reconcile the old Server-side `DRLINK_MCP_WORKERS`, `DRLINK_MCP_RUNTIME` and native-library fallback selectors, FFI call sites in `lib/drlink_mcp_runtime.py`, and `tools/operator-native-mcp-*` rollout helpers against actual callers; remove only those rendered obsolete by the new Server, not shared Agent/egress paths. Retain `lib/drlink_control_plane.py` as the shared authority, `lib/drlink_mcp_full_control.py` and `lib/drlink_mcp_server_executor.py` execution contracts, and `lib/drlink_mcp_tls.py` certificate lifecycle unless a later verified replacement exists. Map every current MCP/OAuth/dispatch test to equivalent Rust or boundary regression coverage before retiring Python-server-only tests; add negative checks for old public service/entry-point imports, retired selectors, duplicate routes, stale package payloads and policy/identity drift. Check the final built and installed artifact, not source alone. Do not mistake Python test harnesses, historic release artifacts, required state migrations, or Agent-only helpers for obsolete public Server code. **Candidate status (2026-12-01):** on draft PR #332 the Python public server entry point, worker/runtime selectors and public transport are removed and guarded by `tests/test-umcp-python-server-retired.py`; the Agent/egress native libraries and their selectors are retained as out of scope.

Documentation and code closure: reconcile all active product/operator/CLI/architecture/security/release/install/upgrade docs, examples, generated contracts and public guides with this decision; remove obsolete support claims and executable legacy paths, not evidence or necessary migration semantics. Historical performance results remain historical. Check references, imports, service manifests, installer and dist artifacts for retired symbols; tests must fail on accidental reintroduction. Preserve mandatory existing release gates and distinguish current implementation from target until exact-candidate evidence exists.

## 12. Phase DL-10 — canonical CLI implementation

Implement guided root:

```text
Managed Hosts
Network Objects
Service Objects
Remote Access
Internet Access
AI Access
System
Help
Exit
```

Direct roots:

```text
show
set
unset
test
system
menu
help
exit
```

Reject retired public resource names; do not retain compatibility aliases:

```text
service-profile
internet-profile
legacy ACL naming
ambiguous generic group
```

Protect impact confirmation, stale edit detection, contextual Tab completion, REPL/shell hints, and backend isolation.

## 13. Phase DL-11 — release governance

Verify consistent feature presence and independent release qualification across:

```text
release manifest schema
manifest generator
version identity validation
release governance scripts
version consistency checks
tests
release manifest content
```

Final candidate truth:

```text
features.mcp_included=true
```

only when the candidate bytes actually contain MCP Bridge and AI Access. Qualification is a separate release gate, not a feature-presence flag.

Keep exact-SHA pretag provenance, immutable tags, source/dist parity, checksums, and historical tag immutability.

## 14. Phase DL-12 — full automated closure

Required:

```text
static validation
DB/migration tests
Object tests
policy evaluator/compiler tests
shadow/impact tests
CLI/PTy tests
Internet security tests
MCP auth/capability/path tests
backup/restore tests
release governance tests
full local suite
CI
source/dist parity
secret/public metadata scan
```

No stale test is allowed to redefine the approved architecture.

## 14.1 Phase DL-12A — ConfigurationBundle and bounded Zero-Touch

**Status:** Required before v2.4.0 stable.

Implement one shared Change Plan path for direct CLI and declarative ConfigurationBundle input.

Generic external tools may help users formulate valid CLI or Bundle input; this is not a separate product adviser or export workflow. Retained Native MCP behavior remains separately scoped.

Required closure:

```text
file + stdin ConfigurationBundle
validate / embedded policy tests / diff
idempotent present + explicit absent semantics
one atomic transaction
revision conflict protection
policy-impact confirmation
redacted export
secret exclusion
Direct CLI and ConfigurationBundle real-user E2E; retained Native MCP user evidence where applicable
CLIENT_ACTION_REQUIRED boundary
Zero-Touch enrollment plans separate from ticket issuance
max 10 tickets per issuance request
max 10 active unused tickets
unique single-use ticket
1h default / 24h max TTL
atomic consumption / double-use denial
```

This phase must reuse the canonical SQLite/domain policy engine; do not add a second YAML/AI state engine.

## 15. Phase DL-13 — multi-host Real E2E

Matrix:

```text
Ubuntu 24
Windows 10
Rocky Linux 8
Rocky Linux 9
Amazon Linux 2023
macOS Apple Silicon
```

Validate install, enrollment, services, policy, Internet Access, lifecycle, reboot, backup/restore, and supported AI/MCP operations.

## 16. Phase DL-14 — final exact-HEAD qualification

Freeze candidate HEAD, then:

```text
FULL_REAL_E2E_PASS_1=PASS
FULL_REAL_E2E_PASS_2=PASS
PASS1_HEAD==PASS2_HEAD
```

Both passes include all three access planes and release lifecycle applicable to stable claims.

Any code/dependency/generated-artifact change resets the counter.

## 17. Phase DL-15 — stable publication

Only after all gates:

```text
create immutable v2.4.0 tag
publish immutable artifacts/checksums/manifest
publish release notes
update stable channel
update public docs
verify clean stable install/bootstrap/update
```

## Cross-release engineering track RCL — repository/worktree/PR consolidation

**Status:** ACTIVE / IN PROGRESS (2026-10-28). **Work Packet:** [#230](https://github.com/datarelay-labs/datarelay-link/issues/230). This is cross-release repository hygiene, **not** an extra v2.4 runtime feature, stable-release PASS, or a new UI WBS. #165 CLI-only/full-user validation, #223 Native MCP, #135 v3, and #182/#184's existing 66 UI WBS retain their independent acceptance requirements. The owner's explicit repository cleanup priority does not revoke active actors or reset their source-bound evidence.

**Initial verified baseline:** 81 registered Git worktrees -> 77 after four clean detached ancestral candidate removals, protected by exact-SHA archive refs and a verified private receipt at `/home/aella/drlink-validation/issue165-main-consolidation-20261028/cleanup-results.json`. The separate RCL implementation worktree adds one temporary registered checkout. Initially 19 open PRs; main is clean at `e8ce7f33e2ea06958172293602d7c9a9bfe669e8`. These are baseline facts, not an assertion that all remaining checkouts are disposable.

| WBS | Work | Acceptance / stop rules | State |
| --- | --- | --- | --- |
| RCL-0 | Current HEAD/worktree/process/PR inventory with cross-reference to existing workspace index and immutable past receipts | Non-secret reproducible JSON, protected owner/dirty/frozen/ignored cases explicitly retained; no assumed clean candidate | COMPLETE: inventory and protected references recorded |
| RCL-1 | Safe reduction of inactive historical worktrees | Each target has fresh exact SHA, no process reference/dirty/ignored/evidence dependency, main ancestor and restorable archive ref; no `--force`, branch deletion, reset or automatic pruning | PARTIAL: five historical/own checkouts removed with archive receipts, others protected |
| RCL-2 | Uncommitted WIP and generated-artifact disposition | Per-worktree change counts, PR owner, diff/status evidence, protected backups; no loss or stealth copy into main | PARTIAL: ten dirty tracked-patch candidates, one exact already on main, nine not exact |
| RCL-3 | Open PR dependency graph and duplicate change classification | All 19 initial PRs classified KEEP / INTEGRATE_LATER / ALREADY_APPLIED / REVIEW_REQUIRED on verified base/head/diff; preserve v3 stacked dependencies; no mass merge/close | PARTIAL: all 19 original PR base/head SHA deltas reconciled; merge decisions pending |
| RCL-4 | Core structure / large-module cleanup after source-bound release-quality convergence | Complexity and responsibility seams measured, narrow compatible adapters, focused RED->GREEN, public/DB/API behavior parity | DEFERRED until #165 appropriate quality boundary |
| RCL-5 | Recurrence prevention | Read-only `tools/drlink-worktree-audit.py` with hermetic negative tests, optional explicitly reviewed cleanup procedure and private restore receipts; no scheduled deletion or product runtime impact | READ-ONLY AUDIT IMPLEMENTED: optional tracked-patch proof added and tested |

**2026-10-28 RCL-2/3 source-bound evidence:** The read-only audit supports explicit `--triage-path <registered-worktree>` checks of dirty tracked changes against a clean, exact base HEAD. It uses `git diff --binary HEAD` and `git apply --reverse --check` without applying, resetting, deleting, stashing or printing patch contents. Even a successful exact-patch result never authorizes deletion of ignored/untracked content or owner/frozen evidence. Ten source-WIP checkouts were inspected: one prior Zero-Touch/LAN seed patch is exactly present on main@ac00ce28; the other nine are not exact. All ten were preserved. GitHub REST exact base/head SHA comparisons confirm the 19 original PR relationships: #178 HEAD is already in main, but #209/#181 are based on its branch; #199 has 5 unique commits and 17 changed files, despite inconsistent summary metadata. Private evidence is retained in /home/aella/drlink-validation/issue230-repository-consolidation-20261028/. Do not merge/close stacked PRs or alter active CLI E2E/MCP/UI sources on this evidence alone.

**Execution sequence:** RCL-0 inventory -> RCL-1 individually validated cleanup -> RCL-2 preserve/diff and classify -> RCL-3 dependency-aware PR reconciliation -> RCL-5 safety tooling -> RCL-4 measured refactors only after the release-quality gate permits. Independent safe stages may overlap; a blocked candidate must not stop inventory or other unrelated safe checks. Existing `/home/aella/datarelay-link-WORKSPACE.md` and 2026-10-27 cleanup receipts remain the continuity baseline; this roadmap and [#230](https://github.com/datarelay-labs/datarelay-link/issues/230) are not competing issue queues.

**Hard limits:** do not disturb live Codex, Native MCP, Web/3.0 or protected frozen runs; never infer deletion eligibility solely from clean status, branch merge or elapsed time. Any ambiguous/active/dirty or ignored file is held for explicit evidence-backed disposition. Production, credential/permission, release and genuinely destructive effects retain their separate authority gates. The RCL audit tool is read-only and its classifications never authorize deletion.

---

## Cross-release performance track LPERF — MCP multi-host and Internet Access CPU spikes

The R1–R3 architecture and measurements below are the prior bounded-runtime workstream evidence. DL-9 UMCP-1–7 is the later owner-approved public MCP Server replacement; its final Server must not retain the old selectable Python public runtime. Unrelated Agent and egress runtime contracts remain unchanged.

**Status:** PR [#304](https://github.com/datarelay-labs/datarelay-link/pull/304) merged 2026-11-28 at `0ee814b639cb815c20e5d4ebe6a4cceb0e01ed1a`; scoped R1–R3 implementation/local qualification closed and selected installed checks recorded. Full real-user/release qualification remains distinct; see [Issue #302 merge/installed evidence](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7235625040). **Priority:** P0. **Implementation tracker:** [#302](https://github.com/datarelay-labs/datarelay-link/issues/302). No production deployment or release authority is implied. This bounded track covers existing AI Access/MCP and Internet Access planes.

**Operator symptom:** CPU spikes and degraded responsiveness when several Managed Hosts are connected through MCP while the Link Server also handles outbound Internet Access. Actual deployed source HEAD, Bridge worker count, bottleneck, and production capacity have **not** been confirmed. Earlier [AUD-21 MCP dispatch findings](MCP_BRIDGE_DISPATCH_DESIGN.md) are historical evidence only; PR #304 and exact-candidate benchmarks govern current implementation status, not proof of current deployment.

| WBS | Scope | Required result |
| --- | --- | --- |
| LPERF-0 | Read-only source/installed HEAD, topology, Rust MCP server process/thread model, Agent worker count, CPU cores/RAM and process profiles | Timestamped, source/host-bound baseline; preserve active worktrees |
| LPERF-1 | MCP 1/10/30 concurrent calls across 1/10/30 Managed Hosts, representative 100-Agent fleet | CPU user/system, RSS/PSS, context switches, queue/run/total p50/p95/p99, errors, worker fairness; compare historical 30-call p95 <= 500 ms target on valid topology |
| LPERF-2 | Internet Access HTTP forward/HTTPS CONNECT and applicable Fixed TCP: 10/50/100 connections, churn and throughput | Connection p95, traffic throughput, CPU/socket/DNS/policy bottlenecks, failed/denied traffic receipts |
| LPERF-3 | Simultaneous multi-host MCP + Internet Access workloads on one Server | Isolate cross-plane contention and distinguish CPU hotspots from scheduling, SQLite and network I/O |
| LPERF-4 | Confirm activation of already merged D1–D7 changes before making small measured fixes to bounded concurrency, scheduling, connection reuse and redundant work | Reproducible same-hardware A/B gain; no unbounded resource load, policy/audit change or duplicate command execution |
| LPERF-5 | Owner-selected bounded Rust runtime migration: R1 Internet Access/TCP relay, R2 MCP I/O/dispatch/streaming/backpressure, R3 Linux/macOS executor lifecycle helpers | Keep Python as the only CLI, identity, authorization, policy, DB/job/nonce/audit authority; Go FRP and PowerShell Windows Agent unchanged; locked dependencies, reproducible packaging, fail-closed rollback |
| LPERF-6 | Integrate R1–R3, normative functional/security tests, regression, independent audit/fix/retest, eligible real E2E, load/soak/resource bounds, packaging/rollback and EN/KO docs | Exact-HEAD CI and real surface evidence; preserve SSRF/DNS-rebinding/CONNECT-SNI, revocation, audit, bounds and existing service limits; performance comparisons are not migration gates |

**Historical LPERF R1–R3 checkpoint (2026-11-27, candidate `6b37687a`):** The owner selected Rust for the bounded native runtime scope and superseded conditional adoption and language-benchmark gates. Completed loopback PoC measurements remain historical evidence. R1 has a Rust `cdylib` relay behind the existing Python-authorized socket boundary, with Python-owned periodic canonical policy revalidation and an explicit Python rollback mode. The relay avoids treating a zero-capacity `recv` as peer EOF under backpressure; bounded request half-close and tail-preservation regression passes. Prior HUP payload-drain and inactive-descriptor CPU-spin fixes remain covered. R2 has a pinned Rust `cdylib` for bounded dispatch admission, the existing 1 MiB output retention/64 KiB cursor-page contract, 64 KiB request-body reads and response writes, and partial-write retry. Python retains MCP identity/policy, durable jobs, DB, audit, cursor validation, dispatch, result waits, HTTP/TLS framing and socket ownership. The existing Python connection writer applies socket backpressure. Native socket accept and result-wait ownership remain unfinished. R3 integrates bounded Rust stdout/stderr draining for Python-spawned Linux/macOS Agent and Server executors. Python retains account selection, process creation, input, timeout selection, process-group termination and reaping. Linux Rust-selected regressions passed: MCP bridge workers 17/17, Server full-control 24/24, Server local executor 8/8 and AI Agent/MCP harness 19/19. Apple Silicon workflow `45936908695` passed the stateful `kqueue` process lifecycle tests on a source-equivalent candidate; normal EOF no longer signals the process group, while required cleanup denial remains an error. The full `tests/run-fast-pr.sh` completed `FAST_PR=PASS` on exact artifact HEAD `6b37687a`, including Rust runtime, CLI, installer, rollback, artifact closure, secret scan and public metadata checks. Exact-head Engineering System and macOS portable and Windows client workflows pass; lint is still in progress. Apple Silicon remains unrun on this artifact-only commit. The Agent Python adapter is in the payload, but native shared libraries are not in installer bundles, so automatic product selection still uses Python. Reproducible supported-platform native packaging/provenance, exact-head CI/review convergence, actual gateway E2E, full load/soak/resource and rollback qualification remain open. The current authorized host inventory has one disconnected host with `ai_executor=not_ready`; no real-user E2E PASS is claimed.

**Incremental runtime correction (2026-11-27):** R2 now uses the Rust runtime to accept one ready connection from the listener Python has already bound. Rust marks accepted descriptors close-on-exec; Python wraps the descriptor and retains the peer/socket lifecycle, HTTP, TLS and authorization. Python mode remains the fallback, and `auto` retains Python accept for older native libraries without this symbol; explicit Rust mode fails closed. The Rust runtime also supplies the per-job condition wait/signal used by MCP result subscriptions. Python's DB watcher notifies it, while Python continues to read SQLite, verify job status/ownership, and consume durable results. Missing wait symbols preserve the Python event path in `auto` and fail closed in explicit Rust mode. MCP native process capture reports a final drain timeout as an error after closing streams and reaping the child instead of returning an ordinary successful capture. Focused Rust runtime (16/16), DB watcher (7/7), Bridge workers (18/18), Server full-control (24/24) and direct listener acceptance tests passed on the current source. Packaged native libraries/provenance, remaining R2 connection lifecycle and user-facing/load qualification remain open.

**Superseding migration status (2026-11-27, source fix `04226ea`, artifact parent `79651cb`):** R1–R3 native libraries are now packaged for Linux x86_64/ARM64 Agent+Server and Apple Silicon Agent, with target-specific runtime provenance and lineage/project manifests. Linux native x86_64 and ARM64 build, provenance, selector and adapter jobs passed on `79651cb`; Apple Silicon build/discovery/MCP lifecycle passed on `6b5f4c7`, while its wider client-port step exposed stale bundle artifacts that have since been regenerated in `79651cb`. R1 local Rust-selected CONNECT and HTTP Forward loads (10/50/100 connections, 64 KiB payload, concurrent denied request) and Fixed TCP loopback (10/50/100) completed with zero allowed-transfer failures, zero audit drops, a DENY receipt and no unauthorized upstream attempts; these first load samples overlapped Server update tests and are contention screens, not capacity claims. Exact-candidate Server project update/rollback and Agent payload/rollback tests passed. Source fix `04226ea` adds a working-tree check for all tracked and untracked Rust build inputs and safely rejects old basename-layout Agent snapshots before mutation. Exact-head full fast regression, fresh Apple Silicon workflow, and independent review are still required. Current authorized-host lookup reports one disconnected host with `ai_executor=not_ready`, so Surface Reconciliation and real Direct/AI-role Full User E2E remain unrun. The earlier 3,600-second `PASS_LAB` is historical Python/mixed-plane evidence; a fresh Rust-selected 3,600-second soak and exact-candidate resource qualification remain open. Python remains the sole CLI/auth/policy/DB/job/nonce/audit authority; FRP stays Go; Windows Agent stays PowerShell. No language comparison is an implementation gate.

**Target provenance and rollback continuation (2026-11-27, source HEAD `cbb7e175`):** Native matrix jobs now verify the single freshly rebuilt target they own; full release verification still requires and checks all three supported packages. This fixed the exact-candidate Linux x86_64/ARM64 matrix failures caused by stale sibling-target provenance. The explicit `macos-client.yml` dispatch built and tested the Apple Silicon package, discovered the package, passed the MCP lifecycle suite, and uploaded the exact-HEAD artifact; its later client-port closure step failed because the checked-in release bundles still predated this source candidate. All three exact-HEAD CI artifacts are now integrated locally, and the full native provenance verifier passes. Safe legacy Agent snapshot recovery accepts only manifest paths with a unique basename mapping; ambiguous layouts fail before mutation. Agent package install/upgrade/rollback and Server native-library rollback regressions pass. Exact artifact refresh and rerun of the Apple Silicon client-port, full PR gate and review are pending.

**Rust-selected mixed lab load (source HEAD `cbb7e175`):** With 8 Agent processes, 2 Agent-facing servers and 8 Bridge workers, one shared SQLite lab wave completed 90/90 MCP jobs across 30 synthetic hosts (3 jobs/host), three denied MCP calls, no unauthorized jobs, MCP p95 390 ms, 20/20 CONNECT relay transfers, one policy denial, 21 distinct Egress audit IDs, zero forbidden upstream connects and 38 fixture FDs. The runner confirmed MCP and Egress used the same DB inode. An initial invocation omitted the process topology settings and ran 100 Agent threads in the caller process; it failed the existing 500 ms p95 check at 2625 ms and is retained as a nonrepresentative harness-configuration failure, not discarded. This one-wave result is local synthetic load, not real-host acceptance or the required 3600-second soak. Current authorized-host inventory still contains only a disconnected host with `ai_executor=not_ready`; no Surface Reconciliation or Direct/AI-role Full User E2E PASS is claimed.

**Resource-bound review follow-up (2026-11-27):** MCP `auto` worker selection now returns an unknown memory ceiling when a cgroup memory limit is unreadable, missing below the true cgroup v2 hierarchy root, zero, or malformed. The true v2 root may omit `memory.max` when its controller is disabled; that narrow case remains supported. A deterministic regression asserts unknown memory forces one worker. This closes the exact-head independent review finding; focused worker-selection regression is 13/13.

**Apple Silicon lifecycle follow-up (2026-11-27, source fix pending):** Exact workflow dispatch on `1f40804` passed native build, pinned Rust tests, target provenance and Linux x86_64/ARM64, but Apple Silicon MCP lifecycle found `killpg(SIGKILL)` returning `EPERM` after an exited leader. Cleanup now reaps the owned leader, probes whether the process group still exists, and ignores the signal race only when the group is proven absent; an inaccessible surviving group remains fail-closed. Focused lifecycle/runtime tests pass 21/21, worker-selection 13/13, MCP full-control 25/25 and Server-local executor 9/9. Exact Apple Silicon rerun and final full gate are pending.

Use current Rust Native MCP parity evidence, `tests/run-egress-benchmark.py` and current Engineering System acceptance contracts. Do not change production settings, OAuth/AI Access, sensitive secrets, or installed services without applicable separate authorization. Link-chat implementation should proceed from [#302](https://github.com/datarelay-labs/datarelay-link/issues/302) LPERF-0 through LPERF-6 after verifying source and active actor state.

**Current strategic Rust continuation (2026-11-27, artifact candidate `b4e9fd2f`):** Target-native R1–R3 libraries are packaged for Linux x86_64/ARM64 Agent+Server and Apple Silicon Agent. The target provenance verifier checks tracked and untracked native inputs; Agent lineage and Server project manifests include package install/update/rollback paths. On this exact source/artifact candidate, native package selector/provenance tests passed 6/6, Agent payload lineage/install/upgrade passed, macOS native-library rollback passed, and the complete Server project update suite completed `SERVER_PROJECT_UPDATE_TESTS=PASS`, including egress/MCP runtime restoration and legacy snapshot rejection before mutation. Exact-head `tests/run-fast-pr.sh` completed `FAST_PR=PASS`. Exact PR CI passed (run `46025360791` covered Linux x86_64, Linux ARM64, portable macOS and Apple Silicon; PR lint, governance, enforcement, adoption and Linux PowerShell checks also passed). The exact-head Codex review reported no major issues; addressed line findings have focused regression evidence in the PR threads. No merge, release, deployment, or permission/auth change was made.

**Latest bounded R3 correction (`be9b8f3`, 2026-11-27):** An exact Apple Silicon run on `88e6f61` found that status 9 could be returned after only one 8 KiB read, before a normal child's remaining buffered output reached EOF. Rust now continues nonblocking reads while data is available and classifies an open inherited pipe only after a zero-timeout poll finds no buffered data. The dual-pipe 210 KiB process regression, pinned native tests on Linux x86_64/ARM64 and Apple Silicon, Apple client-port checks, and pinned FRP verification passed in workflow `46062751724`. Refreshed target package provenance, release artifact closure, and exact-head full local/PR gates are being completed on the resulting candidate.

### Owner decision 2026-12-25 — MCP acceptance for Link 2.4 (#302)

The release condition for MCP response times of 2.4 is, from this date:

| Load | Limit |
| --- | --- |
| One light AI command | p95 1 s |
| 100 connected Agents, 30 AI commands at the same moment, HTTP and Fixed TCP Egress beside them, normal operation | p95 2 s |
| The same load, initial phase (calls sent in the first 10 seconds) | p95 3 s |
| Long-term objective, not a condition of 2.4 | p95 550 ms |

Definitions, measurement and results are in [MCP_ACCEPTANCE.md](performance/MCP_ACCEPTANCE.md). The decision changes
response-time limits only. DB protection, TLS, OAuth, AI Access, Remote and Internet Access rules, execution rights and
audit stay as they are, and no check may be dropped to become faster. Results from before this date keep the verdict of
the limit that applied to them; none of them becomes a PASS. The paragraphs below are that history: where they name
500 ms, 550 ms or 600 ms as the limit, they describe the limit of their time.

The #302 owner decision of 2026-11-27 (superseded on 2026-12-25) kept MCP mixed-load p95 at 500 ms preferred and 550 ms as the current ceiling, including soak qualification, while preserving the workload and all security/resource bounds. It conditionally permits 600 ms inclusive only after a representative controlled retest rules out avoidable contention/harness effects and evidence-based safe tuning establishes the best reasonably achievable result. The current evidence does not meet that condition, so the mixed-load test remains at 550 ms. On `b4e9fd2`, clean Rust-selected shared-plane waves completed 90/90 jobs, three denied MCP calls, 20/20 egress acknowledgements, one policy denial, 21 audit IDs, zero unauthorized jobs/connections and 38 fixture FDs. Measurements varied: p95 409/494 ms passed the preferred target; other unprofiled runs measured 562/569/592 ms and exceeded the current ceiling. A 3,600-second attempt stopped on p95 592 ms in wave 2; a later attempt stopped on p95 569 ms in its first wave. The standalone Rust MCP scale suite also missed at 531 ms for 30 distributed targets and 645 ms for 30 calls to one target. These failures remain open and no soak PASS is claimed. A fallback interval experiment had no benefit and was reverted. The existing full mixed workload, thresholds, audit/security checks and 3,600-second requirement are unchanged.

The recorded 2026-11-27 authorized-host lookup returned only `final-e2e-rocky9-pass2` with `connectivity=disconnected` and `ai_executor=not_ready`. Surface Reconciliation and real Direct/AI-assisted Full User E2E remain NOT_RUN. Local regressions do not substitute for those gates. Continue investigating the MCP p95 tail and rerun the same mixed workload/3,600-second soak only after the existing ceiling is met; continue unaffected integration and qualification work meanwhile.

**Exact `dbac330` controlled mixed-load retest:** with no other local test running, 10 CPUs online, system CPU idle above 91%, no cgroup CPU throttling, and recent system CPU/memory/I/O pressure near zero, the Rust-selected shared-plane wave completed 90/90 MCP jobs, denied 3 unauthorized calls, acknowledged 20/20 Egress transfers, recorded 21 audit IDs, zero unauthorized jobs/upstream attempts, and 38 fixture FDs. MCP p95 was 543 ms: above the preferred 500 ms, within the owner-approved 550 ms mixed-load/soak ceiling. The 3,600-second run used the old 500 ms assertion and stopped on this first wave; it is not a soak PASS. The mixed-plane test now enforces the 550 ms ceiling and reports both thresholds. The standalone MCP scale characterization retains its 500 ms assertion. The conditional 600 ms allowance is not adopted: available evidence does not establish the required bottleneck diagnosis and best-reasonably-achievable safe tuning.

The first two source-follow-up single-wave checks measured 466 ms and 453 ms, with all security and receipt counters unchanged. The second promoted `ResourceWarning` to an error and passed after the harness closed child-process streams at teardown. These are single-wave checks; a new 3,600-second run under the 550 ms ceiling remains required.

**Soak result:** exact artifact head `172e988` ran the unchanged 3,600-second workload with 500 ms preferred / 550 ms maximum and stopped at wave 6 after 368.8 seconds: MCP p95 592 ms (round p95s 647/542/496 ms), queue/run/total p95 119/297/361 ms, 90 completed jobs and three concurrent denials. The assertion aborted before the wave's Egress/audit receipt counters were emitted, so no receipt PASS is claimed for that failed wave. A separate diagnostic screen on the same runtime measured request p95 620 ms, audit-duration p95 473 ms, persisted job-total p95 371 ms and per-round p95 528/640/457 ms; three denials and zero unauthorized jobs were recorded. This narrows the variance to MCP time outside the persisted job interval but does not identify a safe runtime tuning. After-soak host samples showed 26 GiB available RAM, no CPU throttling, low CPU/memory/IO pressure overall, and a transient first-sample swap/IO burst; later vmstat samples were idle. These measurements do not establish the conditions needed for a 600 ms ceiling. The mixed-load runner now validates and emits Egress/audit receipts before rethrowing a p95 failure.

The receipt-preserving diagnostic then reproduced a one-wave failure at p95 621 ms (round p95s 654/527/441 ms), with correlated audit-duration p95 458 ms and job-total p95 296 ms. It emitted all wave receipts before failing: 90/90 jobs, three denials, 20/20 Egress ACKs, one policy 403, 21 audit IDs, zero unauthorized jobs/upstream attempts, and 38 FDs. Post-wave checks found 26 GiB available RAM and no cgroup CPU throttling, but CPU PSI avg10 was 1.43%, cgroup I/O pressure avg10 was 0.07%, and the third vmstat sample had 11% combined user/system activity. Therefore this was not a fully contention-free retest and does not meet the condition for 600 ms.

---

## 18. Post-v2.4 demand-driven work

Potential later additions only with real demand:

```text
Web UI
central multi-server/fleet coordination
enterprise identity providers beyond required MCP auth
HA deployment
reporting/SIEM exports
more protocols
more Fixed TCP presets
policy rollback UX enhancements
signed policy/export packages
```

These additions should reuse, not replace, the v2.4 identity/Object/policy/database foundation.

### Owner-approved CLI usability improvements (2026-12-01) — UX-02, UX-03, UX-06 only

**Status:** IMPLEMENTED on feature branch `feat/cli-ux-02-03-06-20261201` (draft PR, not merged); focused regressions green. Surface Reconciliation, Full User E2E and exact-HEAD CI remain NOT_RUN until executed on the exact candidate. P0 and P1 below order this improvement workstream, not an automatic change to the frozen v2.4 release scope. Claude is the owner-requested implementer for this workstream. Reconcile active lanes and existing implementations first; do not duplicate or disrupt them. Implement only demonstrated gaps. No P2 expansion.

**Mandatory simplicity contract:** Keep existing action-first verbs/resources, Server/Agent ownership, CLI menus, object/group model and shared Change Plan / policy engine. No new top-level commands, duplicate wizards, additional menu trees, parallel engines, mandatory parameters, or automatic authorization expansion. Existing commands, defaults, scripts and automation remain compatible. Common tasks must require no extra mandatory steps compared with the baseline; advanced controls stay optional/contextual. Use current installed help/catalog/grammar and CLI Master as the baseline; measure before/after user journeys (steps, prompts, required inputs, errors) rather than adding features for their own sake. Keep help, Tab, ?, Wizard, one-shot, ConfigurationBundle and applicable existing UI surfaces aligned. No separate new Web UI, VPN, DNS/SSH gateway, or unrelated feature.

- [x] **UX-02 (P0) — purpose-oriented existing Wizard.** Starting from existing menus/named set flows, complete publishing a Remote Service, allowing Internet Access, or authorizing AI Access without forcing separate Object-menu visits for routine cases. Reuse exact matching objects; offer inline creation when needed, never silently pick ambiguous or broader objects. Preserve Agent-owned Remote Service mutation and Server-owned policies. Use existing reviewed Change Plan and context-local atomicity; do not claim distributed atomicity or silently create access grants. Preserve current defaults, cancellation and rollback. Acceptance: a new operator can complete each routine task using existing discovery/help, with no new mandatory prompt, duplicate object or unauthorized change; existing one-shot forms and advanced object management still work.
- [x] **UX-03 (P0) — service-level diagnostics.** Extend existing status/detail and system diagnostics flows; select an existing host/service or policy context rather than creating a diagnostic command family. Report a concise status, first actionable failing stage and next action; additional evidence only on demand. Remote Access: endpoint, policy for the specified source, reservation, tunnel/Agent, target reachability. Internet Access: proxy, source/destination policy, DNS and upstream connection. AI Access: endpoint/TLS, verified identity, effective permission, executor readiness. Use existing read-only diagnostic mechanisms and safe probes; never execute an arbitrary command or change policy as a diagnostic. Distinguish configured, observed and externally unverified states; show NOT TESTED where evidence is absent. Acceptance: injected failures are localized accurately; healthy checks do not claim external connectivity without actual evidence; existing system diagnostics remain valid.
- [x] **UX-06 (P1) — optional expiry of existing WHITELIST allow Rules.** Remote, Internet and AI Access use one optional Rule property, not a new Temporary Access resource/menu/service. New Rules default to permanent; an existing Rule edit that omits expiry preserves it. Keep the normal guided flow unchanged for permanent Rules; expose expiry as an optional field in the existing review/edit path, showing remaining time and absolute expiry when set. Proposed single additive one-shot field: `expires 24h` (duration), `expires <RFC3339 timestamp with offset>` (absolute), `expires never` (explicit clear); same semantics in ConfigurationBundle. Validate against existing grammar before finalizing the field; no aliases or additional commands. Persist UTC absolute expiry, preserve on restart, upgrade, backup/restore and export/import; relative duration resolves once at committed mutation, not on replay/preview/restart. Existing rows migrate as permanent. Disabled/expired states must be distinguished, and expired Rules retained for inspection and audit; explicit reviewed extension may reactivate an enabled expired Rule. Expiry is evaluated at runtime for each new authorization (including queued AI jobs before execution), not dependent on a cleanup timer; cached authorization cannot outlive expiry. Audit creation/change/expiry observation without per-request log flooding. Initial scope: WHITELIST allow only, no timed BLACKLIST, no automatic policy disable/delete or fallback to Remote Access no-policy ALLOW when last Rule expires. Other valid grants remain effective. Fail closed for invalid time/state; test clock changes and stale generations. **Admission-only expiry:** new connections/requests/jobs denied at expiry unless separately allowed; already admitted TCP/CONNECT sessions and executing jobs are not guaranteed to terminate, and the Wizard/help must state this clearly. Hard session cutoff is not included; do not present expiry as a hard disconnect. Acceptance: permanent compatibility, omission/clear/extend, absolute-time roundtrip, overlapping grants, last-rule expiry, disabled/expired distinction, restart/upgrade/restore, cache-boundary and real negative authorization evidence across the three planes.

**Implementation record (2026-12-01):** UX-02 (existing Wizard reuses exact objects and creates inline), UX-03 (`show remote-service` / `show internet-access` / `show ai-access` diagnosis, `NOT TESTED` without evidence) and UX-06 (`expires` one-shot field, ConfigurationBundle `expires`, Wizard review and `show` display, admission-only disclosure, per-plane evaluation, queued AI job re-check at claim, deduplicated expiry-observation audit) are implemented without a new command, menu or resource. Still NOT_RUN: Surface Reconciliation, Full User E2E on the exact candidate, exact-HEAD CI, and a real-network negative authorization run (the three planes are covered by in-process authorization tests only). Not included by design: hard session/job cutoff and timed BLACKLIST.

**Real-environment verification (2026-12-01, installed Server + Agent, candidate 3cf561da; CI wiring fix 183beb50):** F1a and F1b are resolved without widening the egress DB permission: the first lapsed-Rule denial writes exactly one `rule-expiry-observed` audit event for Remote (real Agent destination) and Internet (egress relays through the drlink-access private socket; a regression found while verifying — egress could not import `drlink_expiry_relay` from the non-listable lib dir and failed Internet Access closed — is fixed and covered by `tests/test-egress-runtime-no-list-permission.py`). Executed on the real product: Remote allow ×2 / lapsed deny ×3 / one audit event; Internet allow / out-of-rule deny / expiry (`EXPIRED`) with one audit event; upgrade state preservation (f92d774b and c97f35eb → candidates); Server reboot continuity (state, Rules, audit, relay socket recreated, Agent reconnect); Zero-Touch enrollment through the guided TTY flow (ticket issued, one-time command never recorded; the earlier stall was a test-driver error, not a product defect); UX-03 `show remote-service` on the real Agent — baseline HEALTHY, target stopped (status stays HEALTHY and reports `Target reachability = NOT TESTED`, by design), Agent tunnel stopped (`DEGRADED`, first failing stage `Tunnel/Agent`, next action), disabled, restored; U-002/U-005 HTTP, HTTPS, Custom TCP and Fixed TCP allow plus deny after Rule removal, Fixed endpoint unchanged across Agent restart; AI Access real MCP bridge allow (audited) and deny (`NO_COMPLETE_EXECUTION_GRANT`, audited). NOT_RUN/BLOCKED: AI Access new-identity provisioning and Rule expiry through the real bridge (OAuth user consent), Termius GUI (user), and the remaining Full User E2E IDs that need two independently assigned Servers, persona receipts and clean-room gates. Details: Issue #45 `[Claude]` comment and the validation ledger.

**Server-managed Remote Service verification (2026-12-03, Server + Linux Agent, candidate 27198375; PR #337, Issue #45):** a real-traffic check found that queueing and acknowledging a Managed Host Remote Service request advanced the config revision without advancing the runtime generation, so live user traffic failed closed with `GENERATION_MISMATCH` after every request; both mutations now recompile the runtime in the same commit (regression `tests/test-runtime-generation-atomicity.py`), and `drlink_v24.py` is now an allocator runtime helper so an upgrade restarts the long-running allocator when it changes (`tests/test-core-correctness-lifecycle.sh`). Executed on the real product: Server-initiated add, edit, disable, enable and delete of an Agent-owned Remote Service with HTTP/HTTPS/TCP/SSH traffic probes after each step, other services and public ports unchanged, a re-created service regains its previous public port, offline queue stays `PENDING` and the reconnecting Agent reports `CONFLICT` for a diverged local edit, and a duplicate destination+Service Object request fails closed with no change. A duplicate destination+Service Object is now rejected at queue time by the Server CLI with the existing Remote Service name and the `unset managed-host <HOST> remote-service <NAME>` resolution (no request is created), and `show managed-host <HOST> remote-services` adds a one-line cause and resolution under each `FAILED` request (`APPLY_FAILED`, `CONFLICT`, `INTERRUPTED`) instead of only the reason code (`tests/test-v24-remote-service-distributed-atomicity.py`). Also executed on the real product with the upgraded candidate: the allocator restarted automatically during the upgrade (PID changed, no manual step), and the Server CLI wizard create (Apply), edit (Before/After review, disable) and cancel (Ctrl-C and Cancel menu) with real traffic after each step. NOT_RUN: macOS real host, Full E2E (owner feedback pending).

### Owner feedback — central Remote Service management (2026-12-03)

- [ ] **Server managed-host Remote Service lifecycle.** Extend existing host
  selection with remote-service Tab completion, reviewed wizard, one-shot
  create/edit/enable/disable and confirmed deletion. Use the authenticated
  Agent lifecycle exchange; preserve Agent ownership, endpoint reservation and
  access policy. Queue and acknowledge typed requests, reject stale definitions,
  prevent replay, and display pending/failed separately from runtime health.
  The Python lifecycle worker (Linux/macOS) and the PowerShell lifecycle worker
  (Windows) both apply the typed requests; exact-candidate CI and native
  Server/Agent traffic acceptance remain required before claiming complete
  cross-platform delivery. User acceptance precedes
  Full User E2E.

**Delivery / acceptance:** UX-02 → UX-03 → UX-06; only missing work, no repeated completed tests. Before implementation align affected existing CLI Master, reference and scenario contracts with the minimal design. Use focused regressions, then applicable canonical Surface Reconciliation / Full User E2E and exact-HEAD CI under AGENTS.md; preserve existing release/production authorization boundaries. No new release designation or stable claim. Record remaining blockers with evidence. Do not invent a separate roadmap or broaden scope.

**Integrated compatibility fixes (PR #352):** Python and Windows Agent Bundle explicit hostname clear, exact rollback, import/export and offline synchronization, including authenticated Server Catalog projection. Native Windows acceptance remains open. Future HSI publication design remains in its independent PR.

### HSI-5..9 — FQDN-first HTTP/HTTPS publication (owner direction 2026-12-14; implemented in PR #370, acceptance by the owner outstanding)

Canonical intake: [roadmap #45](https://github.com/datarelay-labs/datarelay-link/issues/45), [HSI scope #302](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7691669315), [UX-W01..W18](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7691811041). The existing SNI passthrough is not new work; actual FQDN/SNI qualification remains outstanding. This is an independent design preparation, not a replacement of ACTIVE NRA, a release designation, or implementation evidence.

- [x] HSI-5: CLI-first contract and unambiguous web intent, stable FQDN default on new web services, explicit port mode, legacy preservation.
- [x] HSI-5 UX (owner 2026-12-15): copy-ready protocol-aware access endpoints in `show managed-services` and related Remote Service views. SSH command with username placeholder, HTTP/HTTPS explicit public-port URL or scheme-qualified FQDN, RDP client command, generic host:port fallback. Legacy port hints are presentation-only; preserve statuses and do not imply pending FQDNs are active. Python and Windows view source implemented; integrated regression and native acceptance remain.
- [x] HSI-6: shared HTTP Host ingress, correct existing access enforcement.
- [x] HSI-7: Server TLS termination, verified HTTPS origin, passthrough, scoped certificate import/rotation and automatic ACME follow-on.
- [x] HSI-8: lifecycle, compatibility, managed requests, enrollment, Bundle, Direct/single443 and recovery.
- [ ] HSI-9: 18 user journeys and applicable exact-candidate acceptance, real-browser and performance qualification.

Architecture: reuse FRP and project-owned Nginx. Compare FRP vhost vs existing frontend on real source-IP policy, TLS coexistence and measured overhead before binding ingress implementation. No new proxy engine. Keep current native/Go/C data paths; Python is control-plane orchestration only. Prefer Rust if a materially new measured hot path is unavoidable, per Engineering System DESIGN; no speculative rewrite. Pangolin informs self-hosted central ingress, Cloudflare informs independent origin scheme/Host/SNI/trust, ngrok informs minimal CLI, FRP provides native vhost alternative, Caddy informs certificate lifecycle. No competitor PoC or performance claim.

Current evidence: direct native FRP HTTPS callback preserves source; native HTTP vhost alone is not policy-equivalent. Local Nginx/FRP TCP transport with source binding passed existing policy allow/deny for both HTTP and HTTPS, but nonlocal routing/capabilities and actual Direct/single443 control coexistence remain unqualified. Exact CLI/Bundle field mapping is planned in CLI Master and ConfigurationBundle. Python Agent Bundle explicit-null hostname clear and exact rollback to unset hostname are corrected by affected regressions; Windows Bundle hostname import/export, explicit clear, compensation and offline synchronization are implemented and covered by focused regressions, including the authenticated Server Catalog projection. Native Windows and full publication acceptance remain open. Do not enable FQDN defaults until the full ingress boundary is proven.

**Names, DNS and certificates (owner directives 2026-12-23), implemented in PR #370:**

- [x] New web services are published by hostname on Linux, macOS and Windows Agents, on the Server, in the Wizard and in the Bundle; `hostname` never turns one into a Port service.
- [x] Automatic names `<Managed Host>-<Remote Service>.<publication-domain>`, numbered when in use, checked against this Server's reservations, operator virtual hosts and DNS; stable across renames.
- [x] One wildcard DNS record; its text and its live state in Server Settings and diagnostics. Address records are never changed.
- [x] Published names are checked from outside. Only a verified name replaces an older one or lets a move release its Port.
- [x] A certificate of exactly one name decides alone; a wildcard never stands in for a withdrawn, expired or damaged one.
- [x] Automatic wildcard certificate by DNS-01 through the Cloudflare API, in the existing issuance, storage, renewal and backup. Other providers implement the same small interface.
- [x] The web connection of macOS and Windows Agents.

**Superseding design (2026-12-23, owner decision):** the web data path is Nginx → `drlink-relay` (Rust, non-root) → one private FRPS lane per Agent → FRPC. Nginx configuration no longer depends on the services, no request needs the management process, and a new connection is refused whenever the current authorization cannot be verified. The Python web relay, the per-service relay leases, the certificate review/promotion steps and the Port transition journal described in the checkpoints below were removed; those checkpoints are history. Current design: [CONTROL_PLANE_ARCHITECTURE.md](CONTROL_PLANE_ARCHITECTURE.md), "Web publishing by hostname".

**Implementation checkpoint (2026-12-15):** additive Service Object application metadata, explicit CLI/Wizard/Bundle editing and authenticated catalog projection; legacy rows remain unclassified and existing transport/publication semantics are unchanged. Separate Server publication-domain setting is implemented in existing set/unset, help, menu and status paths; it does not activate ingress. Remote Service certificate material validation is separate from MCP exact-name validation: DNS SAN coverage (one-label wildcard), matching key, dates and ordered chain verified against the supplied chain anchor; actual browser trust remains NOT_TESTED. Scoped certificate import, atomic staged replacement, exact-before-wildcard selection, read-only public status and preflight are implemented in the existing Certificates CLI/menu, using a Server-only secret tree covered by backup/restore. Staged certificates are NOT_ACTIVE; activation, active rollback/renewal and real route qualification remain open. The internal Server pending-publication transaction now persists FQDN intent and a canonical, unique, stable hostname reservation. Pending rows have no public port and cannot become enabled through legacy writers; old Agent management and registry reconciliation cannot convert them into port publications. The internal pending publication now has a versioned, authenticated Agent/Server management protocol, separate from legacy port management. The authenticated owner catalog projects pending FQDN identity and Server epoch; create/edit/cancel requires observed ID/generation and epoch, with no legacy fallback. Single443 TLS management forwarding is exercised by the native-process frontend fixture. The Linux/macOS Python Agent CLI now supports explicit publication fqdn creation/edit, cached pending status, and confirmed online cancellation; pending catalog projections remain separate from legacy runtime definitions. Existing offline port behavior is preserved. Managed Server CLI now reserves/edits pending FQDNs and cancels after review using registry locking and publication CAS/epoch. Agent and Server new service commands may omit destination (this-host); explicit new HTTP/HTTPS Service Objects may omit tcp type and standard port. Existing edits preserve omitted fields. Legacy port requests still use the central queue. Agent and managed Server share a reviewed pending FQDN Wizard (explicit web choice, default destination, selective edit, CAS/epoch at Apply). Legacy inline creation remains unchanged. Python Agent pending FQDN Bundle Plan/Apply/Export/Rollback source now includes signed catalog review, exact hostname-intent roundtrip, CAS-fenced compensation and recovery-required handling; regression cases are written but not yet run. Windows Agent source now supports explicit pending FQDN create/edit/cancel, read-only cached display, signed request-nonce validation, downgrade retention, reviewed Wizard creation/selective editing and pending FQDN Bundle plan/apply/export/explicit snapshot re-apply. Bundle compensation is CAS-fenced; mixed Windows Bundles require Server epoch-bound port CAS and exact endpoint restoration, with unverified writes reported as recovery required. Server-side FQDN selector CAS now compares reviewed Service Object and resolved Network Object/Managed Host binding in the same write transaction; Python and Windows CLI/Wizard/Bundle and prior-binding compensation use the negotiated capability. Mixed Python and Windows Bundle development paths now use the same negotiated port epoch/selector CAS, authenticated ownership receipt before local projection, exact port restoration and effective-binding uniqueness across FQDN/port/queued managed services. Unknown writes require recovery rather than automatic overwrite. Native qualification, remaining failure-path verification, Catalog scaling measurement and integrated regression execution are open. Existing port-to-FQDN migration remains disabled until a replacement ingress can be verified and explicitly cut over without discarding the prior route. Read-only pending ingress reconciliation, preflight route blockers, loopback-only Nginx HTTP/HTTPS candidate generation, staged certificate leaf/chain and origin-trust candidate materialization are implemented in development source. The candidate now has an isolated native FRPS/frpc relay fixture generator with per-route loopback control and TCP listeners, exact port admission, fixture-scoped credentials and a restrictive adapter on the existing policy callback. This is not production allocation or Agent delivery; the legacy/public policy lane explicitly refuses pending FQDN intent. The candidate is not an active publication: production internal-only FRP relay provisioning, authenticated Agent ownership, canonical policy activation/revocation, nonlocal source preservation, existing Direct/single443 control coexistence, and runtime verification/cutover are still required. The default-new-web switch and active web ingress remain unimplemented. HSI-5..9 remain open: integrated Bundle/Wizard/Windows qualification and remaining transaction audit, default-new-web behavior and reviewed legacy migration, source-preserving ingress, active certificate lifecycle, cross-platform lifecycle and all real acceptance are still required.

Source-first sequence (owner direction 2026-12-15): implement the remaining admitted HSI source, retaining activation guards; execute native topology, policy and integrated qualification together after source completion. Pending selector fencing, shared hostname authority, named origin CA staging and pending origin override source are implemented; operational relay, live TLS lifecycle and reviewed migration remain open. No existing candidate repin or shared-host changes. Preserve established Full User E2E contracts; incorporate the HSI-specific criteria in the canonical test inventory with the implementation, without claiming current 116-ID PASS from new design text.

**Remaining implementation execution (owner direction 2026-12-16 — large batches):** Group the unfinished operational work into three end-to-end delivery batches rather than individual helper/test milestones. Batch A completes Server–Agent promotion, bounded automatic replacement, independent retirement and exact stopped-history recovery; Batch B closes all remaining admitted FQDN product source and integrates the HTTPS Ingress P0 fix with legacy/management coexistence, auditing the full candidate; Batch C freezes the integrated candidate, reconciles packaging once, then runs all required native functional/security/compatibility/install/upgrade/rollback/restore, CI, Full User E2E and performance/resilience gates. The following existing packages and acceptance requirements remain canonical scope; Batch B includes all still-open WP1/WP2 items, Batch C includes WP3/WP4. Do not count source-only or simulated tests as installed acceptance. Windows execution deferral and separate release/production approval remain unchanged.

**Batch A checkpoint:** explicit signed promotion v4 mutation and read-only status use the existing enrolled management transport, nonce, immutable replacement identity and response HMAC. Agent consumes a durable intent before sending promotion; ambiguous response is reconciled through read-only status, never a second promotion or material acquisition. Server proves current committed selection and old-resource retirement; the exact adopted Agent workspace replaces the old one only after signed settled proof and local child stop. Bounded automatic replacement is limited to the existing explicitly selected installed qualification and negotiated capability. Exact stopped pair recovery requires both local stop receipts and confirmed Server absence; unknown material/process state retains quarantine. Source and focused regression evidence only; full native dual-FRPC/Nginx acceptance and integrated audit remain pending.

**Batch B integration checkpoint:** P0 HTTPS Ingress preservation source from PR #360 is reconciled with the existing shared SNI/Relay renderer and ordinary TLS/install/update/restore writers. Native fragments are preserved as operator source; a separate hash-bound projection routes exact HTTPS names to the existing inner TLS listener when stream routing is present. Native isolated actual stream and Unix PROXY tests passed, as did prior direct native TLS connection/reload/rollback probes. External health checks precede installed Relay promotion; restore refuses local external intent loss. Full installed upgrade, durable interrupted recovery qualification, global structural audit, and remaining FQDN certificate/default/migration/UX and cross-lane integration remain open. Do not claim Batch B or production qualification complete.

**Batch B FQDN authority and lifecycle checkpoint (2026-12-16):** legacy port hostname changes now consume the same control/external ingress reservation authority as FQDN review; collisions fail before revision or endpoint mutation. Autonomous set/unset and outer-batch SNI refresh use the same existing retry path. Candidate certificate materialization and native termination probe bind the exact certificate lifecycle revision on both selection and final record read, rejecting rollback ABA even when the leaf and chain match. Focused RED/GREEN source evidence only; process-restart recovery, live automatic certificate replacement, reviewed cutover and full CLI/Wizard/Bundle qualification remain open.

**Batch B SNI serving convergence checkpoint (2026-12-16):** committed legacy SNI mutations now drive the existing ordinary frontend owner through verified worker-generation reload, exact rollback and external-ingress health comparison, not only configuration-file generation. Service type changes and released-row restoration trigger reconciliation. Equal candidate bytes do not suppress reload after a failed attempt. The ordinary no-Relay prestart branch rebuilds explicitly enabled single443 legacy SNI from committed authority, checks configuration/route/ownership drift before writing, and preserves retained ACME issuance evidence. Native Nginx external/SNI and Unix PROXY regression plus focused transaction/compensation/prestart tests pass; installed service prestart and allocator-only crash recovery remain unqualified. Active ACME issuance/rotation across live Relay generations, reviewed Port-to-FQDN cutover, surface parity and structural audit remain open.

**Batch B ACME successor review checkpoint (2026-12-16):** exact-scope issuance now projects the validated replacement certificate into the existing ingress planner before the atomic scope write. The original plan/epoch, config, CA policy, expected revision, publication identity, selector and all unrelated routes must remain current; existing ready origin fields may not change. Hold the existing registry/lifecycle boundary and a short independent SQLite writer reservation through final review/write, with no external ACME requests during that reservation. Candidate validation failure preserves the prior record and frontend. Certificate scope regression 21/21 PASS, including two-publication isolation and failure compensation. This is a staging prerequisite, not live activation: the current signed lease plan digest and resource generation ownership remain unchanged, and live Relay renewal still defers. Continue with a durable reviewed certificate-generation transition integrated into the existing supervisor/journal and admission authority, then Port-to-FQDN cutover and surface parity. Do not remove quiescence, mutate live leases from a timer or claim activation from staged material.

**Batch B certificate candidate lifecycle design (2026-12-16):** retain current, previous and one independently revisioned successor in the same bounded secret scope record (v3, v1/v2 readable). Retained Relay ownership must never be invalidated by import. Explicit Server-only promote/discard actions require both observed revisions; promotion revalidates candidate material and requires proven Relay retirement until live generation transaction is qualified. Discard does not change selected revision or renewal authority. Reimport must not implicitly promote a retained candidate. Local withdrawal remains immediate fail-closed and removes candidate/history keys from the record. No new service, credential authority, or automatic activation. Live supervisor/journal transition and real CA/native acceptance remain separate unfinished work.

**Batch B retained certificate candidate lifecycle checkpoint (2026-12-16):** same-scope manual import preserves the selected revision and full canonical Plan while a Relay or frontend journal is retained; one candidate is persisted with independent base/candidate revisions. Reimport cannot implicitly select it. Explicit dual-CAS Server-only promote/discard uses the existing Certificates CLI and guided menu; promotion requires verified Relay retirement, no unresolved issuance receipt, fresh candidate material validation and valid scope inventory. Discard preserves current material and renewal policy; rollback requires resolving pending candidates and verified retirement; withdrawal still removes private candidate/history material from the scope record. The timer cannot supersede pending manual intent. Exact scope regression 24/24 PASS; focused CLI/help/menu/Tab checks six tests PASS (339 role/path token checks each for Tab and context help, prior catalog 331 plus eight new; fixed stale aggregate 311 without removing any per-token assertion). Existing grouped certificate workflow cases now share one common dispatcher with explicit menu targets. Native installed menu/backup/upgrade and live Relay certificate activation are not qualified; next integrate detached candidate review and existing supervisor generation transaction with immutable signed serving authority before enabling active promotion or auto renewal.

**Batch B detached certificate generation review (2026-12-16):** derive the current and replacement ingress plans from the same owned SQL snapshot and verified inventory. Only certificate metadata/revision may change, including the complete wildcard-covered publication set across owners; all disabled, unrelated exact-SAN, topology, selector and origin trust fields remain identical. Require a fully reviewed prior and successor and exact base/candidate revisions. Bind the review to configuration digest and recheck the inventory; re-read exact candidate record and verify key/chain/fingerprint before any copy. Existing isolated candidate materializer accepts this detached review and retains NOT_ACTIVE; ordinary selection is unchanged. Wildcard test covers two affected owners plus one unaffected exact-SAN owner, candidate material rendering and stale/modified review rejection. This is isolated configuration materialization, not installed reload or serving proof. Existing live supervisor/journal still accepts only exact-plan transport rollover; do not reuse detached review as admission authority. Next: explicit certificate-generation commit/compensation across supervisor, signed lease and journal; then reviewed Port-to-FQDN cutover and consolidated qualification.

**Batch B native certificate successor staging checkpoint (2026-12-16):** the existing shared Relay supervisor stages a detached certificate generation from exact current and candidate scope revisions, with settled serving reviews, identical transport bindings and IPv4 listener topology. Reuse NativeWebIngressResources and its existing generation inventory, actual private certificate files and per-generation Unix listeners. The immutable detached receipt binds review digest and prior Plan digest to the serving resource; cold unpublished cleanup checks the prior binding. Ordinary rollover, resource transfer and active journal matching refuse detached certificate resources until a separate authority commit is implemented. Test with real offline certificate material and real Unix sockets, mocked nginx and detached review authority, preserves existing scheduler/Lease, rejects receipt mutation and ordinary apply, and discards only the candidate. Focused native scheduler 4/4 and detached wildcard 1/1 PASS; no installed reload or active renewal claim. The detached stage now also reviews the entire durable claimed serving lease cohort (including owners whose certificate did not change), exact current scopes and control reviews under the registry lock and one SQL snapshot. It binds that cohort digest to the existing resource receipt and rechecks after provisioning; stale authority compensates only unpublished resources. This is still NOT_ACTIVE, with no signed lease mutation. The internal native owner now collects separately authenticated P-256 consent from each serving owner, using the existing management nonce admission and exact candidate hash, certificate review, cohort digest and immutable scope/epoch. All owners, even unaffected SAN scopes, must consent to the identical candidate. Consent is process-local, non-replayable after restart; cohort/deadline drift invalidates it. Internal promotion protocol v5 is not registered in installed dispatch and Agent discovery/delivery is not enabled. The subsequent internal native certificate transition now records the exact complete consent set, prior and successor Web review, resource identity and bounded worker overlap in the existing journal. Following exact native ACTIVE proof, it selects the retained certificate, commits every owner's separate versioned certificate authority in one SQLite transaction without changing original signed lease scope, and requires durable journal readback before scheduler transfer. Renewals and fresh managed replacement review use the committed effective plan while original attempt/credential scope remains immutable. Cross-filesystem/SQLite/journal uncertainty is fail-closed: retain paired evidence and quarantine, not automatic replay or unproven rollback. Focused isolated normal two-owner commit and second-owner write fault 2/2 PASS (actual SQLite, certificate material and Unix sockets, signed P-256 consent; mocked Nginx/worker/route observation); existing scheduler/serving promotion and managed renewal/replacement 6/6 PASS. Initial new-test fixture socket configuration error corrected without relaxing product checks. The subsequent v5 communication source is integrated: the existing selected native management owner accepts signed owner-only status and consent on /status and /promote, without changing endpoints or implicitly applying the stage. Status binds exact live public ingress, original signed scope, current effective plan and opaque candidate/committed identity; no other owner records are returned. Additive heartbeat negotiation enables the existing Agent lifecycle to discover and consent once per candidate, including ambiguous response delivery. Effective-plan observation requires a matching live consent attempt. New replacement reservation/cancellation and settled/stopped-pair history bind the separate effective plan while preserving the original signed parent attempt; cold recovery cannot resume a child. Focused Agent suite 54/54, dispatch 2/2 and real signed two-owner SQLite/material/socket fixture 1/1 PASS (mocked native nginx proof). Supervisor apply now exercises the actual scheduler handoff with the existing real two-owner SQLite/material/socket fixture and isolated Nginx/FRPS observations. Post-DB journal fault injection exposed a DB-only effective authority window: the certificate authority record is now version 2, PREPARED (retains ports/recovery identity only), then COMMITTED atomically for every owner only after durable exact journal proof. Effective-plan checks, including admission and renewal, refuse PREPARED receipts; cold recovery retains them in retirement, never resumes them. Scheduled supervisor reconciliation discards a stale unpublished certificate stage only against the unchanged active generation, and reports incomplete/complete consent without implicitly selecting material. Confirmed operator Promote and Rollback now persist a single short-lived (600 seconds) exact live selection in the existing retained certificate record, bound to scope/base/candidate revisions, active resource/plan/config identity and native boot. No import-only selection; stale/expired/changed/reboot requests fail closed. The existing scheduled owner stages only approved candidates, waits for all serving consents, rechecks the exact request inside the transition, and finalizes the cohort before scheduler handoff. Live rollback uses a fresh revision and consumes the previous-material slot only on selection. Quiescent commands retain existing CAS semantics. Real isolated two-owner CLI/SQLite/P-256/certificate/socket/scheduler Promote and Rollback tests 2/2 PASS (mocked Nginx/FRPS observation); affected reconciliation/dispatch 3/3 and scope/CLI regressions 3/3 PASS; CLI grammar/catalog/menu/packaging parity PASS. Live exact-scope ACME renewal source is integrated: canonical installed Web generation renders dedicated HTTP-01-only host vhosts on public HTTP, with a separate host-hashed challenge tree (no application proxy or shared MCP token authority). Issuance requires exact ACTIVE journal/config/boot/resource, finalized serving lease cohort and actual local HTTP proof, existing CA policy and external issuance lock. No ordinary frontend write/reload during live issuance. Version-2 issuance receipt fences new admission, exact-host challenge cleanup/recovery never restores frontend bytes; the candidate and optional renewal policy remain nonselectable until supervised approval, all-owner consent and finalization. The existing timer reports pending separately and does not replay expired/changed requests; those require renewed confirmation. First issuance and unsupported live topologies still require quiescence. Local revoke keeps the tombstone and fences the entire shared cohort; actual Scheduler retirement and cold paired-retirement planning preserve ports/receipts until independent absence. Focused HSI scope/legacy ACME 6/6, new vhost/recovery 2/2, native isolated nginx 1/1 (real nginx 1.24.0 loopback nonprivileged port), live auto-renew two-owner SQLite/P-256/material/socket/scheduler 1/1 (mocked CA, installed HTTP and Nginx/FRPS generation observations), revoke/PREPARED cohort fence 1/1, MCP challenge cleanup 1/1 PASS; CLI grammar/catalog/menu/packaging parity PASS. Actual installed TLS continuity, real CA/DNS/timer and revoke absence qualification, downgrade/restore compatibility, Port-to-FQDN cutover and consolidated qualification remain OPEN. Old binaries must not adopt extended lease/journal records. No implicit promotion, no scope-check weakening.

**WP2 certificate operator retry and cancellation:** retrying the exact current live promotion or rollback preserves its original request identity and deadline. A manual import cannot implicitly replace a still-valid selected candidate. Discard/replacement refuses to remove material owned by an exact unfinished native journal; recovery retains control until its existing transition resolves. This is source-level behavior and does not establish installed certificate rotation acceptance.

**Integrated execution packages (owner direction 2026-12-15 — large batches):** Do not treat individual helpers or source commits as finished user-facing milestones. Preserve the source-first order and the distinct release/production approval boundary.

| Package | Scope and completion gate | State |
|---|---|---|
| WP1 — Operational Relay | Complete shared/Direct/Control lifecycle, native Server and Agent service integration, owned ingress and quarantine/recovery, explicit pool configuration and upgrade/restore guard, Windows native CSR/material ACL and child lifecycle (Windows execution deferred by owner). All selected source paths wired, no unreviewed activation. | IN_PROGRESS |
| WP2 — FQDN product | Server TLS activation/renewal/revocation/rollback, verified port-to-FQDN replacement and cutover, new web default with explicit legacy port mode, coherent CLI/Wizard/Bundle and compatibility. All admitted HSI source closed. | PENDING |
| WP3 — Integrated qualification | Audit and freeze combined source; regenerate native artifacts/provenance once; functional/security/platform/install/update/rollback/restore tests and native CI, including selected NRA/OMI/MCP changes. Fix concrete failures and requalify affected gates. | PENDING |
| WP4 — Performance and resilience | Exact candidate meets the [MCP acceptance contract](performance/MCP_ACCEPTANCE.md) (owner 2026-12-25; before that p95 <=550 ms, not reached), worker CPU -30% versus FFI, memory/overload/reconnect, mixed load, 3600-second and planned 24-hour soak. Measure before tuning. | PENDING |
| WP5 — Final user acceptance | Independent OAuth consent/refresh/revoke for four real MCP clients, canonical 116-ID native Full User E2E plus HSI acceptance journeys, two complete same-HEAD PASS runs. Merge/release/production remain separate. | PENDING |

**Large-batch execution consolidation (owner request 2026-12-16):** retain WP identifiers above for historical evidence; execute the remaining work as four large batches, not individual helper milestones.

| Batch | Completion boundary | State |
|---|---|---|
| A — Product implementation (WP1 + WP2) | Independent runtime generations and bounded overlap/drain/recovery, installed Server/Agent lifecycle and Direct/control coexistence, live TLS/ACME activation and renewal, verified Port-to-FQDN cutover/rollback, FQDN-first classified web defaults across CLI/Wizard/Bundle/enrollment, compatibility and install/restore guards. All admitted Linux source paths wired; no premature default or activation. | IN_PROGRESS |
| B — Integrated build and qualification (WP3) | Single consolidated audit/fix, artifact lineage/build, native CI, real installed functional/security/upgrade/rollback/restore and compatibility; exact candidate evidence. | PENDING |
| C — Performance and resilience (WP4) | Measured p95, CPU, memory, overload, reconnect, mixed load and soak against existing targets; tune from evidence. | PENDING |
| D — Final acceptance (WP5) | Four real MCP clients, 116-ID Full User E2E plus HSI journeys, two same-HEAD complete PASS runs. Merge/release/production separately authorized. | PENDING |

Batch A starts with separating accepted connection ownership from shared frontend ownership. Exact scheduler/listener/proxy/lease identity is now pinned for admission and continued transport; a per-lease fence closes that lease's connections and refuses new ones without releasing listeners or durable port ownership. Full-generation retirement is deliberately retained until independent generation journal/resource ownership and overlapping lease handover are implemented. The focused two-lease Unix-socket test demonstrates the scheduler primitive, not installed zero-downtime handover. Continue Batch A to the complete product boundary before consolidated build/CI and tuning.

**Batch A — generation-scoped Web resource checkpoint (2026-12-16):** new staged resource owners derive unique route and TLS termination Unix listener paths from the existing durable transaction identity, rather than publication ID or one global TLS path alone. Rendering, native peer and probe verification, the existing resource receipt, bound frontend journal, exact retirement and prior-boot absence checks carry the same namespace; legacy records without a namespace retain their original path derivation. Focused tests bind concurrent sockets for the same publication and confirm cleanup preserves the other namespace and refuses unreceipted termination paths. This removes a physical listener collision prerequisite; the existing single durable resource ledger, owner lease uniqueness and atomic frontend journal still prevent simultaneous installed candidate/active generations. Continue with integrated multi-generation ownership/lease replacement, Direct, live TLS and FQDN cutover; no default/activation/deployment change and no zero-downtime claim. Old readers may reject extended records; retire/release before downgrade qualification.

**Batch A — verified generation promotion checkpoint (2026-12-16):** schema-3 bound Web journals now distinguish APPLYING (candidate) from ACTIVE (exact verified frontend and durable resource ownership); RETIRING retains the original snapshot for cleanup. Promotion compares worker cohort, review, peer, config bytes, resource record and journal before committing ACTIVE. Resource transfer and scheduler recheck require ACTIVE; the public activation result remains NOT_ACTIVE. Legacy APPLYING records remain readable for recovery, not scheduler handoff. This is a single-generation transaction improvement, not simultaneous generation ownership or parallel lease replacement. Old binaries may reject ACTIVE journals; retire/release before downgrade. Remaining: independent durable generation ownership, bounded predecessor drain and exact same-owner replacement across Server/Agent; then Direct, live TLS and FQDN cutover.

**Owner sequencing update (2026-12-16):** WP1 and WP2 form one large remaining-source implementation batch, not a series of standalone test or tuning milestones. Finish all admitted executable Linux source, public contract and compatibility wiring first; retain incremental commits and only minimal compilation and affected deterministic contract/security checks during construction. Defer integrated build/CI, broad regression, native E2E, load, soak and tuning to WP3–5, with defects fixed from evidence. Windows remains explicitly deferred. Qualification-only selectors must not silently enable 80/443, new-web defaults or legacy migration before the verified activation boundary. No production or release change.

**Current integrated source checkpoint:** Canonical installed Agent payload and shared Agent lifecycle are wired; explicit reviewed lease selection retains ordinary heartbeat and short maintenance barriers. Server qualification selection is now shared across the canonical Allocator, MCP launcher and boot preparation from the optional internal config key `web_relay_qualification_http_port`; absent means no automatic preparation/observer/admission. This is an explicit high-port single443 qualification selector only, not public web activation. The dedicated account still requires explicit provisioning. Source implementation remains open for public 80/443/Direct integration, product TLS activation/rotation/revocation/renewal, reviewed legacy cutover and coherent default-new-web selection; consolidate before qualification.

**WP2 TLS source checkpoint (2026-12-16):** the existing scoped staged certificate store now supports bounded atomic rotation/manual renewal, revision-CAS rollback, local withdrawal with an exact-SAN tombstone, and CLI/menu/status integration. Staged status exposes renewal due/required without claiming automatic issuance. A certificate lifecycle revision is bound into the authoritative web plan to prevent stale lease resurrection on rollback. Live retirement/activation/verified cutover, public 80/443 coexistence, Direct topology, automatic ACME and default-new-web/migration integration remain open; no default activation or deployment.

**WP1/WP2 installed single443 public candidate checkpoint (2026-12-16):** the canonical Server lifecycle now distinguishes the explicit internal `web_relay_public_ingress` selection from the high-port qualification selector. The existing exact installed owner can render IPv4 HTTP/80 and HTTPS/443 with the existing ACME HTTP-01 vhost, private source socket, reviewed plan and durable schema-3 generation journal. Unrelated listeners and port reservations are rejected; retired HTTP Hosts must be absent or rejected by the exact surviving frontend (rather than requiring the ACME listener to disappear). No selector was set on an actual host; no public service, reload, firewall/DNS or default activation was executed. Existing legacy SNI and external-vhost coexistence restrictions are retained, as are the Direct and IPv6 product gaps. Real port-80/443 listener/recovery, ACME issue/renew, Agent-to-origin, active status/cutover and default-new-web acceptance remain open.

**WP1/WP2 existing frontend coexistence source checkpoint (2026-12-16):** explicit installed public single443 candidates now retain the legacy HTTPS SNI map and operator-managed external vhost metadata in the reviewed plan. The existing stream inner hop strips its private PROXY envelope before forwarding unchanged raw TLS to the legacy backend; external HTTPS vhosts terminate on the same private management HTTP listener with restored source and SNI/Host binding. Normal legacy SNI + external vhost rendering also uses one public listener rather than two conflicting TCP/443 listeners. Duplicate authority, infrastructure conflicts and changed legacy/external review are rejected. High-port qualification retains its narrower guard. Actual native coexistence, independent existing route probes, live route edits/retirement convergence and external certificate rotation remain to qualify. Direct preflight identifies its existing FRPS control bind, including the 443 conflict; actual Direct shared topology is not implemented and no automatic mode migration is allowed. No installed change.

**WP1/WP2 managed Agent lifecycle source checkpoint (2026-12-16):** an explicit internal Linux worker selection now negotiates signed owner review protocol v2, eligible only with the exact installed public single443 candidate. It uses the existing one-shot lease, CSR, child and management paths repeatedly after confirmed local retirement, signed revocation and a fresh current review with no retained lease. Normal heartbeat, pause and maintenance barriers remain authoritative. Uncertain writes or local exit retain an unfinished attempt and prevent automatic replay/replacement; on confirmed local stop the owner lock can be released for explicit recovery. Legacy v1 and one-shot qualification remain unchanged. This is an opt-in source path, not a default unit change or deployed product activation. Native reconnect/expiry/rotation behavior, incomplete managed attempt recovery workflow and history retention policy still require integration; Direct shared topology, automatic ACME and migration/default-new-web are still open.

**WP1 managed recovery checkpoint (2026-12-16):** the current Agent owner persists a local-stop receipt after exact child/material retirement. An internal explicit recovery command uses the existing owner, upgrade and synchronization barriers; only a trusted completed local-stop receipt plus an exact acknowledged lease may authorize signed idempotent revocation. A new signed owner inventory must confirm absence before completion. Unknown child/material, changed epoch/owner, foreign lease or ambiguous reservation without an acknowledged lease remain unresolved; an empty snapshot alone cannot fence a delayed reservation. No history deletion, policy or default service selection changes. Cold crashes before local-stop evidence and ambiguous reservation fencing/history compaction remain open. Native recovery qualification deferred.

**WP1 managed reservation fence checkpoint (2026-12-16):** signed review protocol v3 supplies the next Server-owned per-host attempt sequence; v2 reservation and cancellation bind the exact sequence, attempt ID, owner, epoch and plan digest. The canonical registry/SQLite transaction stores one durable high-water record per owner and consumes it atomically with reservation or cancellation; a cancelled/older sequence cannot allocate after release. A cancellation arriving after reservation retires only its exact lease and preserves port quarantine until existing supervised release. Agent recovery of a lost new-protocol reserve response uses exact signed cancellation after durable local-stop evidence, waits for the retained lease to disappear, and never replays reserve. Earlier v1 reservations remain unresolved without exact acknowledgement; v1/v2 review and legacy reserve/revoke remain compatible. No new API operation or policy authority. Actual native transport/restart/restore qualification, cold crashes without stop evidence and local history retention remain open. No deployed/default selection change.

**WP1/WP2 reinstall and exact-host ACME checkpoint (2026-12-16):** reinstall preserves explicit publication-domain, SNI/idle, Fixed TCP and private Web pool and ingress selection settings; structural incompatibility rejects without replacing config, canonical installed writer uses existing quiescence/registry/DB validation and installer rollback. Scoped confirmed issue/renew reuse the existing external ACME lock, DNS preflight, HTTP-01 frontend transaction/recovery receipt and certificate validation, preserving MCP active state and challenge authority. Requires exact assigned enabled HTTPS termination intent and explicit public single443 selection, no retained Relay. Renewal requires exact single SAN and observed revision; no implicit replacement of wildcard/multi-SAN/revoked material. Temporary route restored before staged material CAS; source-only CLI/catalog/menu integration. Automated scheduling, live generation-compatible issuance/rotation, real ACME/NGINX validation and installer/upgrade native integration remain open.

**WP2 scoped scheduled ACME checkpoint (2026-12-16):** explicit issue/renew auto-renew option binds one exact-name scope to publication ID, epoch and existing ACME directory/contact. Existing twelve-hour timer processes due scopes with bounded order count and revision-checked backoff. Manual import/renew without opt-in, rollback and withdrawal remove scheduled authority; changed publication/epoch/CA defer. The existing TLS issuance receipt now fences new Relay admission through atomic staging/compensation: quiescence and receipt creation use the canonical registry lock. Focused fixtures only; scheduled issuance never forces active Relay retirement. Live generation-compatible challenge and certificate replacement, actual CA/NGINX/timer qualification and downgrade handling for the extended certificate record remain open.

**WP2 ACME issuance durability correction:** the existing shared TLS issuance receipt now requires successful directory durability and exact bounded no-follow readback before any temporary frontend write or CA request; recovery rejects ambiguous/duplicate JSON and unsafe record ownership. Receipt deletion must confirm directory durability; after committed MCP material activation a cleanup failure is reported as recovery required, not supersession or a rollback grant. Fault-injection tests exercise both Remote Service and existing MCP issuance/recovery, not installed live rotation or a real CA. The live certificate generation authority commit remains open.

**WP2 managed migration planning page:** one bounded read-only inventory per Managed Host uses canonical individual review in the same Registry/SQLite snapshot. It reports an existing preparation, non-Port/unclassified services, and safe candidate names and exact review digests without exposing internal bindings. The operator can select one candidate through the existing confirmed prepare command, which revalidates the digest and retains the original Port. No bulk reservation/cutover or default switch.

**WP2 Port-to-FQDN migration review checkpoint (2026-12-16):** the read-only Server CLI migration view binds existing exact Port/registry/proxy ownership, publication generation, epoch, policy revision, service/destination selector and candidate hostname/certificate; it detects changed authority and refuses pending or conflicting ownership. Pending creation and migration preview share the canonical hostname allocator; preview never excludes the existing Port alias from collision checks. The candidate has no reservation or exposure. Parallel preparation is now implemented as one explicitly confirmed, durable source-linked migration record: exact review digest, unique FQDN reservation, source ID/generation and selector, frontend/registry/epoch review and optional validated origin fields. Existing Port publication, registry endpoint and port reservation remain unchanged. The canonical plan and signed native Lease lifecycle can review a distinct private replacement transport for the same source ID; public admission requires exact installed proof and the existing Remote Access policy. Owner heartbeat discovery and the existing managed-host CLI expose prepare/status/cancel; cancellation requires verified private Relay quiescence. Preparation/cancellation currently require private Relay quiescence and at most one retained migration; ordinary Port service stays unchanged. Source/registry/dependency drift denies the candidate, and certificate changes affecting a prepared migration are fenced. Focused SQLite/CLI/Lease/policy tests passed; installed parallel runtime, explicit verified final cutover, live cancellation/rollback and exact legacy Agent/registry retirement, default-new-web and complete surface qualification remain OPEN. No port is released or converted by this checkpoint. Ordinary endpoint retirement is now fenced by the retained migration within the existing write transaction: direct publication release, signed Agent delete, queued managed deletion and host removal cannot release the source; ordinary Agent synchronization requires the exact retained Port, not a replacement allocation, and registry reconciliation refuses a missing or foreign source owner rather than releasing the reservation. Disable/revoke are distinct from release. The affected migration/policy, Managed Host retirement, no-churn and upgrade reconciliation suites passed (51 cases); allocator/registry side effects were checked in isolated fixtures, not an installed cutover. Final cutover, exact Agent termination and independent listener absence, rollback and release remain open. The next cutover increment implements a separate audited operation in existing SQLite system_meta without changing the immutable prepared Plan: CLI cutover-review binds exact publication/preparation, settled public Web lease and claim, epoch/boot, active journal/resource and frontend hash. Explicit confirmed REQUESTED expires after 600s; existing live SharedRelayFrontendOwner alone consumes it after current Scheduler, native worker/source boundary, lane and exact journal/SQLite CAS. LEGACY_FENCED denies new ordinary Port callbacks and historical proxy aliases while verified FQDN still uses the existing policy. No automatic reopen on expiry or native lease loss; only unexecuted requests may be cancelled. Source ID, registry, raw Port reservation and plan remain unchanged. Focused tests 14/14 PASS and CLI/catalog/packaging parity PASS (real SQLite, P-256 material/lease and policy; simulated installed journal/worker/Scheduler observations). This does not stop existing raw connections, retire Agent/FRPS proxy, release Port, convert publication or provide live rollback. Those source tasks, restore/downgrade fences and installed qualification remain OPEN before WP2 completion. Next retirement increment: existing nonce-bound management heartbeat negotiates port_web_retirement_v1 only on authenticated HTTPS with an enrolled response key; a typed PREPARE_RETIREMENT is issued only to the matching enrolled owner, exact LEGACY_FENCED cutover and current durable FQDN lease/claim/plan/epoch/boot. Agent checks its identity, original desired local proxy target and reserved port and stores the intent in existing SQLite before acknowledging INTENT_STORED. Server verifies the owner and unchanged intent and stores the receipt, not runtime absence. Duplicate exact delivery/ACK is idempotent; stale or conflicting delivery does not authorize a stop, lost receipt is retried without suspending otherwise healthy Relay. No shell payload, registry release, Agent desired-state edit, actual proxy termination or existing-stream drain. Native retirement execution source is now wired: the current installed Web owner must recheck the exact native scheduler, frontend and lease after the stored Agent receipt before granting a bounded, nonce-bound EXECUTE_RETIREMENT. The Agent persists a sticky exact local suppression guard before any runtime file write; the existing per-proxy Linux supervisor and ordinary desired-runtime renderer refuse to recreate that canonical proxy or historical alias. The scoped retirement path updates only the target projection, never requests a shared frpc restart, and checks fresh exact config/invocation and unchanged sibling process identities. Ambiguous delivery or file failure retains the guard; the authenticated AGENT_PROXY_ABSENT result is a local observation, not Server absence. The reviewed FQDN plan tolerates only the two legacy operational status fields after the durable execution grant; structural selector, generation, enabled state, frontend, registry and reservation remain exact. Ordinary re-publication and stale-port release are denied. The implemented process-level test uses local child fixtures; the integrated control/management fixture simulates native supervisor receipts. Main single443 FRPS registration/drain source is now integrated: the stock installer registers NewProxy/CloseProxy in the existing Access plugin; Direct retains its previous callback surface. The canonical systemd prestart initializes a root-only boot/invocation/config/binary-bound /run registration journal; qualified exact FRP v0.71.0 executable identity and native process-owned callback socket are required to count permits before registration and post-removal CloseProxy notifications. A retained LEGACY_FENCED source denies canonical/historical aliases, the reserved numeric Port and ambiguous dynamic TCP/UDP requests; ordinary raw registration of FQDN identities is denied. No new administrative listener, credentials, forced FRPS restart or Go patch. Lost/failed registration, unmatched or malformed history, unqualified generations and journal bounds withhold independent absence rather than infer it. Independent observation additionally requires exact retained SQL ownership, zero relevant unresolved registration permits, empty IPv4/IPv6 TCP/UDP local-port socket inventory, dual-stack bind check and unchanged native generation/config/binary/journal. It records a historical Server absence receipt, never release authority. A detached same-ID finalization review now projects the canonical FQDN row, incremented publication generation/revision and released SQL reservation inside a rolled-back savepoint; exact prior/successor route, original private port, unrelated topology, full serving lease cohort and release candidate are bound. No actual Registry/SQL release or live change. Focused actual official FRPS/frpc fixture verifies NewProxy/CloseProxy behavior, native callback socket ownership, forged-close denial, unrelated sibling continuity, and same-Port re-registration denial; systemd identity is isolated in that fixture. Finalization consent source is now integrated over the existing enrolled, nonce-bound HTTPS status/promote transport (protocol v6), gated by the historical independent Server absence record and exact current installed native frontend/scheduler/cohort. The opaque candidate binds prior/successor plan, complete lease cohort, projected bindings and each projected effective-scope digest through the detached review digest. Each effective policy scope changes only the reviewed publication generation and global plan digest; original signed scope, private ports, target, selector, claim and enrollment remain unchanged. Each live managed Agent consents once per exact candidate; the native owner retains only its current exact cohort of receipts in memory, with no replay after owner restart. Missing owner, changed claim/plan/binding or stale native observation rejects authorization. No ordinary polling on sessions without a retained finalization candidate. Consent is AUTHORIZED_NOT_ACTIVE; no activation, scope adoption, revision or registry mutation is performed. Focused HSI and Agent lifecycle tests verify real P-256 request signing/response HMAC and replay rejection (isolated nonce/registry adapter), projection, changed/partial cohort denial and lost response one-shot behavior. Native finalization intent and resource/journal validation now bind the exact prior and successor generations, all-owner consent, independent fresh FRPS absence, worker receipts and immutable wire scope. An installed-owner-only detached stage projects only the reviewed legacy SNI removal and stages successor resources without reload or FD transfer. PREPARED/COMMITTED lease-authority transformations and canonical effective-policy-route consumers are implemented; PREPARED and stale scope fail closed. A wire lease carries at most one Port finalization authority; subsequent finalization/certificate migration requires ordinary lease rollover. Existing committed certificate authority is retained as predecessor evidence. The generic apply path expressly refuses this detached candidate. The dedicated installed-native apply owner is now wired to the existing rolling frontend transaction and scheduler handoff (internal entry only; no automatic dispatch). Exact ACTIVE native proof and a fresh independent FRPS observation precede a single SQLite revision that converts the same publication ID and retains all PREPARED lease authorities plus a durable numeric Port hold. A second operation confirms the exact durable Journal and COMMITTED cohort; allocator and ordinary registry writes, main FRPS registration, upgrade reconciliation and maintenance preserve the hold even if the private lease disappears. The original registry projection remains owned, and no Port is returned. SQLite conversion, injected precommit rollback, missing journal receipt rejection, effective policy admission and retained quarantine are covered by an isolated DB fixture with synthetic native receipts. Dedicated numeric release source now checks independently reaped predecessor workers/resources and fresh main FRPS registration/socket absence; persists REGISTRY_RETIRING exact projection CAS, retires the live registry and legacy mirror durably, re-observes absence, then commits RELEASED while retaining the retired-name tombstone. Uncertain writes keep numeric quarantine; exact original or absent registry projection is recoverable without reverting unrelated changes. Cold recovery preserves all old worker start identities and resource digests in SQLite before the frontend journal is cleared; exact clean native retirement and requalification authorize recovery without reviving a prepared lease. No automatic installed release dispatch is enabled. Isolated real registry/SQLite fault-injection tests verify partial commit recovery, cold ledger progression, old-name denial and legitimate numeric reuse; native observations are synthetic. Agent v6 now adopts only an authenticated committed selection matching its own one-shot consent and the prior effective plan; v5 remains a distinct certificate-only observation, and replacement intent retains both ordered selections without changing the original wire lease. Signed heartbeat requests exact locally armed retirement intent digests and returns owner/epoch/same-publication RELEASED receipts only after numeric release. The Agent atomically retires the local Port row, stores the FQDN catalog projection and retains the original sticky name guard; released numeric endpoints can be reused independently, stale enrollment and TOML cannot revive the name. Isolated tests cover owner and MAC binding, cold and live handoff, repeated receipt, stale name suppression, numeric reuse and v5/v6 chained rollover. The selected installed HTTP-80 native lifecycle now dispatches exact complete v6 consent through detached stage/apply and, only after independent predecessor reaping, registry retirement; cold-confirmed quarantine is reconciled before new qualification stages. Legacy fence and unresolved numeric hold defer competing certificate/replacement operations without disabling ordinary signed status, renewal or revocation. Proven unchanged pre-effect failure permits exact detached discard; uncertain native journal/worker/SQLite handoff enters paired quarantine. Dispatcher tests and isolated SQLite/scheduler/stock Go FRPS regressions pass; this is not an installed release observation. WP2-B source dispatch is implemented; actual installed apply/release and cold recovery qualification, WP2-C Live Rollback, restore/downgrade fences, installed startup proof and installed qualification remain OPEN. No installed or release qualification claim.

**WP2-C restore protection checkpoint (2026-12-17):** ordinary Server restore requires identical settled RELEASED Port history and linked historical FRPS absence; stale, foreign, incomplete or unresolved transition history and resurrected retired Port reservations are rejected. DB-only restore refuses transition-bearing state because it cannot reconcile registry ownership. Independently reused numeric Ports remain eligible. Installed capability with missing or corrupt live history fails closed. The existing supported Server/Agent source and bundle update preflight and staged payload/rollback compatibility checks at this earlier checkpoint required Port transition floor 10 when migration authority was retained (subsequently superseded by floor 11). Older payloads are refused; missing or unreadable history on a floor-capable installation is not an empty history. Late Agent RELEASED handoff across Server epoch rotation now negotiates epoch-bound receipt v2 over authenticated lifecycle: the original retirement epoch, intent and release digest remain immutable; the current epoch and same-ID FQDN projection are bound to the authenticated heartbeat. Legacy Agents receive v1 only in the original epoch, stale/newer conflicting cache is not overwritten and name suppression remains sticky. The internal read-only rollback review now distinguishes LEGACY_FENCED (retain exact existing reservation, distinguish retained Agent execution) and RELEASED (explicit proposed new numeric Port, reject current SQL/registry/infrastructure/private-relay conflicts even for the historical number). It binds the current generation, owner enrollment, selector, history, plan, configuration, registry and frontend digests under the existing lifecycle/registry/SQLite authority; it does not reserve, authorize native apply or clear a sticky fence. The next compensation preparation batch persists a bounded generation/epoch/nonce-scoped rollback intent (10-minute validity) and a non-executable Agent observation (not armed, armed, or adopted RELEASED), delivered only through negotiated authenticated lifecycle. Request CAS rechecks current owner enrollment, exact registry/SQLite/source/selector/plan and new generation-specific 32-character proxy identity; stale/expired requests and changed acknowledgements are rejected. Cancellation removes only this non-executable request; old guards/history are unchanged. Existing selected native owner observes current live scheduler/cohort or cold verified frontend, and independently checks exact candidate Port plus old/new alias absence in the FRPS registration journal and dual-stack kernel socket/bind inventory. Prior in-flight retirement grant and missing Agent retirement result defer readiness. Native observation is point-in-time, NOT_ACTIVE, not an allocator reservation or execution permission. The durable reserve-only transaction is now implemented on the existing selected native owner: explicit internal digest dispatch first commits an exact SQLite numeric claim + PREPARED quarantine, retains the original claim for LEGACY_FENCED, or allocates the reviewed fresh number for RELEASED (no candidate service). The allocator uses dedicated mirror-first/live registry CAS, reserves only the numeric slot, independently re-observes FRPS absence and confirms the same native authority before RESERVED. Both halves preserve unrelated registry edits; ordinary writers cannot cross either half, reuse the number or create the candidate proxy. PREPARED/RESERVED/ABORTING quarantine survives process loss and request expiry; explicit reserve-only abort uses fresh native proof, removes only the new RELEASED numeric claim or retains the original fenced claim, and never clears old guards/history. Exact held SQL claim is distinguished from unreceipted reservations by the existing serving FQDN plan/read-only release projection; ordinary edits/cancel and restore still fail closed. Existing maintenance and competing finalization respect quarantine. Internal reservation/recovery/abort are not automatically triggered by a review, are NOT_ACTIVE and have no public mutation CLI or grant. Focused actual SQLite/registry file tests with synthetic native observations demonstrate mirror/live and final commit faults, stale revision, competing allocation denial, expiry recovery, abort and unchanged FQDN plan. A separate exact RESERVED-generation stage now persists the detached successor Registry service and same-ID SQLite publication projection (disabled, no live writes) with a bounded 120-second challenge and current native observation. Signed HTTPS lifecycle negotiates generation staging; Agent verifies local retirement/FQDN state and the exact retired target, derives a one-proxy native draft from canonical transport, and retains an ECDSA-signed candidate/configuration digest. The Server verifies the enrolled public key and exact stage/epoch/generation; renewal is explicit and fresh-proof-only, stale/foreign/replayed observations fail closed. Ordinary Agent auto-restart rejects the detached configuration marker. Native pinned frpc verify passes on isolated drafts; staging itself grants neither FRPS registration nor Remote Access. Explicit selected-owner authorization now persists an exact, one-shot registration grant (at most 60 seconds) bound to the signed stage acknowledgment, current native FRPS process identity and journal, generation, epoch and held Port. The Agent retains a separate domain-bound ECDSA registration proof and renders a detached candidate with verified-TLS configuration required. The tracked native NewProxy callback validates this proof, scope, enrollment, exact live authority and current journal before durable one-shot permit; replay, group registration, changed process identity and expired grants fail closed. Candidate data admission remains denied even through an ordinary SQL mapping. Grant drain and fresh native absence are mandatory before abort; old historical guards remain immutable. Focused fixtures cover the signature, grant, synthetic native callback identity and journal gates, replay and unchanged serving plan; pinned frpc verifies the signed draft without launching it. The dedicated one-shot native Agent child path is now connected to authenticated lifecycle delivery and the installed canonical supervisor. SQLite retains a boot/invocation-bound pending launch and consumes it before spawn, never rearming on retry/restart; only the exact current root-owned systemd supervisor with control-group cleanup may launch the detached child under the existing upgrade/sync/runtime locks. Canonical transport and trusted CA, enrolled key, retirement guard, config and process identities are revalidated. Separate candidate process, private config and status are excluded from ordinary runtime readiness/auto-restart; lost authority, session loss, changed inputs and absolute/monotonic expiry stop only the candidate. Fresh signed child RunID/identity receipt is delivered through existing authenticated lifecycle; selected native owner independently observes unique current journal permit and FRPS-owned listener and compares the Agent RunID. This is NOT_ACTIVE evidence, not native inventory or data admission authority. Focused native loopback qualification uses pinned FRP 0.71.0 with disposable TLS, actual NewProxy metadata/RunID, listener and CloseProxy; installed systemd execution and end-to-end serving adoption still require qualification. The selected native owner now executes an actual disabled successor Registry projection with an exact SQLite effect ledger (APPLYING, REGISTRY_COMMITTED, REVERSING). Fresh correlated native journal/listener and enrolled child proof, current authority and exact reserved endpoint are required before the mirror-first/live CAS and again at commit. A distinct internal Registry service label never revives the historical logical name. LEGACY_FENCED moves the exact original service record to the new disabled identity; RELEASED creates only the reviewed new disabled identity. Ordinary registry writes preserve the exact side already committed, and existing FQDN review reconstructs only the validated predecessor for the retained effect; the canonical published_services row, old guards and data DENY remain unchanged. Partial mirror/live/SQLite commit failure retains the effect and quarantine; reversal requires original grant drain, fresh native absence and exact predecessor, then restores both registry halves before removing the effect. The normal reserve-only abort cannot skip an outstanding effect. Active rollback heartbeat cadence is capped at 2 seconds only while authenticated progress is present (ordinary idle cadence unchanged). After REGISTRY_COMMITTED, the selected native owner can now issue and renew a separate NOT_ACTIVE continuation lease for the already-consumed child. Every lease is at most 60 seconds, capped by the original reviewed stage expiry; original registration authority is never extended or delivered with adoption. Fresh signed child identity and independent exact native journal/RunID/listener observation are required for issuance and renewal; the Agent persists a sequence-linked lease only while the exact previous process is live. The supervisor extends only that child’s absolute and monotonic deadlines before expiry, never restarts or revives it. Authenticated heartbeat carries the separate lease and a domain-bound signed applied-child receipt, with exact idempotent readback, no implicit renewal, and withdrawal on management loss. Reversal waits for both registration and adoption lease drain plus fresh native absence. Existing FQDN plan, canonical SQLite publication, historical guards and candidate data DENY remain intact. This continuation contract is bounded pre-cutover, not permanent serving adoption. The selected owner now reviews an exact same-ID disabled Port successor using a real SQLite SAVEPOINT (always rolled back), tied to the acknowledged adopted child and fresh independently correlated native proof. The review projects precisely one Publication/metadata change and Web route subtraction; all other routes, external topology, bindings and signed wire scopes remain unchanged. It classifies empty cold, last-route removal and mixed live cohorts, retains unaffected lanes and their original wire ports, and marks a route-empty lane for independent drain/reap rather than constructing an empty serving scope. The review does not alter history, revision, leases, Registry, admission or native frontend; actual commit must preserve immutable retirement records and obtain exact affected-owner authority. An explicit selected cold-owner stale-epoch recovery now reverses a disabled Registry effect and withdraws its reservation only against the exact new Server epoch, unchanged predecessor and enrollment, empty private lease inventory and fresh main FRPS absence after all old registration/adoption deadlines drain. Existing REVERSING/ABORTING CAS states survive partial failure; the old epoch never authorizes forward effects. No new persistent record format or capability floor is introduced. Live same-ID SQLite publication switch, permanent serving authority/restart recovery, exact RunID/Remote Access admission, native frontend switch/cohort consent and installed qualification remain open, followed by FQDN-first surfaces.

**WP2-C rollback Publication consent checkpoint (2026-12-17):** the detached successor review now binds the selected child/native identity, both plan digests, complete serving cohort, per-lane retain/retire and quarantined wire ports, and successor bindings. Distinct v7 signed status/promote consent shares the existing enrolled ECDSA/nonce/response-MAC authority with v6 but cannot reuse a forward finalization receipt. Explicit native selection and exact re-observation before/after authentication and retention; all current serving owners must agree, no cold empty-cohort activation. Managed Agents discover only pending adopted rollback with current serving lease, request an exact candidate once, consume ambiguous delivery, and never change their original/effective serving plan from v7 status or consent. No new persistent format, no floor change, no native/SQL publication switch, data admission, permanent Agent authority, or installed qualification. Next: wire the selected consent cohort to the actual native frontend and same-ID SQL commit; retain immutable retirement history, exact RunID/endpoint policy admission and permanent Agent recovery. Existing freeze rule remains.

**WP2-C cold canonical Publication checkpoint (2026-12-17):** explicit selected RELEASED predecessor only, no live Web cohort or frontend journal/resources. Independently re-observe exact cold Nginx generation/workers, adopted FRPS child and enrolled signature, registry/mirror CAS, and same review digest inside lifecycle/allocator ownership. The actual SQLite transaction commits the same publication ID, next disabled Port generation, metadata, existing numeric claim and immutable preparation receipt together; keep prior RELEASED tombstones and rollback hold/effect/adoption fences intact. Desired enabled FQDN intent is not actual serving authority. No registration replay, data access, or Port release. Pre-publication withdrawal and old-epoch compensation cannot act on a committed preparation. Explicit post-commit recovery review validates exact disabled successor, current epoch, drained old grant/adoption, fresh cold native frontend and independent candidate absence; historical receipts do not authorize new runtime. Recovery observation is read-only, not a permanent serving grant. New durable record requires transition floor 11 (supersedes floor 10); ordinary restore and old payloads refuse it. Live native successor, immutable fenced history archive, effective retained lanes and exact RunID/endpoint admission, permanent Agent authority, and actual recovery activation remain open. No installed or release qualification.

**WP2-C live rollback native intent and lane authority checkpoint (2026-12-17):** exact v7 all-owner consent binds a separate LIVE native intent to before/after route reviews, adopted FRPS child identity, control reviews, resource digests/socket generations and independent non-overlapping native worker commit. Per-lane PREPARED and COMMITTED transformations preserve the original signed wire scope, material and every private Port; a retained owner subtracts only the selected publication from the effective scope, an empty lane becomes RETIRING and cannot serve. The durable SQLite lease reader validates receipts and quarantine inventory, and public native observation reviews only retained effective routes while still checking the original wire listener set. Signed v7 committed status is adoptable only by a live Agent that previously attempted that exact consent; older v5/v6 status cannot overwrite the adopted successor. Restore and updater fail closed even on an orphan new lane receipt; floor 12 supersedes 11. These are source/fixture contracts, not an installed native transaction: the actual resource staging/journal writer and reader integration, same-ID LIVE SQL writer/immutable fenced-history archive, paired journal confirmation, last-route cold retirement, scheduler handoff and permanent Port/Agent authority remain open. Do not persist the new LIVE lane set or enable data access before that exact installed owner and transaction exist. Existing cold commit and prior rollback preparation remain unchanged.

**WP2-C retained-lane native/SQLite transaction checkpoint (2026-12-17):** separate rollback resource, journal and immutable retained predecessor schema; exact v7 all-owner selection flows through internal detached resource staging, installed native ACTIVE proof, same-ID disabled Port SQL conversion with immutable archive of LEGACY_FENCED operation records (RELEASED tombstones unchanged), atomic PREPARED cohort, durable journal receipt and COMMITTED effective lease cohort before scheduler handoff. Shared durable publication receipt now binds every rollback lane; orphan or changed receipts fail closed. Original wire ports, numeric claim and historical proxy fences remain intact. The internal native stage/apply path is restricted to LIVE with every lane RETAIN; empty-owner and last-route retirement require a separate drain/reap transaction. No automatic installed dispatch or permanent Port admission is enabled. Ordinary installed recovery/prestart refuses retained reverse journal authority before mutation until the dedicated recovery transaction exists; no replay of an expired child grant. Transition restore/update floor 13 supersedes 12. Isolated SQLite savepoint fault injection and real journal/resource record file readback exercise both LEGACY_FENCED archive and RELEASED retention with synthetic native/adoption proofs. Actual installed reload, scheduler continuity, retired-lane cleanup, permanent signed Agent/RunID serving, restart recovery and Direct remain unqualified. Finish these existing P0 items before enabling dispatch or claiming live rollback complete.

**WP2-C native reverse retirement/recovery checkpoint (2026-12-17):** the actual installed prestart and running recovery paths now retain a shared SQLite reverse recovery record before rewriting the frontend journal. The record binds the exact hold, native intent, optional canonical SQL preparation and durable journal receipt, all published resource digests, boot-scoped predecessor/current worker identities, and the complete RETIRING cohort; no old grant can be delivered or reconfirmed. APPLYING without SQL, SQL_PREPARED_LIVE without journal commit, and JOURNAL_CONFIRMED_LIVE remain distinct. A fresh clean native generation, independent PID/start and socket/material absence, negative route verification and exact journal readback are required before recording COLD_RETIRED and clearing the frontend journal. Locally owned runtime teardown receipts are persisted before journal removal; unknown rebooted FRPS children remain quarantined rather than treated as absent. PREPARED lanes cannot be released until this durable cold proof exists, and ordinary release still requires exact runtime retirement and free-port evidence. After the entire old private cohort is independently gone, the existing selected cold recovery observer can review a disabled LIVE successor using the retained retirement digest and fresh current epoch, registry and main FRPS absence; it still issues no serving grant. Same-boot prestart with unknown uncommitted worker cohort remains fail closed unless previously observed by a live owner. Ordinary withdrawal of interrupted pre-SQL reverse remains guarded pending an explicit recovery transaction. Floor 14 supersedes 13. Focused SQLite fault-injection and serialized native journal fixtures cover all three crash phases and prior-boot prestart, absent/changed receipts, missing lanes, retry and unchanged numeric claims; installed effects were not exercised. No automatic installed reverse dispatch, empty-owner or last-route transition, permanent Port/Agent authority or release qualification.

**WP2-C partial-cohort reverse retirement (2026-12-17):** internal LIVE reverse now supports an owner whose final Web route disappears while other owners retain routes. Version-2 native intent derives the exact control SNI and settled-anchor subtraction from the same v7 all-owner review; v1 historical receipts remain readable. The existing native resource/render/apply and worker-overlap transaction verifies surviving controls and removed SNI before SQL confirmation; retained lanes keep signed wire identities and new effective routes, empty lane is RETIRING. The existing supervisor reconciler excludes only that exact empty lane from the ordinary stale-cohort shutdown, independently reaps old workers/resources and local FRPS/callback/material, records runtime retirement and releases only its free private ports via the canonical allocator transaction. The same transaction archives the complete historical retired lane in the shared publication receipt; later recovery accepts a missing lane only with that exact release archive, and negative SNI probes retain its name. Numeric compensation Port stays disabled/fenced. Restore floor 15 supersedes 14. Actual SQLite/file journal fixtures, supervisor method with mocked native evidence and affected native-generation regression cover retained sibling, separate empty owner, missing/forged receipt, previous workers/paths/occupied ports and unchanged unrelated scheduler, recovery after partial release. No installed effects exercised. LIVE_LAST_ROUTE, permanent Port/Agent authority, fresh authenticated restart recovery/unknown FRPS teardown, explicit dispatch and Direct remain open; no auto-dispatch or qualification claim.

**WP2-C last-route native retirement and selected dispatch (2026-12-17):** the existing selected rollback execution now distinguishes COLD, LIVE and LIVE_LAST_ROUTE by the exact retained hold, registration-grant and review digests. A plain observation never dispatches. LIVE_LAST_ROUTE persists a separate version-2 publication receipt with all-owner consent, prior active Web/control/resource/boot-scoped worker evidence, and atomic RETIRING lease fence before any native teardown. It reuses canonical installed frontend retirement, preserving the selected predecessor across a clean-byte retry/prestart, recording fresh cold frontend/resource absence before clearing the journal. The same selected owner can commit the same-ID disabled Port only after exact current clean native/registry/enrollment/plan proof and durable local runtime retirement with free private ports. Old bounded registration is not replayed; historical adoption/consent is validated without treating it as live admission. Canonical SQL stores immutable fenced history or RELEASED tombstone and retired lease receipt; the ordinary allocator releases only independently retired free private ports after commit. No old candidate data authority, numeric claim release, or implicit reactivation. Unknown private FRPS teardown remains quarantined; missing journal before cold proof fails closed. Floor 16 supersedes 15. Existing explicit internal dispatch also connects mixed LIVE stage/apply and historical readback without repeating effects. Real signed fixture/SQLite commit fault/clean journal retry and dispatch seam tests cover source, not installed effects. Permanent signed Agent/RunID Port serving, fresh authenticated new child recovery and pre-SQL withdrawal, unowned cold FRPS proof, Direct and qualified FQDN default remain open.

**Batch B operator endpoint inventory:** the global and per-host managed service lists now suppress the raw legacy Port connection hint after the exact original Port admission fence. They show LEGACY_FENCED while accepted streams may still drain, or PORT_STATUS_UNVERIFIED when the retained record cannot be validated. A pre-fence request does not change the legacy address or health view.

**Batch B operator cutover status:** the existing managed-host migration status now remains readable after same-ID SQL conversion consumes the original preparation. It distinguishes a quarantined legacy Port from a recorded release, including native journal confirmation and cold recovery, and shows the current publication mode/FQDN separately. This is durable lifecycle evidence, not current serving, numeric Port availability, or permission to switch defaults.

**Product-wide source reconciliation (2026-12-17):** Agent CLI show/detail/set/unset and Wizard discover authenticated Server-created pending FQDNs before local synchronization; read-only display leaves the cache/revision untouched, reviewed edit/cancel binds exact epoch/ID/generation, and unavailable/legacy catalogs preserve retained state. Enrollment-generated Service Objects retain explicit HTTP/HTTPS application metadata without inferring from ports or changing existing definitions; retained FQDN identities suppress historical Port seed/runtime resurrection and conflicting canonical rows fail closed. Windows CLI source follows the same discovery/review contract. IE/AP installation and customer CONNECT Proxy/Zero-Touch source is already integrated through #344/#347; NRA request-slot/DB-replacement fixes and #360 ingress ownership/worker checks are present, not duplicate implementation work. Focused Linux regressions: 109 PASS, 2 SKIP; Windows fixture could not start on Linux PowerShell because existing FrpCrypto helper compilation failed (SYSLIB0057/CS0234). No Windows installed qualification, no new Web default activation, no installed or release change. Remaining actual serving/cutover/rollback, Direct integration, default-new-Web source and installed qualification remain open.

**Windows source compatibility correction (2026-12-17):** Resolved the modern CLR certificate-constructor compilation error using the certificate-only loader when available, retaining the existing older CLR path. Compiler error text is no longer treated as proof of successful type loading. Linux PowerShell 7.6.5/.NET 10.0.11 crypto/signature/HMAC, public-certificate DER/no-private-key/malformed-input regression and Publication CAS fixture passed. This resolves the source-fixture compilation blocker, not native Windows installation/DPAPI qualification. No ACL, authentication-policy or new Web default activation.

**HSI product workflow checkpoint (2026-12-17):** existing Agent and managed Server Remote Service Wizards now offer an explicit pending-FQDN review for ordinary TCP, including unclassified legacy objects, with an explicit per-publication HTTP/HTTPS choice when metadata is absent/non-Web. No inference from a port or name; shared Service Object remains unchanged. Agent review/cancel performs no local projection refresh; Apply uses existing epoch/publication/selector CAS. Windows source follows the explicit choice and pins the Port selection in its CLI dispatch. Python and Windows Agent Bundle export pins existing Port publication mode, and Python normalized plans retain an explicit Port field; historical omitted-mode Bundles remain accepted without reinterpretation. Existing Server managed-services and per-host remote-services show canonical read-only FQDN prerequisite diagnostics, matching exact publication ID, owner, generation and hostname; status remains PENDING_INGRESS, never a health or native activation assertion. Focused tests cover explicit legacy TCP classification, cancel/no mutation, mode-preserving export/reapply, missing certificate and stale readiness, existing classified wizard, application intent, strict Bundle, fresh catalog and draft fidelity. Linux PowerShell Bundle parity passed; actual Windows wizard/native execution unqualified. Automatic FQDN defaults and Direct/public native qualification remain gated.

**WP2 Agent Bundle cancellation and rollback:** pending Web and Port absence can explicitly name their publication mode in Python and Windows Agent Bundle planners. An FQDN cancellation remains bound to the signed live catalog and exact existing CAS; an opposite kind fails review and is not selected as a replacement target. Generated Linux Agent rollback tombstones retain the observed kind, preventing mode reinterpretation between rollback export and review. Other absent-state validation and historical mode-less Bundles remain unchanged.

**WP2 exact Bundle rollback baseline:** Linux Agent/Server ConfigurationBundle export captures local rows and source revision in one SQLite read snapshot. The rollback review uses that captured revision instead of silently adopting a newer edit; the CLI refuses stale no-op or mutating results before confirmation. Ordinary export may retain cached pending-Web display, but rollback with known pending FQDNs requires a live authenticated Server catalog.

**WP2 signed Agent rollback inventory:** Linux system rollback now retains the complete, authenticated per-Agent pending Web snapshot in memory from comparison export through confirmation and final commit. Any Server-only addition/removal/change (including from an initially empty supported catalog) invalidates the review. The final check permits only names written by this exact rollback to differ, using existing per-publication acknowledgements and CAS; late conflicts use existing exact compensation without claiming distributed transaction isolation. No wire format, access policy, default, or installed activation changes.

**WP1 operator pool review:** Server set/unset pool commands accept positional `review` for a nonmutating evaluation under the exact Registry, SQLite and transition ownership locks used for apply. Review returns current/proposed pools, no apply, and no live listener proof. The ordinary apply rechecks current authority; review is not a reservation, activation or permission change.

**WP1/WP2 Port ownership through transition:** private Relay pool changes, qualification listener configuration, allocation and public Web preflight now consume the validated Port transition quarantine alongside Registry and ordinary SQL ownership. A numeric Port whose Registry entries have been removed but whose native retirement is not committed remains unavailable. Completed release history does not continue reserving a Port; ordinary pool/range/listener rules still apply. This is configured ownership evidence, not installed listener or Direct/control acceptance.

**HSI topology ownership and qualification checkpoint (2026-12-17):** Remote Service certificate preflight now reports configured Direct control/management endpoints, published and Fixed TCP range collisions, and exact configured 80/443 conflict classes from one shared Registry/SQL/external-backend ownership calculation also used by the existing installed public Web guard. The operator view independently rereads Registry and configuration, reports unavailable on missing/malformed/changed authority, and distinguishes NO_CONFIGURED_CONFLICT from live listener proof (NOT_TESTED). No owner names, registry service IDs, credentials or raw configuration in this projection. Existing Direct/single443 installed activation, source boundary, TLS and control routing gates remain unchanged. Direct native shared-front-end/control coexistence is still open; no automatic migration or FQDN default. Focused SQLite/fixture and certificate/Direct regressions passed. Prior Windows pending-web suite timeout was resolved by a bounded 300-second native Linux PowerShell rerun, exit 0; this is source-fixture evidence, not Windows installation qualification.

**HSI FQDN-first new Web service checkpoint (2026-12-18):** the Server catalog advertises `pendingWebFqdnFirst` only when an explicit Server publication domain is configured. A bare new Remote Service request (service and enabled, optional destination; no explicit publication, hostname or Web field) defaults to a pending FQDN reservation only when the Service Object is explicitly classified TCP with http/https application intent, the name is new, and support is confirmed: the Server decides locally on the managed-host CLI/Wizard path, and the Agent CLI/Wizard/Bundle paths require the authenticated catalog flag, no existing Agent Port definition and no Server-owned name. Any failure to confirm support (offline, legacy Server, missing domain, unclassified or non-Web object) keeps the legacy Port behaviour; explicit `publication port` is unchanged and existing Port services, endpoints and snapshots are never migrated or re-defaulted. Web intent is never inferred from a port or a name. The Windows Agent has no pending-FQDN write protocol and remains Port-only. The Wizard asks one explicit FQDN/Port choice for such new services. Certificate issue, renew, import, promote, discard, rollback, withdraw and recovery call paths were audited against the existing CLI, menu, timer and start-up recovery entry points; no unconnected path was found, so none was re-implemented. Evidence is local source and fixture tests only; real Direct/single443 coexistence and live supervisor traffic remain NOT_RUN.

**WP2-C cold private runtime recovery (2026-12-17):** the existing Server supervisor can reclaim a retired material-issued but never-claimed lane after current exact frontend exclusion and private port absence. Child-start claims precede every Server material path/callback/FRPS start; a missing claim is not treated as absence when a local lane, direct listener or SNI remains. New installed claims may retain native boot identity (domain-separated host digest and kernel boot ID), obtained only from the canonical Allocator owner and verified root-owned volatile /run mount. A cold owner can create the existing durable retirement receipt after same-host, same-epoch reboot proof, no local/scheduler/workspace ownership, current exact frontend/source-boundary exclusion and free ports; then the canonical allocator reclaims the lease. Same-boot, legacy claims without proof, wrong host/epoch, leftover workspace or occupied ports stay quarantined. No process kill, material cleanup by inference, registration replay, data admission, or numeric compensation claim release. Existing last-route and rollback cold retirement gates still control release; newly proved receipt can complete their private teardown prerequisite. Restore floor 17 supersedes 16 for new retained native boot claims or transition history. Actual SQLite and supervisor fixture regressions passed, not real installed reboot qualification. Permanent Port serving/Agent signed restart, interrupted pre-SQL withdrawal and Direct control coexistence remain open.

**WP2-C interrupted pre-SQL withdrawal (2026-12-17):** explicit cold rollback abort or new-epoch recovery can now finish an interrupted mixed frontend transition only after the durable COLD_RETIRED record has no SQL preparation, the complete private lease cohort has been retired and released, old grant/adoption deadlines have passed, and the current native frontend/source/worker/registry/enrollment/epoch and candidate absence are independently verified. Atomic WITHDRAWING ledger preserves the original reservation, signed generation/child/adoption, disabled registry effect and native recovery receipt before removing the active recovery marker. It forbids forward staging, registration, renewal and generic withdrawal; the selected cold owner alone resumes the existing mirror/live reversal and numeric reservation abort CAS, with fresh current native proof on each attempt. A terminal WITHDRAWN history is keyed by the original intent digest, survives restore equality checks, and provides historical dispatch readback without repeating effects. Original publication/metadata and legacy retirement guards are not rewritten. Post-SQL recovery remains on its dedicated disabled-successor path. Restore floor 18 supersedes 17. Signed adoption/real SQLite/real Registry failure-injection tests cover interrupted mirror writes, final SQL failure and epoch rotation; mixed native journal validation and dispatch tested separately. No installed mutation, permanent Port admission, or Direct activation.

**WP2-C committed Port restart handshake (2026-12-18):** the existing explicit cold recovery review remains read-only; the selected internal owner may separately request a bounded new-epoch restart observation for the exact committed disabled Port preparation. The selection reuses fresh independent native absence, current cold frontend, drained historical grants, exact registry/mirror and enrollment, and canonical SQL/plan ownership. One current 120-second random challenge binds the original publication, historical stage/candidate, current epoch and preparation; a lost response can read back the identical request and acknowledgement, while changed native generation cannot inherit an in-flight challenge. The existing enrolled HTTPS lifecycle and required response MAC transport deliver only the selected owner's request. The Agent validates retained signed stage and registration history, retirement guard, withdrawn launch records and exact detached configuration, signs a domain-separated observation with its existing identity and retries only the same receipt. The Server verifies the current enrolled signature and original configuration digest, stores the receipt, and withholds stale/foreign/expired selections. No runtime configuration write, old-grant delivery/replay, FRPS registration, permanent serving authority or data admission. The new records are unresolved transition state for ordinary restore and require compatibility floor 19. This closes the fresh restart review/acknowledgement source path only; the separate fresh native registration/RunID correlation, permanent signed serving authority and existing Remote Access evaluator integration remain unfinished. Direct topology and qualified FQDN defaults remain open.

**WP2-C native endpoint correlation increment (2026-12-18):** the installed candidate observation now requires the canonical public wildcard bind in the actual observed IPv4 or IPv6 socket family, in addition to exact current FRPS PID/start, listener inode, native callback RunID and existing signed Agent correlation. A loopback-only or mismatched address fails closed even if the port and process match. The actual address family and raw endpoint remain in the existing proof; no dual-stack, external reachability or serving claim is derived from wildcard binding. Native socket tests and an isolated pinned FRPS/frpc restart fixture confirm same numeric Port with a new server process, new RunID and fresh fixture metadata, rejection of the old process identity and wrong bind; fixture metadata is not a product-issued restart grant. No changes to the durable schema or restore floor 19. The actual post-commit fresh grant, installed Agent launch/FRPS callback and permanent Remote Access serving/recovery are still open; Direct and FQDN default remain gated. No push/CI until integrated freeze.

**WP2-C fresh post-commit native registration source (2026-12-18):** explicit installed cold owner selection now binds a separate current-epoch restart registration context to the exact signed Agent restart acknowledgement, committed successor, fresh independently observed main FRPS generation/journal boundary and unchanged cold frontend/registry/plan. A maximum 60-second bounded Grant never reuses the historic stage grant; a negotiated authenticated HTTPS/response-MAC lifecycle carries the Grant, a domain-separated enrolled Agent proof, and a signed child observation. The Agent recomputes the exact retired-predecessor detached TLS wire and retains one version-2 launch in the existing SQLite ledger, with current invocation/boot and durable consumption before the existing native supervisor can spawn a one-shot child. Old/foreign/expired attempts, unconfirmed proof, changed native generation, repeat launch, and duplicate NewProxy after the fresh native journal offset (even after CloseProxy) fail closed. The installed FRPS callback uses the same current committed-SQL, enrollment, registry and native checks, with no data admission. The explicit native owner read-only observer correlates the fresh signed child RunID, one unclosed permit, exact FRPS generation and public wildcard listener ownership. No permanent Agent or Server serving authority, no grant renewal or replay, no transition to enabled SQL, and no public CLI/default change. Once a Grant has been issued, replacement is fenced until dedicated attempt reconciliation is implemented; do not treat expiry as safe retry. Restore compatibility floor 20 supersedes 19. Focused integration uses real SQLite/registry/ECDSA and real journal file offsets with synthetic installed process/listener observations; separate pinned native FRPS/frpc and supervisor regressions pass. Installed end-to-end execution of the new proof path remains unqualified. Permanent serving, bounded-attempt retirement/recovery, Direct/control and qualified FQDN defaults remain OPEN; integrated freeze/build/CI and native/user qualification follow. No installed mutation or push/new CI in this increment.

**WP2-C expired bounded-attempt retirement and retry (2026-12-18):** explicit selected cold native owner can now retire the exact expired restart request after fresh independently observed native absence, preserving the entire original registration, enrolled signature, child receipt and successor selection as immutable keyed SQLite evidence. The original request lifetime must drain even if its registration Grant expires earlier; the current committed disabled publication, exact reservation, registry, cold frontend and plan are revalidated. Archival and successor challenge selection occur in one SQLite transaction. Exact lost-reply retirement retries cannot replace a later selection. On the Agent, the fresh authenticated successor and local expired predecessor require the original launch cohort to be withdrawn; local signed registration is archived before selecting the new attempt, and the existing consumed/withdrawn launch history is retained. Old Grant and old proof remain fenced; new challenge, acknowledgement, Grant and proof are required. Both historical inventories participate in reviewed restore; compatibility floor 21 supersedes 20. The affected tests exercise real SQLite, registry, ECDSA and journal offsets with synthetic installed native observations. No permanent data serving or enablement, no automatic takeover or destructive native reset, no public CLI change. Native installed qualification and permanent Serving authority, Direct/control coexistence and qualified FQDN defaults remain OPEN. No production mutation, push or new CI before integrated freeze.

**WP2-C current-child continuation (2026-12-18):** the selected cold native owner may retain and renew the exact correlated restart child using a distinct signed lifecycle continuation lease (maximum 90 seconds per issuance), anchored to the original signed child, FRPS RunID, journal, listener ownership and current committed disabled publication. The existing Agent native supervisor extends the monotonic deadline of the consumed process only; it cannot spawn a second child or revive an expired process. Registration grants and restart challenges are historical evidence after expiry, not executable authority. A fresh signed current child receipt and unchanged native correlation are required for renewal; an expired or unacknowledged lease cannot extend. The authenticated lifecycle with negotiated continuation capability carries lease/receipt separately from registration authority. Retirement must wait for both request and continuation expiry and fresh native absence. Prior native and local launch history remain fenced. Restore compatibility floor 22. Focused SQLite/registry/ECDSA/journal integration and independent native supervisor regressions pass; installed continuation path not yet qualified. Explicit native owner renewal only, no autonomous renewal or permanent serving enablement; canonical Remote Access data policy, SQL enablement, Registry and Agent runtime activation remain open, followed by Direct/control and qualified FQDN defaults. No production mutation, push or new CI before integrated freeze.

**WP2-C selected continuation automatic renewal and restrictive revocation (2026-12-18):** ordinary installed native-owner reconciliation now schedules renewal only for an explicitly retained, acknowledged, current-epoch child within the second half of its bounded continuation lease and with a fresh signed observation. It dispatches through the same exact native correlation and SQLite CAS; no initial registration, initial continuation or replacement attempt is selected automatically. Explicit exact lease revocation is durable, idempotent and stops lifecycle delivery/renewal while preserving the final expiry, Port claim and native absence requirements for retirement. A late signed child or immediate predecessor receipt that races issuance of the next lease is separately authenticated and returned with an exact supersession receipt digest; it never acknowledges the new lease. The Agent can retain the exact successor against the still-live consumed child without withdrawing it solely because the renewal crossed an in-flight report. Stale, foreign, expired or revoked predecessors fail closed. Restore compatibility floor 23. No data admission or canonical enabled SQL/Registry change, no automatic replacement after revocation, no public CLI change. Permanent Serving authority and canonical projection remain OPEN; use the existing Remote Access evaluator and exact native owner/RunID, keep historical aliases fenced, and coordinate desired publication, registry, and Agent projection without introducing a duplicate worker. Then Direct/control coexistence and qualified FQDN defaults. Installed new path not yet qualified; no installed mutation, push or new CI before integrated freeze.

**WP2-C selected detached Port serving and canonical admission (2026-12-18):** a new explicit exact native-owner selection atomically enables the same committed SQL publication, retaining its candidate generation, port reservation, historical aliases and disabled ordinary Registry launch projection. A configuration revision and exact successor Web plan digest bind the selection to the prior signed continuation receipt and independently correlated native identity. Main FRPS NewUserConn for the exact detached candidate requires installed process peer identity, current native generation and journal, matching callback RunID/source, verified signed live child receipt, unchanged Registry/enrollment and exact listener ownership before invoking the existing canonical Remote Access evaluator. No alternate policy or broad enabled-bit admission. During renewal an immediate still-fresh signed predecessor receipt may bind only the same live child until its own deadline; it never acknowledges a new lease. Selected serving listener observations distinguish accepted TCP/closing records from competing listeners, UDP or foreign live socket ownership; cold proof remains strict. Explicit native withdrawal and existing restrictive disable atomically disable SQL and revoke the child, retaining the lease drain deadline and immutable attempt history. Ordinary reconcile selects restrictive withdrawal on epoch mismatch or lease expiry; no automatic fresh registration, re-enable or historical replay. Generic status cannot claim HEALTHY or release the detached reserved endpoint. Registry remains the exact disabled launch-fence projection; Agent detached process continuation remains separate from ordinary canonical runtime generation. Restore floor 24. Source tests use real SQLite/registry/ECDSA/journal and synthetic installed identity observations, separately pinned native FRP verifies actual NewUserConn shape and connected listener proof. Installed full data transfer and persistent desired-state recovery across restart, authoritative Agent/Server health/status projection remain OPEN; complete those before Direct/control coexistence and qualified FQDN default. No installed mutation, permission change, push or CI before integrated freeze.

**WP2-C detached Port status parity (2026-12-18):** both upgrade reconciliation and the authenticated Agent heartbeat use the same desired-state projection. A withdrawn publication reports DISABLED and retains its reserved endpoint; an enabled detached publication stays DEGRADED until native health is qualified. Heartbeats do not change this publication, its configuration revision, or its runtime proof. Restart recovery and installed health qualification remain open.

**WP2-C Port withdrawal history:** v2 durable receipts distinguish explicit operator disable, explicit lease revocation, and automatic safety suspension. Older v1 receipts remain readable but do not establish why access stopped. Automatic suspension rechecks the exact current lease reason in the existing owned transaction. Restore floor 25; no automatic re-registration, replay, or re-enable is authorized by the receipt. Persistent desired-state recovery remains open.

**WP2-C explicit stop after suspension:** an operator stop or revocation of the exact withdrawn attempt records a digest-bound stop without replacing the original withdrawal, reopening access, or releasing the Port. The stop is sticky for that attempt; a later safety observation cannot erase it. A v1 withdrawal alone supplies no intent. Restore floor 26. No automatic recovery admission is enabled.

**WP2-C suspended Port recovery review:** the current supervisor may report a single eligible, drained automatic suspension for explicit native-owner review. Legacy unknowns and any operator stop are ineligible. The optional digest-bound selection compares the retained suspension in the existing owned transaction and still requires current native absence, epoch, enrollment, exact registry and cold frontend evidence. This produces only an inactive fresh challenge; registration and activation are separate, and ordinary reconciliation never dispatches this recovery.

The exact suspension recovery review supports lost-reply reconciliation only when the current attempt is still the archived transition’s exact successor under fresh native checks. It does not rotate that attempt again. The isolated continuity contract covers wrong-digest and operator-stop refusals, the fresh inactive challenge, signed Agent acknowledgement, new registration grant and proof, and continued denial until separate serving verification.

**WP2-C bounded rollback intent coordination:** exact current request and acknowledgement retries at both ends are readbacks, with no duplicate audit operation. An expired previous attempt cannot reopen itself through a replay; exact cancellation is required before a new intent. Operator status reports the review window and epoch separately from durable holds, which remain recoverable only through the existing native owner path.

**WP2-C operator rollback review/status:** the existing Server migration CLI can now review the exact reverse-Port candidate before any mutation and inspect the validated rollback ledger. Fenced Port keeps its reservation; a released FQDN requires explicit eligible Port selection. Review/status redact underlying registry, enrollment and native identity data and do not reserve, enable or claim live serving.

**WP2-C current native serving observation:** an explicit installed-owner, read-only status request checks the current signed child, reserved Port, enrolled identity and native journal/listener, and binds the reported observation to the exact serving selection. The result does not assert successful traffic, authorize access, renew a lease or turn generic status HEALTHY.

**WP1 verified public Web policy admission checkpoint (2026-12-16):** the installed explicit public single443 candidate now connects the private source-correlated callback to the existing Remote Access evaluator only after the exact live scheduler, transferred frontend resources, generation, route listener, native child and lease are proven. The policy snapshot independently checks installed selection, exact current durable runtime claim, expiry, epoch, full plan and desired route; ordinary pending/legacy/high-port fixture paths remain unchanged and a valid proof never overrides policy denial. No policy rules or installed settings changed. Focused fixture policy allow/deny and stale proof checks are implementation evidence only; native public source/HTTP/HTTPS, runtime generation verification, activation/status semantics, Agent normal lifecycle selection, migration/cutover and Direct remain open.

**WP1 normal Linux Agent Lifecycle integration checkpoint (2026-12-16):** the unchanged installed lifecycle worker entry point now lazily participates in managed Web Relay when a canonical root-owned Linux Agent receives the additive owner-scoped Server heartbeat discovery hint. The hint never authorizes a write: a fresh authenticated v3 review, exact attempt sequence, owner lock, upgrade/synchronization barriers and clear durable history are required. Missing hint/legacy Server/isolated roots/macOS/Windows do not start a Relay; loss of selection, pause or degraded/deferred reconciliation retires it through the existing owner. Unknown nonempty historical attempt directories block replacement; no cleanup or automatic recovery of unknown child/material. Existing explicit internal worker remains supported. Source and focused fixture regressions only; native installation, actual data-plane E2E, uninterrupted lease renewal and activation/status integration remain open. No unit deployment or settings changed.

**WP1 renewable operational lease checkpoint (2026-12-16):** opt-in negotiated managed reservation v3 separates a 900-second operational deadline from the immutable credential/lease cap (existing permitted maximum 3600 seconds). The distinct signed owner renewal request compares the previous deadline, current native public scheduler/child and durable runtime, scope, epoch, enrollment and plan; it extends only the operational deadline within that cap. The Agent renews with 300 seconds remaining, preserves its child/material/ports and stops on uncertain response or expiry; no replay of reservation or new material. Legacy fixed leases retain their prior behavior. Renewal is not an activation receipt. Actual installed uninterrupted traffic and rolling credential/generation replacement at the one-hour hard expiry remain open; no claim of indefinite continuity. Activation status, migration/cutover, Direct and live TLS still require implementation and qualification.

**WP1 live owner ingress observation checkpoint (2026-12-16):** signed status v2 returns exact owner publication IDs/generations only after live installed public scheduler/generation, current native session identity, exact private TCP listener ownership and durable lease authority checks. Existing Agent show remote-service(s) reads one current attempt and matches epoch/ID/generation, never caches readiness or reports application health. Server reservation-only display explicitly says live ingress unverified; live local Server status, native installed qualification, rolling credential replacement at hard expiry, Port migration/cutover and Direct/live TLS remain open. No policy change or activation receipt.

**WP1 normal stopped-attempt recovery checkpoint (2026-12-16):** the selected normal Linux worker now reuses the existing exact signed recovery protocol for one sequence-fenced attempt with durable local-stop and material-absence evidence. Recovery runs under existing owner/maintenance barriers before the next fresh reservation review, waits for Server release and uses a new sequence. Lost reservation/revoke responses do not permanently stop normal reconciliation; no original reservation replay, unknown child adoption, material deletion or recovery of unfenced ambiguity. Explicit one-shot mode remains unchanged. This repairs interrupted restart, not rolling credential handover: the current shared generation still retires as a unit at hard expiry. Parallel runtime generation ownership, Port cutover, Direct and live TLS remain open.

**WP1 frontend retirement confirmation:** the current native owner retains exact completed recovery evidence and scheduler ownership until the independent clean frontend recheck succeeds. If proof is temporarily unavailable, a normal reconciliation retries only verification against the same bytes and absence receipts. It does not repeat native reload/quarantine or release any Port; mismatched resources, paths or configuration remain blocked. Cold startup still uses the existing durable journal path.

**WP1 ingress scheduler startup:** shared Web and isolated Direct entrypoints now acknowledge SCHEDULED only after registering the complete exact listener set and rechecking ownership. A failed registration or pre-start loss closes candidate dispatch resources and fences acceptance; durable lease reservations still require existing independent retirement proof. Once the dispatch thread takes ownership, only it closes its listeners and selector. This is startup evidence, not frontend or traffic acceptance.

**WP1 managed Relay retirement proof:** normal owner startup, explicit recovery, bounded local retirement writers and signed status now share verification of terminal local attempt history. A retired marker cannot hide residual runtime material, foreign ownership, or a conflicting lease receipt. Exact marker retry has no Server replay and no overwrite; a blocked recovery reports RECOVERY_REQUIRED without inspecting or removing unknown content. Status rechecks the local attempt and receipt after the signed query. This protects source-level recovery and reporting, not actual installed qualification.

WP1 current source checkpoint: native allocator can attach an exact verified isolated generation owner after backend startup and dispatch the existing signed Relay lifecycle on actual TLS. Reconcile runs outside the accept loop with one outstanding pass; revoke and shutdown preserve quarantine and uncertain recovery evidence. The existing Server CLI/config writer now supports explicit private Relay pool set/unset, status, help, menu and completion. Pool scope and auxiliary Direct reservations are checked separately while the allocator protects both. Regression source is written but not executed. The installed service does not select the isolated attachment; native Windows, upgrade/restore, production-ready service wiring with the activation guard, and actual qualification remain open. Do not claim a deployed or active FQDN service.


WP1 continuation: Windows signed Relay reservation/material/status/revoke, scoped native CSR and certificate validation, protected staging and exact owned Job lifecycle source are implemented for an explicit isolated workspace. Server upgrade and restore now guard retained lease/frontend ownership evidence; staged backup Relay leases are not replayable. Source-only; embedded C# has not been compiled and Windows/upgrade/restore native regressions remain unexecuted. Installed service selection, approved live admission and full recovery still require integration and qualification.

WP1 lifecycle checkpoint: signed owner-only review and explicit isolated POSIX/Windows lifecycle selection, one-shot workspace receipt and cold Server retirement are wired. No default installed activation or replay. Complete Server-side operational lease retirement/release and installed service integration/qualification gates before marking WP1 complete.

WP1 local retirement checkpoint: issued owned lanes now use current-generation negative control proof, bounded callback/ingress drain and existing compare-and-release. Explicit cold startup quarantines retained records before constructing a recovered owner; unowned issued records remain quarantined. Native functional qualification and installed activation design/wiring are still open.

WP1 retirement durability checkpoint: exact owned POSIX material and process-group teardown, existing lease-bound completion receipt, and cold release only after fresh native frontend and port proof. Crashes before receipt remain quarantined; no blind old-process cleanup. Installed service selection remains unimplemented and native tests are pending.

## 19. Stable non-goals

Data Relay Link is not being expanded into:

```text
VPN/full network overlay
SASE/SWG/CASB/DLP
TLS inspection platform
RMM/fleet orchestrator
automatic firewall/DNS manager
large database cluster
```

## 20. Roadmap success condition

The v2.4.0 foundation is done when no further foreseeable core change requires replacing:

```text
control-plane authority
identity model
Object model
plane-specific policy semantics (Remote BLACKLIST/WHITELIST; Internet/AI WHITELIST-only)
Remote Service destination/Service Object semantics
AI Identity / permission authorization model
backup/migration model
canonical CLI nouns
```

Feature growth after that point should be additive.

## Deferred privilege separation hardening

Current v2.4 correctness and qualification take precedence over dedicated service accounts; v2.3.1 was not manufactured. Decision:

```text
ROOT_PRIVILEGE_HARDENING=DEFERRED_WITH_REASON
```

Reason:

Narrowing systemd User=/CapabilityBoundingSet= for drlink-access,
drlink-client (frpc), drlink-server (frps), and the allocator requires
platform-specific installer compatibility validation (Amazon Linux 2 and
older systemd). Shipping that during v2.4.0 qualification risks
installer/runtime instability for the 1–50 client target without changing the
product contract.

The former dual-role file-ownership audit is out of current scope because
supported installations use one role per host.

Post-v2.4 follow-up:

- dedicated drlink-access user with narrow write paths
- unprivileged frpc account when supported targets allow
- frps with CAP_NET_BIND_SERVICE only if privileged bind is required
- allocator read-only config/PKI with narrow registry/enrollment write

## Rust runtime qualification update (2026-11-27, exact artifact `7a4b886`)

The refreshed target packages bind MCP runtime libraries to source `be9b8f3`
for Linux x86_64, Linux ARM64, and Apple Silicon macOS Agent. Artifact closure,
exact-head `tests/run-fast-pr.sh`, PR lint/governance/adoption/enforcement/
portable macOS/Linux native checks, explicit Apple Silicon lifecycle/client-port/
pinned-FRP workflow `46065150269`, and exact-head Codex review all passed.
The unchanged Rust-selected shared-plane workload completed a 3,600-second
soak: 54 waves; each wave passed 90/90 MCP jobs across 30 synthetic hosts,
three concurrent denials, 20/20 CONNECT acknowledgements, one policy 403,
21 audit IDs, zero unauthorized jobs/upstream connects, and 38 fixture FDs.
All 54 receipt sets passed. MCP p95 was 262–426 ms, below the preferred
500 ms target in every sample. Bridge PSS was 127–166 MiB and worker peak RSS
31–39 MiB. The runner emitted
`LPERF_SHARED_SOAK_RESULT PASS_LAB WAVES 54 ELAPSED_S 3600.0 REQUESTED_S 3600`.
After the run 27.7 GiB RAM was available, cgroup CPU throttling counters were
zero, and only the first of three `vmstat` samples showed swap-in/out. Raw log:
`/tmp/lperf-shared-plane-7a4b886-soak-3600.log`. This is synthetic local lab
qualification, not installed-service or real-user E2E.

The recorded 2026-11-27 authorized-host inventory contained only
`final-e2e-rocky9-pass2` with `connectivity=disconnected` and
`ai_executor=not_ready`. Surface Reconciliation and real Direct/AI-assisted
Full User E2E remain NOT_RUN. No production, merge, release, or permission/auth
action was taken.

## Owner-approved scoped Rust workstream closeout (2026-11-28)

The latest Issue #302 owner decision and PR #304 comment `7231534607` explicitly
exclude unavailable lab host `final-e2e-rocky9-pass2` from this workstream's
implementation/local qualification. The exact artifact `7a4b886` completed
the 3,600-second Rust-selected synthetic shared-plane soak with 54/54 waves
and receipt sets passing, p95 262–426 ms, and bounded resources; exact PR
HEAD `5c281ed` passed the full local fast gate, artifact closure, applicable
PR CI, and exact-head independent review. The `5c281ed` delta over the soak
candidate is documentation and derived artifact refresh; the qualified runtime
source and native libraries are unchanged.

Because the excluded host remains `connectivity=disconnected` and
`ai_executor=not_ready`, Surface Reconciliation and real Direct/AI-assisted
Full User E2E remain **NOT_RUN/BLOCKED**. The owner-approved exception closes
this Rust workstream's implementation/local qualification only and records the
residual real-user validation risk. It does not convert unexecuted E2E to PASS,
weaken any global E2E/security/release requirement, or authorize release.
At the scoped closeout checkpoint PR #304 was OPEN/DRAFT. It subsequently merged on 2026-11-28 at `0ee814b639cb815c20e5d4ebe6a4cceb0e01ed1a` under owner authorization; selected installed checks and start of real E2E were recorded in [Issue #302](https://github.com/datarelay-labs/datarelay-link/issues/302#issuecomment-7235625040). Do not infer full real-user or release PASS from these earlier results. The new UMCP workstream is separate.

## Independent full audit — integrated defect list and fix priority (2026-12-03, Issue #45, audited HEAD `caed4587`)

Claude and ChatGPT audited the same HEAD independently; the merged result is
IA-01…IA-22 in Issue #45 (comment 7366748139) and on dev-drlink
`/home/aella/audit/AUDIT-INTEGRATED-20261203-caed4587.md`. This entry records
priorities only. It does not convert any NOT_RUN item to PASS, lower the MCP
mixed-load p95 ceiling (500 ms preferred / 550 ms max at that time; replaced by
the owner on 2026-12-25, see [MCP_ACCEPTANCE.md](performance/MCP_ACCEPTANCE.md)), exclude any test, or
authorize merge, deployment or release. The full audit is not complete; the
UNVERIFIED list in the report remains open.

- [ ] **P0 — AI Access claim-time re-evaluation (IA-01/02/03).** A queued AI job
  must be re-authorized against current Rules, identity and path operand when it
  is claimed; temporary-Rule expiry must not be masked by an unrelated permanent
  Rule; an empty stored `expires_at` must fail closed.
- [ ] **P0 — Restore and pending-intent integrity (IA-05, IA-04).** Restore must
  reconcile Server-managed Remote Service requests the way it reconciles AI jobs,
  and a pending request must protect the Service Object it references.
- [ ] **P1 — Remote Service request lifecycle (IA-08, IA-06, IA-07, IA-09, IA-10, IA-12).**
  Cancel/withdraw/expire for PENDING, consistent state after transient catalog
  failure, rollback that accounts for queued requests, duplicate destination
  rejection, accurate INTERRUPTED reporting, status/retention without silent loss.
- [ ] **P2 — Management response MAC and upgrade restart coverage (IA-14, IA-15, IA-18),
  central wizard create/edit (IA-13).**
- IA-19 (MCP mixed-load p95) is withdrawn as a defect. The audit first ran the
  gate without `SCALE_AGENT_PROCS=8 SCALE_SERVER_PROCS=2 SCALE_BRIDGE_PROCS=8`
  (one process, one GIL: ~2.5 s, the harness-configuration failure recorded
  above). With the documented topology the shared-plane gate passes (p95 436 ms,
  90/90 jobs, 20/20 acks, 21 audit IDs, 0 forbidden connects). Targets and tests
  are unchanged. Open LOW observation: the standalone single-host worst case
  measured 507 ms once against its retained 500 ms assertion (unregistered
  characterization); repeat it before any decision, and consider a runner
  default or warning for the topology variables.
- [ ] **P3 — IA-11, IA-16, IA-17, IA-20, IA-21, IA-22** (messages, insecure-TLS env
  guard, constant-time token compare, apple-silicon gating, expiry-relay failure
  handling, documentation consistency).
- Recorded design decision, not a defect: the fixed Zero-Touch entry uses
  `curl -kfsS` by owner decision (withdrawn 2026-12-24: the entry command verifies the Server and the script); later stages pin the CA and verify SHA256SUMS.

### Batch A — Independent durable resource ownership (2026-12-16)

The existing Web resource ledger supports a bounded predecessor/successor pair under per-generation CAS. A successor must bind the exact ACTIVE predecessor journal, prior configuration digest, source topology and independent socket namespace. Each resource record remains immutable after sealing; a singleton retains its original disk format. Unqualified single-owner operations reject overlapping records. A staged successor can be discarded only after exact resource absence is established, preserving the serving predecessor and its journal. The resource constructor, installed ownership proof and exact resource lookup use this model. Live successor activation, predecessor worker draining, overlapping managed Server/Agent leases and cold multi-generation recovery remain pending; no overlap is selected by the current scheduler or installed lifecycle.

### Batch A — Unpublished successor crash recovery (2026-12-16)

Both installed systemd prestart and the existing cold supervisor recovery select the exact journal-bound ACTIVE predecessor and one provably unpublished successor from the durable resource inventory. After lease quarantine, same-boot cleanup requires exact retained inode/material receipts and kernel listener absence; prior-boot cleanup requires independent absence and performs no unlink. The candidate-only ledger reduction is serialized and recoverable across interruption before the predecessor retirement journal is written. The predecessor remains bound to the existing retirement/negative-proof procedure; no lease is released by this step. Live replacement, bounded draining worker cohorts, overlapping managed leases and installed qualification remain open.

### Batch A — Exact current/draining worker cohort (2026-12-16)

The existing native control-only to Web activation path can now prove a new Worker cohort while its exact unchanged-control predecessor is draining. The schema-3 journal optionally binds the prior PID/start identities, boot ID, prior/candidate configuration digests and monotonic deadline derived from the existing reviewed idle timeout. New admissions and positive route probes select only the proven current cohort; an old worker must actually be shutting down, and a changed or expired live cohort fails closed. Once all predecessor identities are absent and current proof succeeds, runtime observation returns to the ordinary exact-cohort fast path. Cold owners never inherit the in-memory receipt; compensation/retirement retains the strict all-prior-worker and negative route proof. This is not yet a Web-to-Web scheduler/lease handover. No default change, forced termination, port release, installed deployment or uninterrupted product traffic claim.

### Batch A — Active owner successor staging (2026-12-16)

SharedRelayFrontendOwner now stages one detached successor of a stable ACTIVE Web generation using exact predecessor resources, unchanged lease/route/listener scope, and an independent socket namespace. It does not replace the scheduler, arm the generation probe, or write the frontend. Exact cancellation and recoverable staging failures remove only the unpublished successor; uncertain creation remains quarantined. Shutdown and retirement close untransferred successor listeners before existing cold recovery. Web-to-Web journal promotion, scheduler handover and managed lease overlap are still open.

### Batch A — Durable applied predecessor/successor recovery (2026-12-16)

The existing schema-3 transition journal can bind an applied or possibly applied successor and its exact published predecessor independently, including socket generation and termination inode receipts. Same-plan reviews are matched by socket namespace rather than plan digest alone. Cold recovery distinguishes the published pair from an unpublished candidate, preserves both snapshots before clean configuration replacement, requires strict running-generation and negative-route proof, removes only exact owned resources, and clears the paired inventory atomically after both absence proofs. Interrupted cleanup and interruption after ledger clearance retain journal evidence for retry. The initial paired scope is unchanged control reviews and unchanged Web route/listener plan. The writer for live Web-to-Web promotion and admitted-connection scheduler drain are still open; no automatic cutover or production activation is enabled.

### Batch A — Paired native Web transition and predecessor retirement (2026-12-16)

The existing transition transaction accepts an explicit staged successor, exact active predecessor resource owner, detached one-shot proof and internal predecessor-admission fence. It verifies the unchanged control and Web scope, persists paired APPLYING evidence with the exact worker receipt before fencing and HUP, proves only the new worker cohort, and promotes the current record ACTIVE. Failure retains both snapshots for cold retirement, not unsafe restoration of a possibly published predecessor. Exact predecessor reaping requires closed owned listener descriptors, old PID/start absence, current running proof and absence of old resource references. Durable reaped receipt precedes ledger reduction; retry after interruption retains the current generation. Initial same-scope rollover only; the Scheduler admission fence, bounded drain of admitted connections and owner handover still need integration before operational use.

### Batch A — Same-scope Web scheduler handover (2026-12-16)

The existing shared frontend owner now applies a staged successor using the paired native transaction, freezes predecessor admissions before HUP, and starts the successor scheduler only after committed ACTIVE proof. Only connections pinned after the existing canonical callback admission may drain. The exact old socket, peer PID/start, lease/route, durable generation receipt, current lease authority and bounded deadline are revalidated; unadmitted sockets are fenced and cannot inherit a grant. Current and draining schedulers share the configured in-flight connection cap. Revoke/shutdown/retirement fence both; reconciliation removes predecessor ownership only after scheduler drain and native reaping. Initial same-scope Web-only handover; same-owner Server/Agent lease replacement, Direct/changed route and actual installed qualification remain open. No automatic rollover/default or public management endpoint added.

### Batch A — Managed same-owner replacement reservation (2026-12-16)

The existing durable lease ledger and managed attempt head now support one exact staged successor of a claimed renewable Web-only predecessor. Reserve under the existing registry/SQLite transaction with distinct private ports, unchanged reviewed route identity, enrollment/epoch/plan binding and monotonically consumed attempt sequence. Legacy review selects the predecessor; renewal continues for its exact runtime. Candidate material/runtime/public admission remains denied until the later integrated handover authority is implemented. Candidate cancellation and release preserve the predecessor and consume the candidate sequence, while predecessor release cannot orphan a retained candidate. Cold recovery quarantines both. No new management endpoint or automatic replacement is enabled. Next: authenticated Agent successor request, isolated candidate material/child lifecycle, control/Web generation promotion and bounded prior lease drain.

### Batch A — Signed successor reservation and cancellation (2026-12-16)

Existing management session protocol v4 and revoke protocol v3 bind the exact predecessor lease/scope/attempt and successor attempt. The installed Server requires the current verified Web scheduler and owner lane before allocating; a signed request alone is insufficient. Agent validates the signed response, writes durable one-shot successor intent before sending the reservation, and never replays an uncertain reserve. Exact cancellation consumes the successor sequence before/after delivery, including after predecessor release, and preserves the old authority. Stopped recovery reconciles the unissued successor before clearing its original attempt. The active owner can reclaim never-issued cancelled/expired candidates under current frontend proof without retiring the serving generation. No automatic rollover/default change; one successor reservation per active local attempt at this stage. Independent candidate material/child, changed-control/Web promotion and prior-lease drain remain to be integrated; public admission for staged candidates is still denied.

**WP1 acknowledged successor continuation:** during the already selected managed rollover, a still-live predecessor can continue from an exact signed successor receipt after an interrupted local workspace provision, provided the workspace was never created and no material/cancellation/promotion is recorded. The existing one-shot material marker remains authoritative. An ambiguous reservation, expired operational lease, changed plan or any existing workspace stays fenced; no new lease request is sent on continuation and no automatic rollover default changes.

### Batch A — Private successor child preparation (2026-12-16)

The existing signed material writer and runtime claim now support explicit, exact linked candidate preparation. The supervisor starts an independent stock FRPS with distinct TLS material, private ports and process ownership. Control-only preparation revalidates the serving predecessor and canonical scope; public authority and source correlation still deny the candidate. Normal control reviews omit the candidate; an explicit preparation review selects its exact owned listener for the later frontend transition. No public material response is delivered until independent control-route proof is integrated. Candidate revoke/expiry fences and stops only its child, and never-published candidate release requires exact current generation proof, no prior/current mapping, local retirement evidence and port absence. Cold unknown issued material remains quarantined. A bounded same-socket TCP accept observation handles legitimate FRPS accept races without weakening kernel identity verification. Real isolated FRPS 0.71.0 dual-child tests passed; installed SNI coexistence, Agent child login and Web lease promotion remain open.

### Batch A — Linked Control SNI coexistence in paired Web rollover (2026-12-16)

**Unpublished replacement cleanup:** the reaper rejects a locally serving lane or committed promotion, and does not automatically retire an outstanding promotion intent. It rechecks exact lease contents, the ACTIVE frontend journal and native ownership inside the existing retirement transaction. An explicitly retired, unpublished promotion intent still requires separate local teardown and exact release evidence.

The immutable successor control review includes the exact predecessor lease/scope and managed attempt receipt. Canonical renderer and recovery journal accept at most one exact linked control pair, reject arbitrary duplicate owners, and select the original serving lease for every Web binding. Existing paired socket generation rollover can add or remove one linked control mapping without changing serving Web scope; the owner explicitly stages the prepared child, confirms native generation/route proof, switches scheduler ownership, and preserves only previously admitted predecessor streams. Current review and recheck include the published preparation control mapping, not its public admission. Actual stock FRPS preparation, canonical renderer, paired journal, scheduler/Unix socket and recovery regressions passed. Installed control publication/Agent material delivery remain disabled until the complete promotion and cancellation lifecycle is safe. A long-lived FRP control stream can keep a retired nginx worker alive after Web streams drain. The bounded multi-cohort owner now allows subsequent same-scope generations after an exact Web scheduler drain, retaining the historical worker and resource evidence instead of forcing Agent disconnection or weakening negative proof. Agent material delivery remains a separate gated task. Native stream module is absent on the current source-development host; real installed SNI/HUP qualification is deferred to the designated native environment.

Paired ACTIVE availability correction: expiration of the predecessor Web drain fences old application connections without invalidating an independently verified current worker cohort solely because a long-lived old control stream remains. Exact worker membership, shutdown state, current route proof, and strict resource retirement remain required. The bounded four-generation inventory and retained cohort journal validate historical snapshots and preserve all of them across interrupted retirement. The live same-scope writer and scheduler handoff now support three successive transitions with the original control-only cohort and earlier Web workers retained, independently verified current-cohort admission, unpublished-stage cancellation, capacity backpressure, and whole-chain retirement only after exact worker absence. Focused tests use actual Unix sockets and schedulers with simulated Nginx worker/HUP and route proof; installed Nginx/FRP continuity is unqualified. Subsequent source checkpoint: signed replacement Material v2 and candidate-only status v3 now bind the exact replacement link and existing management authentication. The internal material handoff is gated on verified published SNI and unchanged serving Web ownership; no installed dispatch is enabled. Agent candidate child ownership, consumed-attempt and exact local-stop evidence are integrated as explicit internal lifecycle steps; automatic start is disabled. Readiness requires native Login/RunID and owned proxy listeners, but never grants public authority. Existing native two-FRPS fixture and focused client/server contract tests cover this checkpoint; real dual-frpc login through installed SNI is unqualified. Next implement durable serving promotion, published cancellation/removal without stopping the predecessor, prior admitted-only drain, lease release and paired cold recovery before enabling installed delivery. Do not claim installed replacement or full Agent handoff from this checkpoint.
