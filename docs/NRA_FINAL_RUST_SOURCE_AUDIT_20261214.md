# NRA final Rust source inventory — 2026-12-14 KST

## Decision and scope

Owner decision: finish implementation omissions in the selected native
runtime areas now; do not leave further speculative porting tasks for later
in this development cycle. Reviewed the actual execution paths at
`7a9d871c7e42fd397aa15ae5322dcbdc458d8433` on dev-drlink and fixed the
identified omission at `b88bc6de63a203aafddcf841a05e74a45b925c67`.
No other active selected implementation gap was identified in this bounded
source and focused integration audit. This is not whole-product acceptance,
platform execution proof for every target, or a performance/release PASS.

| Area | Actual source integration / evidence | Final disposition |
|---|---|---|
| Egress / connect setup (NRA-0/1/1A) | `frp-egress-gateway.py`, `drlink-tcp-egress.py`, `frp_egress_runtime.py`, `drlink_egress_worker.py`; real Worker accept, numeric validated-IP dial, ClientHello, HTTP spool and response, CONNECT/Fixed TCP handoff, revision/peer checks and terminal receipts; `test-nra-egress-handoff.py` 43/43 | Source complete; Worker explicit opt-in, FFI default pending activation. Python DNS/policy/authority retained. |
| MCP (NRA-2) | `server/drlink-mcp-server` execs selected Linux binary; Rust MCP HTTP/OAuth and bounded private control transport in `native/drlink-mcp-server`; Python single authority; actual `test-umcp-rust-server.py` 2/2 | Source complete; actual four-client and installed qualification remain. |
| Management (NRA-2A) | `frp-port-allocator.py`, `frp_bounded_server.py`, native listener/frame/deadline library. Signed admission, claim and completion, deferred claim and nonclaim capacity, shutdown and MAC checks; `AllocatorAiClaimAdmissionTests` 11/11 | Source complete hybrid. Python HTTP/TLS parser, auth, nonce and durable state intentional. |
| Agent transport (NRA-2B) | `drlink_mgmt_sync.py` `AgentManagementTransport`, actual `AgentLoop.run` and `drlink_agent_lifecycle.py` worker scopes. Native decrypted frame transfer, pinned trust/proxy connection reuse and no automatic replay. Signed HTTPS reuse/proxy regression included in 11/11 management tests; Agent held-claim tests 11/11 | Source complete hybrid; existing TLS and parser/JSON semantics retained. One-shot CLI/platform compatibility intentional. |
| FRP Access (NRA-3/3A) | `frp-access-plugin.py` AccessServer enables native ingress and exact frame reader/writer; bounded callback and existing SQLite policy authority. Actual 64-callback fixtures including 32 allow/32 deny; burst tests 3/3 | Source complete hybrid; Go FRP and Python policy retained. |
| File/Process (NRA-4/4A) | `drlink_ai_agent.py`, `drlink_mcp_full_control.py`, shared descriptor-safe Rust file operations and Linux selected-account file-worker mode; native process/pipe capture and output windows, bounded input; durable JobSupervisor state retained. Agent process list omission repaired below. Native runtime31/31 and full-control22/22 | Source complete selected scope. Restricted Server-local policy worker/account-sensitive alias and explicit Python/platform compatibility retained. |
| Durable control (NRA-5) | SQLite live initialization, single Python policy/claim/complete/nonce/audit authority; existing native ECDSA backend | Final retain, no Rust porting backlog. |
| Installation Grant Relay (NRA-5A) | Existing management TLS CONNECT/Upgrade uses actual TLS objects | Final retain; not deferred port. |
| Windows Executor (NRA-4B) | `windows/lib/FrpAiExecutor.ps1` C# file/command helpers, Job Object kill-on-close | Final retain; not deferred port. |

## Finding and resolution

Agent `list_processes` used `subprocess.check_output` with full output
retention even when Native runtime was selected; Server-self already used
bounded native capture for direct ps. Test first observed actual
`capture_rust` delta 0 (expected 1), and missing shared result parser
(job sj_ec80d20d8044a55615f0868a9a688502).
Route Agent fixed ps through the existing Rust capture process helper, 5s
timeout, 2MiB output prefix, no retained stderr, process exit validation;
share complete-line 200-row result handling with Server-self. Do not
return a truncated partial line or silently fall back after native errors.
Preserve explicit Python/unsupported-platform rollback and OS account
semantics. Python rollback still uses communicate (legacy capture behavior);
the 2MiB retained-output guarantee refers to the selected Native path.
Initial test insertion skipped by an existing decorator, corrected before
the actual RED run. Initial lint detected swallowed cleanup exception;
fixed to the existing fixed-ps kill/reap semantics. Focused 5/5 and
structure lint PASS (sj_3856b29acac830f9072f749f118ac4fa).
No Rust source/build-input changes; re-used matching verified assets.

## Focused source audit evidence

Actual isolated Linux native test execution, not installed product or
public client acceptance. All logs:
`/home/aella/drlink-validation/nra-final-source-audit.q07qOu/`.
Source commit b88bc6de; subsequent documentation-only commits do not
constitute exact-final-HEAD qualification.

| Test group | Result |
|---|---:|
| Native MCP Runtime | 31/31 |
| Native Egress handoff | 43/43 |
| Signed management/Agent TLS admission | 11/11 |
| FRP Access burst/callbacks | 3/3 |
| Full Control runtime | 22/22 |
| Native MCP server | 2/2 |
| Packaged Native selection | 17 PASS, 1 skipped nonroot-only runner |
| Same restricted-account worker test, isolated existing service identity | 1/1 (closes above skip) |
| Agent payload helper closure | 2/2 |
| Agent held claim / client bundle isolation | 11/11 |

Total 143 distinct test passes, zero unresolved test failures in these
groups. Initial suite job sj_27c6ba1a89e9760b4c9215c741beecb9 exit0;
restricted-worker/payload/held-claim follow-up
sj_fea44b864c692c8a62984c2306e95bff exit0.
Native library provenance all 3 targets, MCP server provenance both Linux
targets, GLIBC 2.28 ABI 8/8 (sj_ace9332104904a385eaf82cd637cba72 exit0).
The metadata verification is not execution on ARM64/macOS.
Source selection is not installed default activation: Egress Worker is
opt-in; FFI default and explicit rollback maintained. Existing TLS parser
owns the message boundary; native framing moves bounded chunks, not a
new aggregate HTTP/JSON response limit or full Rust TLS stack.

## Performance experiment disposition (previous continuation)

`0f9a2dd9` measured inclusive wall vs thread CPU on 100-Agent TLS fixture:
init admitted 103.840s/9.491s, db open 24.340s/9.194s,
schema script 1.728s/1.125s, plane writer wait 8.437s/.096s,
82/82 completed. `aaad9e7c` full-validation raw DB connection reuse
and `7a9d871c` fair init-priority scheduling are fixture-only, rejected
for product use. Both 82/82 profile and 90/90 mixed functional receipts
passed, 3 denied MCP calls and 21 Egress results including denial each;
mixed mean wave p95 2987.823 and 3028.053ms vs prior product 2714.399ms
(+10.07% and +11.55%, sequential different-source directional comparison);
CPU 11.26 and 12.62s vs 10.89s; priority queue p95 1380.60ms vs
1878.60ms, but total latency regressed. No product capacity or
DB validation changes. Evidence dirs nra-init-cpu.aZfGrj,
nra-full-db-reuse.SAzw9n, nra-init-priority.ssdird below
/home/aella/drlink-validation. Do not repeat these unchanged.
Previous idle-reader improvement remains accepted. Absolute latency and
Egress Worker CPU gates unmet.

## Remaining acceptance (not porting)

Integrated development artifact synchronization and full affected
functional/security/compatibility checks; measured performance tuning
(500ms preferred, 550ms ceiling, conditional 600ms not adopted, replaced on
2026-12-25 by [MCP_ACCEPTANCE.md](performance/MCP_ACCEPTANCE.md); Egress
Worker CPU -30% vs FFI); native OS install/update/rollback and actual MCP
clients; representative 3600s/planned 24h soak and two full same-HEAD User
E2E passes. Native-host testing only; no production, release, permission
change or merge authorized here. Fix real defects in the selected scope,
but no additional migration project without explicit owner direction.

## Follow-up ownership and failure-path audit (2026-12-15)

The closed Rust implementation inventory remains unchanged. Source review identified two failure paths in the Python integration that could permanently consume bounded capacity: an Egress broker channel-close exception before terminal callback/slot release, and a native deferred-queue reservation/arm/removal exception after a parked slot was acquired. Broker startup now propagates event-loop initialization failure instead of waiting indefinitely; terminal cleanup reports an uncertain receipt on close failure and still invokes the owning callback and releases the admission slot. Deferred request reservation unwinds the parked permit on failure; failed arm/removal is logged and owned requests are closed with their Python parked permit returned. No claim, policy, nonce, capacity or native/legacy selection semantics changed. A native queue removal error is not a proof that native capacity was restored; that condition requires runtime diagnosis. Added deterministic regression source for these failures. Functional tests and derived artifact regeneration remain deferred to the integrated source-freeze campaign; no latency/CPU improvement or native acceptance is claimed.
