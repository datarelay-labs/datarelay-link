# NRA native Egress implementation boundary (in progress)

This is the isolated NRA implementation batch, not the Public Preview candidate.
Base: #347 at 96460eb5; rebase/reconcile after the owner-selected Preview
source is finalized. No installed runtime, service or authorization change.

The async Rust relay is the shared transport core for the future native Egress
process. Use Tokio 1.35.1 (already pinned in the Native MCP server) with Rust
1.75. Preserve the existing C ABI and legacy runtime as a rollback path.
The async core owns connected TCP sockets, bounded lazy per-direction buffers,
half-close, idle timeout, byte receipts and cancellation. Admission is bounded
by a shared semaphore, not an unbounded task/connection queue. Authority loss,
denial, revalidation timeout or a one-shot revocation signal closes both
sockets. No policy code or DNS/connection establishment moves in this step.

Local IPC design: Linux Server-only private Unix-domain control socket,
kernel-verified expected broker UID and versioned bounded frames. Transfer only
already connected TCP descriptors; validate both peer addresses and bind the
upstream to the exact policy-validated address/port, with immutable session
identity and revision. Never accept a path, hostname or destination dial request
from an unauthenticated IPC client. Python remains sole policy, DNS/SSRF,
authorization, audit and durable state authority. The broker must perform fresh
initial and periodic authorization tied to the connected peer and revision,
with fail-closed bounded deadlines, no automatic replay/fallback after handoff.
The core does not itself establish that a policy decision was valid. Public
listeners and HTTP/CONNECT parsing must retain protocol-specific semantics,
including TLS/SNI, upload bounds, source/profile admission and audit receipts;
do not activate this core in installed services until the full broker and
native frontend are integrated and qualified.

NRA-0 through NRA-5 are one development batch. Focused regressions during
implementation; one integrated candidate for NRA-6. No per-component release or
full E2E reruns. Native asset provenance must be regenerated for every
supported target at the integrated packaging checkpoint, not marked PASS from
the prebuilt library while Rust sources differ.


## Implemented handoff seam

Linux private SOCK_SEQPACKET record v1 (75 bytes, network byte order): magic
DRNE, version u8, session ID 16 nonzero bytes, policy revision u64, client
peer and upstream peer (each 23 bytes: family 4/6, 16 address bytes with
zero padding for IPv4, port u16, scope u32). No hostnames or paths. Two
SCM_RIGHTS descriptors in client/upstream order, kernel peer UID on both
ends, close-on-exec on received rights, connected TCP family/protocol and
exact peer comparison, duplicate socket-cookie rejection. No blocking receive
or unbounded ancillary buffers. Python consumes the two socket references
even on failure; it must not retry/fallback after handoff. The receiver
owns all received descriptors before validation and closes them on rejection.
IPv6 flowinfo must be zero; scope is carried explicitly. Socketpair tests
exercise the same-UID local seam and do not qualify the future service UID,
filesystem socket permissions or listener lifecycle.

The handoff is not itself an authorization or evidence of a live session.
The eventual one-session control channel must remain open through a terminal
receipt, reject replay, revalidate exact peer and revision, and revoke on
authority loss. Test example ipc_probe is never an installed service.


## Implemented per-session authority protocol

The worker consumes exactly one handoff on the authenticated connected
SEQPACKET channel. Control records are fixed 55 bytes: DRNE/version, kind
(CHECK=1, ALLOW=2, DENY=3, RECEIPT=4), session ID, sequence u64, policy
revision u64, outcome u8 and upstream/downstream byte counts u64 each. Nonreceipt
trailing fields must be zero. Each check must be freshly authorized against the
same approved peers by the broker callback; an ALLOW may advance (never lower)
the revision. A unique increasing sequence and exact session ID reject stale
or duplicate responses. The worker pauses forwarding while waiting for a
decision; authority timeout, denial, malformed/unsolicited records or control
channel EOF revoke and close the two sockets. Unexpected ancillary rights are
closed. Receipt delivery is best effort; a successful send means queued in the
kernel, not a confirmed audit write. The Python broker step is nonblocking
for transport, requires a bounded policy callback and has no policy DB access
of its own. Receipt mismatch or ambiguous completion is a failure to reconcile,
not grounds to replay a handoff. The integration still needs bounded accept,
cross-session replay protection, trusted UID/filesystem provisioning, actual
policy callback, audit persistence and public listener/protocol migration.


## Implemented bounded worker listener

The worker accept loop consumes an already-provisioned private Linux
SEQPACKET listening descriptor (no path creation or unlink). Verify
SO_DOMAIN, SO_TYPE and SO_ACCEPTCONN before accepting; verify the connected
broker UID immediately, accept with CLOEXEC/nonblocking, and bound the task
set to the configured number of active sessions. At capacity reject the new
channel. Reject duplicate live session IDs using a bounded RAII registry;
durable cross-restart replay prevention remains a broker responsibility.
A one-shot shutdown signal closes the listener, revokes active streams and
drains terminal receipts for a bounded interval, then aborts lingering tasks.
Aggregate counts describe acceptance, peer/capacity rejection, completion,
queued receipt and failures; no per-session sensitive labels. The test-only
probe exercises a private temporary listener on one Tokio runtime, including
two live sessions, overload, duplicate ID, incorrect UID and shutdown.
No systemd unit, production socket provisioning or gateway routing changed.


## Implemented bounded Python policy coordinator

One asyncio readiness thread handles the per-session control channels. A fixed
policy pool admits a callback only after a worker permit is available; the
permit remains held until the real callback ends, even on timeout. Completion
callbacks use a separate bounded pool, and the admitted session slot remains
reserved until terminal cleanup. Transport reads, decision replies and terminal
receipts are separated; timeout, EOF, ambiguous records or a failed reply close
the authority channel and report a missing receipt as failure. No retry or
fallback. Shutdown closes sessions and drains callbacks; the actual policy and
audit callbacks must be bounded (Python cannot interrupt a running SQLite/DNS
call). This coordinator is not yet wired into installed services or public
listeners. Its real local IPC fixture covers concurrent slow/fast policy,
capacity, timeout, immediate shutdown and exactly-once completion.


## Native Fixed TCP and CONNECT gateway adapter

Both existing gateway states accept an explicitly injected NativeRelayBroker.
After canonical admission, DNS pinning, and CONNECT SNI validation, transfer
only the connected descriptors, retaining existing global/per-source/session
reservations until terminal audit and cleanup. No fallback after handoff.
Fixed TCP revalidation rejects changed relay destination host/port; CONNECT
uses the current authoritative policy for the exact connected peer. Revalidation
callbacks do not mutate an already completed session. Missing receipt is a
relay failure, never a success. A Linux worker binary accepts a provisioned
private listening descriptor and drains active sessions on SIGTERM/SIGINT.
The default installed gateway path is unchanged. Ordinary HTTP and the install
grant path still use existing protocol-specific handling; connection setup is
still threaded. Packaging and activation are deferred to integrated qualification.


## Bounded setup and HTTP response mode

The native gateway path submits connection setup through a fixed-size shared
pool; the pool has no extra accepted-connection backlog. Existing global and
per-source admission stays reserved until terminal cleanup, and saturation
returns the existing resource-limit response. The legacy path is unchanged.
HTTP still frames and spools one request under its existing budgets and
revalidates the exact connected peer before transmitting that request. After
sending the one request, it transfers the sockets in HTTP_RESPONSE mode.
The Rust response-only relay discards all additional client bytes, never
forwards them upstream, and closes after the buffered response completes.
The private, not-yet-shipped protocol is now v2: the handoff is 76 bytes,
with the final byte selecting duplex (0) or HTTP response only (1); the
55-byte control records also carry version 2. Both sides reject unknown
versions and modes; HTTP response receipts must report zero relayed upstream
bytes. Existing framing, SNI, policy and spool budgets are preserved. Public
listener migration, installer-grant lifecycle and deployment provisioning
remain incomplete.


## Owned native worker lifecycle (source-only)

NativeWorker provisions a private same-UID Unix SEQPACKET listener in a
mode-0700 temporary directory (socket 0600), starts the explicitly selected
trusted executable with only its listener and parent-lifetime descriptors,
and owns the bounded setup/broker pools. The child terminates its sessions
on parent guard loss or SIGTERM/SIGINT. New handoffs fail closed after worker
exit; no automatic retry or legacy fallback. Close drains the broker, waits
for the owned worker, and removes the private directory. This is an isolated
same-UID development launcher, not installed-service provisioning or a
separate-UID security qualification. The trusted binary selection, durable
runtime mode/provenance, service startup integration, installer-grant relay,
full public accept migration and cross-platform packaging remain open.


## Service lifetime and management-TLS Grant boundary

The native worker now acknowledges readiness over a dedicated inherited pipe
only after validating and registering its private listener on the runtime.
The owner rejects missing/wrong readiness, early exit and startup timeout;
no default fallback. The two gateway serve() functions accept an internal,
explicit native_worker_executable argument for isolated development. The
installed CLI and service units do not enable it. They own the worker through
startup, bind/sync failures, normal shutdown and unexpected worker exit, and
stop public acceptance rather than silently switching to a legacy relay.

The installation Grant relay in frp-port-allocator.py is different: it
operates on an already-established management TLS SSLSocket, and the allocator
retains its separate grant limiter until the synchronous handler returns.
Passing its raw fd would lose TLS session state and immediate grant revocation
semantics. Keep that path unchanged in this batch unless profiling justifies a
separately designed TLS-preserving adapter. This is not a general Internet
Access policy decision or a native worker handoff candidate. No new grant
permission, scope or exposure. Record the measured decision during integrated
qualification; do not claim Grant Relay Rust conversion.


## Measured relay baseline (2026-12-13, dev-drlink)

The isolated `tests/run-nra-relay-comparison.py` fixture uses real loopback TCP
sockets, exact peer-checked worker handoff, a trivial authority callback, and a
separate client/origin driver process. CPU includes service startup, equal
minimum setup/idle hold (2.5 s), transfer and child reaping, but excludes driver
CPU. No full gateway, TLS, DNS, SQLite policy or production capacity claim.
Rust 1.75 release worker, existing packaged FFI library, 32 connections x 8 MiB,
two runs per mode, all bytes and terminal receipts verified:

| Mode | Throughput MiB/s (mean) | CPU seconds/GiB (mean) | Idle active threads | PSS KiB (two samples) |
|---|---:|---:|---:|---:|
| Python | 277.78 | 6.6569 | 33 | 20625, 22089 |
| Rust FFI | 306.83 | 3.8053 | 33 | 15535, 21577 |
| Async Worker | 308.85 | 3.9841 | 5, 7 | 17771, 19667 |

Worker thread count is materially lower, but CPU/GiB is ~4.7% higher than
FFI in this short fixture. No claim of the NRA -30% target against current
FFI. Next: optimize async read/write hot path with bounded lazy buffers and
recheck the same workload, then use a real-policy full-path harness before
installed activation. Benchmark uses the existing authority seam only; do not
weaken actual DNS/SSRF or peer validation for a benchmark.


### Read quantum follow-up

Changed only async relay scratch allocation: lazy 64 KiB on first read,
matching existing FFI quantum rather than 16 KiB embedded in every task.
Existing 256 KiB directional buffer bound and per-event authorization/deadline
checks remain unchanged. Rust 17/17 focused tests passed. Same 32 x 8 MiB
fixture, two repetitions, each payload/terminal receipt verified:

| Mode | Throughput MiB/s (mean) | CPU seconds/GiB (mean) | Idle active threads | PSS KiB (two samples) |
|---|---:|---:|---:|---:|
| Python | 303.85 | 6.2500 | 33 | 20982, 23149 |
| Rust FFI | 317.30 | 3.5300 | 33 | 15522, 22378 |
| Async Worker (64 KiB) | 347.38 | 3.5614 | 7 | 17438, 19930 |

Worker CPU/GiB fell ~10.6% compared with its earlier 16 KiB sample, and
throughput rose ~12.5%. Within the new comparison, CPU/GiB is still ~0.9%
above FFI and ~43.0% below pure Python. These are two short repetitions on
one shared development host, not statistically conclusive throughput or
production capacity. The -30% target relative to current FFI remains unmet;
full actual policy/TLS/DNS paths, overload, longer transfers and soak remain
qualification work. Retain the tested change for the integrated batch.


## Native worker packaging and explicit selection

Linux Server target assets now include the executable (0755) and its SHA-256
in the target runtime-build.json executables inventory. The canonical
Server project-file manifest owns the three Python worker modules and both
Linux target worker binaries for install, upgrade, snapshot and rollback.
The offline and online bootstrap builders include the same files; Agent
payloads still include only their existing native libraries, not the Server
worker. macOS runtime records have an empty executable inventory.

Both gateway entry points accept --relay-mode worker (fixed installed
architecture path, root-owned/non-group-writable package tree, regular file
and recorded digest checks, no fallback) or --relay-mode legacy (existing
FFI/Python selection contract). Default remains legacy until the integrated
candidate qualifies. No installed unit or active service changed. The
runtime check is local package integrity, not release authentication; the
build verifier still enforces source ancestry, clean crate source and locked
build inputs. SIGTERM/SIGINT in worker mode stop the service-owned accept loop.
Source-only packaging change; all target binaries and derived release bundles
must be rebuilt and qualified before promotion. Do not substitute a binary
from another target or old source when a native build is unavailable.


## Canonical policy admission and evaluation follow-up

Native HTTP and CONNECT verify the kernel connected peer against the
approved candidate addresses and port before payload transmission. HTTP
refreshes authorization after body framing/spooling and DNS resolution,
before dialing. Native Fixed TCP filters the resolved candidate set through
the current canonical Internet Access policy and revalidates its exact
connected candidate and immutable destination. No test-only policy exception.
Real disposable SQLite policy negative tests and isolated socket handoff
tests are distinct from a real authorized-origin end-to-end positive test.

The Internet Access evaluator now reuses source/service/rule facts and
destination match results within one coherent SQLite read transaction only.
No cross-request cache, no policy/generation/expiry bypass. Existing caller
transactions remain owned by the caller. The existing explanatory traces,
candidate order and matching rules are preserved.

Measured on dev-drlink, disposable SQLite fixture, 12 rules (mixed FQDN
and IP), four candidates, 100 evaluations per version, one pinned snapshot
per evaluation. tests/run-nra-policy-comparison.py counts SQL statements
including transaction boundaries and validates authorized candidate results.

| Metric | Before | After |
|---|---:|---:|
| SQL statements/evaluation | 922 | 316 |
| Mean wall ms/evaluation | 23.9333 | 8.8639 |
| Mean CPU ms/evaluation | 23.8701 | 8.8341 |

Short local evaluator-only benchmark, not full gateway throughput or a
statistically rigorous capacity test. 65.7% fewer SQL statements and 63.0%
lower wall time in this fixture. Shared-plane implementation remains Python.
Policy hotpath/canonical/internet parity/group/expiry suites 56 PASS.

## Linux build ABI baseline

Linux x86_64 and ARM64 release assets use
`python3 scripts/build-native-linux-assets.py --target <linux-target>`.
The recipe pins Rust 1.75.0, Zig 0.14.1 (per-host archive SHA-256) and GLIBC
2.28, builds in a fresh private target directory, and checks the ELF imports
before publishing package files. The two provenance records bind the recipe,
policy, ABI auditor, actual linker target and toolchain archive digest.
The existing macOS build script and provenance are unchanged. The earlier
Linux shell builders do not create qualifying Linux records under this policy.
A matching ABI baseline is necessary, not sufficient: actual Rocky Linux 8
and native ARM runtime and install/upgrade/rollback acceptance are separate.


## Native MCP performance fixture (2026-12-14 KST)

Run on nonroot native x86_64 Linux, using the canonical packaged Rust MCP
listener and runtime library, a fresh disposable Control Plane database and
read-only AI Access fixture. No installed service, real account permission,
public TLS, managed-host dispatch or Egress destination change:

```sh
python3 tests/run-nra-mcp-performance.py --operation get_server --output /tmp/nra-mcp-info.json
python3 tests/run-nra-mcp-performance.py --operation server_read_file --output /tmp/nra-mcp-read.json
```

Each operation runs two waves each of 1, 10 and 30 simultaneous requests
(82 measured calls), verifies exact reply ID/content, durable AI activity
counts, one out-of-scope read denial and disabled principal rejection. Each
fixture stays below the unchanged per-source 120 POST/minute limit. Resource
samples include the listener and its descendants, excluding the HTTP driver.
CPU is sampled at wave endpoints including reaped children; peak PSS/FDs and
processes are sampled, not continuous high-water marks.

On dev-drlink, canonical assets from `2ba67518` (same bytes at `7bb1d64a`),
30-call waves measured:

| Operation | p95 ms (two runs) | service CPU s per wave | idle FDs after wave | SQLite FDs | peak sampled processes |
|---|---|---|---|---|---|
| get_server | 1619, 1337 | 0.73, 0.44 | 51, 51 | 37, 37 | 2, 2 |
| server_read_file (64 KiB) | 2759, 2598 | 13.31, 12.50 | 77, 77 | 63, 63 | 23, 18 |

Both operations completed 82/82, exact audit counts and HTTP 401 after
principal disable. The additional idle descriptors in these short runs are
SQLite descriptors; the non-SQLite count remains 14. They plateaued in the
second wave, not proof of long-duration leak freedom. The file operation
launches one account-bound Python child per request; get_server does not.
The current Rust HTTP path also invokes serialized bearer authentication twice
for a valid tool call, each touching last_seen. These are code-observed
performance candidates, not isolated causal latency measurements. Do not
remove account isolation, authorization or audit, or relax rate limits to
improve benchmark numbers. Evidence is short loopback fixture performance,
not the existing managed-Agent p95 target or full production qualification.
Next compare actual native MCP managed-agent dispatch and Egress mixed load;
actual policy-valid reachable origins and real hosts remain required for
full-path and long-soak acceptance.


### Signed managed Agent dispatch fixture

The same performance harness now supports `--operation managed_read_file`.
It launches two disposable nonroot AgentLoop processes and a separate
management listener against the same isolated Control DB as the actual
packaged Rust MCP listener. The test enrollment store is in-memory, while
signed requests, nonces, response MACs, claim/completion, path authorization,
result-spool consumption and audit are real product paths. No installed
host or external management listener is used. The test-only five-second
wait cap is unchanged; this is not production timing qualification.

Initial runs reproduced managed call timeouts (one diagnostic wave 7/10,
49/52 total dispatched completed). Separate SQLite connections still shared
ControlPlane batch mode/results and deferred SNI state; a deterministic
interleaving regression proved that one request inherited another request's
batch mode. Request-scoped transaction state now follows the borrowed
connection, preserving primary/nested semantics, rollback and committed SNI
refresh retry. No authorization or timeout changes were made.

The corrected fixture completed 82/82 reads with exact payloads and 82/82
job results durably consumed (42/40 split), paired intent and completion
activity, one cross-endpoint denial, and HTTP 401 after principal disable.
For 30 simultaneous calls across two Agent processes, p95 was 2217/2434 ms,
throughput 13.08/11.77 calls/s, MCP process-tree CPU 1.14/1.02 s and signed
management+Agent CPU 2.58/2.78 s per wave. Persisted job queue/run/total p95
was 632/267/758 ms over all 82 calls. This is a same-host, two-Agent fixture;
not the 30-host distributed or 100-Agent mixed-load gate. It does not meet
the historical 500/550 ms latency target, and no 600 ms relaxation is adopted.
The test evidence is retained under nra-canonical-performance.A7ZG2K on the
development host; the harness SHA256 is
c1ab6e49b9a855ba9b05cbd2bf9735aa7bb7038f5135f2bd0e21a912fb748058.


### Distributed 30-target and 100-Agent signed fixture

The harness accepts `--agents 30` or `--agents 100` (up to eight
Agent process groups) with `--claim-hold-ms 25000`. Each identity uses
its own generated enrollment keys and scoped read-only Rule. Readiness
requires a verified signed management request for every identity. The
first 30 targets are used in two waves each of 1/10/30 calls; the other
70 identities in the 100-Agent case remain authenticated idle pollers.
No production settings or rate limits are altered.

| Fleet | Authenticated | Completed/consumed | 30-call p95 (ms) | 30-call throughput/s | Job total p95 (ms, all waves) |
|---|---:|---:|---|---|---:|
| 30 (initial) | 30 | 82/82 | 2255 / 1847 | 13.10 / 15.90 | 248 |
| 100 | 100 | 82/82 | 2559 / 2862 | 11.36 / 10.03 | 290 |
| 30 (drain correction) | 30 | 82/82 | 2394 / 2181 | 11.91 / 12.89 | 353 |

The initial 30-Agent run failed the harness shutdown assertion; retained
as FAILED even though all payloads and audits matched. The 100-Agent run
passed functional and shutdown checks. The corrected 30-Agent harness
signals groups once, drains under a shared bounded deadline, records all
nine management/Agent group exit codes (all zero), and passed the repeated
82-call workload. Its audit duration p95 was 819 ms across all 82 calls.
These aggregate intervals have different start/end boundaries; their
percentiles must not be subtracted to assert an exact causal latency.
They identify non-Agent processing as a priority for per-request profiling.
The native listener's duplicate authentication and serialized database
operations remain candidates; no authentication or policy shortcut adopted.

All data are short, same-host isolated fixture observations (not 100 actual
hosts). The lightweight management listener and in-memory enrollment store
are not the production allocator topology. The historical 90-job mixed
workload, 500 ms standalone target, 550 ms mixed ceiling and 3600 s/24h
soak remain unqualified; no threshold relaxation or release claim. Evidence:
`mcp-managed-30.json`, `mcp-managed-100.json`, `mcp-managed-30-drain.json`
in the existing dev-drlink nra-canonical-performance.A7ZG2K directory.


## Remaining integrated work batches (owner continuation 2026-12-14)

1. Integration stabilization and performance: consolidated CI fixes, actual
   MCP stage profiling and safe contention/CPU improvements, with the existing
   500 ms standalone and 550 ms mixed ceilings and unchanged security gates.
   (Since 2026-12-25 the MCP limits of 2.4 are in docs/performance/MCP_ACCEPTANCE.md;
   the limits named in this record are those of its time.)
2. Native platform and install lifecycle: actual supported Linux/ARM/macOS/
   Windows and Rocky 8 install, upgrade and rollback. ABI alone is not acceptance.
3. Integrated load and endurance: actual policy-valid Egress origin with MCP
   representative fleet workload, failure recovery, 3600-second and 24-hour soak.
4. Final product acceptance: authorized real hosts, actual four MCP clients,
   Surface Reconciliation and two complete same-HEAD Full User E2E passes
   (owner lane). No merge, production or release approval implied.

Batch 1 is active. Completed checks are not replayed merely to change batches.

### MCP stage profiling and result-cache lock isolation

`tests/run-nra-mcp-performance.py --profile` selects a fixture-only timing
wrapper around the unchanged private control adapter entry point. It records
monotonic and thread CPU timings for nested functions, no credential, path,
request argument or response content. It refuses non-disposable roots and
root execution. Production does not import or launch the wrapper.

Thirty Agent identities, 82 signed managed reads and matched durable receipts
passed before and after isolating the hermetic result-cache lock from the
bridge-wide lock. A deterministic regression held the unrelated bridge lock
while consuming an already verified durable result: old code timed out;
new code completes without waiting on that lock. The hermetic-only cache
publication retains the existing complete critical section. No changes to
fresh bearer validation, authorization, audit, rate limits, job ownership,
spool expiry or digest checks.

| Stage (all calls, inclusive wall ms) | Before median | After median |
|---|---:|---:|
| First authenticate | 31.6 | 17.1 |
| Tool-side authenticate | 76.6 | 29.6 |
| Authorize | 24.6 | 52.4 |
| Dispatch endpoint | 575.6 | 294.4 |
| Await result | 341.2 | 196.9 |
| Consume durable result | 26.1 | 17.3 |
| Enqueue | 7.1 | 9.9 |

30-concurrent HTTP p95 before 2855/2454 ms, after 2431/2133 ms. These
instrumented runs are diagnostic, not a controlled causal comparison: the
after run overlapped a separate managed-job regression. Nested timings overlap;
do not add them or subtract aggregate percentiles to infer exact stage costs.
All 82 calls passed in each run. The 500 ms goal remains unmet. The confirmed
lock dependency is removed; continued profiling under an otherwise idle host
and optimization of remaining latency and Egress CPU are required. Evidence:
`mcp-profile-30.json` and `mcp-profile-cache-lock.json` in the existing
nra-canonical-performance.A7ZG2K dev-drlink evidence directory.


### Direct bridge lock profiling and redundant activity writes

The fixture profiler now times actual bridge lock acquisition by stage and
records exact source hashes. Three sequential same-host 30-Agent profiles
(each 82/82 signed reads, durable receipts and all nine fixture process exits
zero) characterize two changes. No other regression suite was deliberately
run during the measured waves; host load is not an exclusive reservation.

| Metric (wall ms) | Baseline | Request-owned enqueue experiment | Retained same-second activity coalescing |
|---|---:|---:|---:|
| Initial authentication lock wait median/p95 | 18.70/210.87 | 42.85/378.35 | 10.49/144.73 |
| Tool authentication lock wait median/p95 | 47.65/303.13 | 73.48/448.00 | 21.18/205.54 |
| Dispatch lock wait median/p95 | 127.70/555.75 | absent | 56.98/339.22 |
| Tool last_seen record median/p95 | 1.55/21.22 | 1.99/37.93 | 0.05/0.08 |
| Dispatch endpoint median | 404.95 | 254.81 | 314.87 |
| Authorization median | 59.95 | 95.16 | 109.16 |
| HTTP p95, 30 concurrent (two waves) | 2977/2350 | 3070/2857 | 2867/2696 |

Removing the enqueue lock only on request-owned connections passed focused
regressions but increased contention elsewhere and worsened both paired
HTTP observations. The experimental product and test edits were restored;
no such lock removal ships. The retained change skips an identical
second-resolution last_seen write using the freshly authenticated row; the
conditional SQL also avoids repeating an already identical value. Every
authentication still validates current credential state, resource, and
revocation, with unchanged authorization, job and audit rules. Regression
proves one write per distinct observed second, no write for invalid or
now-disabled identity. This removes deterministic redundant work; the two
HTTP wave results do not establish an end-to-end speedup. The 500 ms target
and 550 ms mixed ceiling remain unmet/unqualified. Next profile the current
policy evaluator and DB contention in representative conditions before
further changes. Evidence in nra-canonical-performance.A7ZG2K on dev-drlink:
`mcp-lock-profile-baseline.json`, `mcp-lock-profile-owned-enqueue.json`,
`mcp-lock-profile-touch-coalesce.json` (exact wrapper/source hashes inside).


### Policy SQL reduction and decision equivalence

The fixture profiler records SQL execution count and wall/thread CPU time by
verb and function stage (no SQL text, bound values, credentials or content).
It times MarkableConnection.execute, not subsequent row materialization or
all SQLite work. Nested stage measurements overlap. All measurements are
from the actual signed 30-Agent loopback fixture, not production throughput.

Policy mode, enforcement and row version are now read in one statement;
SQL limits candidate rules to the authenticated Identity; permission group
membership expands through one join instead of one query per member. Every
request reads the current policy. Reference capture and claim-time version,
expiry, credential and scope revalidation are unchanged. The two SQL-count
regressions fail on the predecessor (policy 2 reads, two-member group 3 reads)
and pass with one read each. The 920-case legacy evaluator equivalence test,
remaining evaluation tests (5 total), claim revalidation (28), reference
integrity (11) and native HTTP/official SDK interop passed.

| Metric | Baseline | Reduced SQL |
|---|---:|---:|
| Core evaluator direct SELECT count (median) | 7 | 6 |
| Core evaluator wall median (ms) | 73.10 | 166.52 |
| Full authorization wall median (ms) | 110.76 | 206.90 |
| Full authorization thread CPU median (ms) | 18.43 | 25.12 |
| HTTP p95 at 30 concurrent (two waves, ms) | 3413/3150 | 3873/3075 |
| Verified signed reads / durable consumption | 82/82 | 82/82 |

Both runs completed cleanly with all nine fixture process exits zero. The
query savings and coherent policy/version read are deterministic; the wall
and CPU observations do not establish a performance improvement. Retained
as a bounded query reduction and policy consistency change, not a latency
qualification. The shared host is not a reserved benchmark system. Continue
per-function CPU/contention investigation; no cross-request authorization
cache, weakened references or changed thresholds. Evidence in
nra-canonical-performance.A7ZG2K: mcp-policy-profile-baseline.json and
mcp-policy-profile-sql-reduced.json, including exact source hashes.


### Corrected load driver and low-interference timing baseline

The old HTTP fixture created a urllib opener per request. Python 3.12
constructs a default HTTPSHandler and loads system CA roots even for these
plain loopback HTTP calls. This is driver work, not MCP server work.
The corrected fixture defaults to a fresh direct HTTPConnection per call
with the same request bytes, bearer, correlation/content checks and timeout;
no redirects, ambient proxy or public TLS change. The legacy driver remains
an explicit historical comparison option. `--endpoint-samples` removes
periodic procfs scans from timed waves and reports no peak resource values;
endpoint resource snapshots, driver CPU and host-wide PSI deltas remain.

All five sequential 30-Agent, 82-read fixtures passed exact data, durable
job consumption, access denial, audit and shutdown (nine group/listener
receipts each). No deliberate overlapping test; shared host had unrelated
work, so these are diagnostic rather than reserved-host qualification.

| Driver/sampling | 30-call p95 (ms, two waves) | Driver CPU (s, two waves) | MCP tree CPU (s, two waves) |
|---|---|---|---|
| urllib, periodic | 3105/2952 | 12.364/10.288 | 1.89/1.69 |
| urllib, endpoints | 2369/2642 | 9.544/8.744 | 1.43/1.61 |
| direct HTTP, endpoints | 2362/1824 | 0.128/0.122 | 2.75/2.34 |
| same harness urllib confirmation, endpoints | 2993/2562 | 13.187/12.459 | 1.57/1.08 |
| direct HTTP, endpoints, stage profiler | 2154/1978 | 0.114/0.099 | 2.30/2.47 |

The direct driver eliminates most measurement-side CPU; it does not claim
product CPU improvement. Host CPU pressure was lower in direct unprofiled
waves (0.365/0.305s of host-wide some stall vs legacy confirmation
1.505/1.337s). Pressure is host-wide, not per-service attribution. Current
corrected stage profile still shows authorization wall/thread CPU medians
439.44/38.72 ms, evaluator 374.21/32.74 ms, tool authentication lock wait
80.80/0.11 ms, dispatch lock wait 52.08/0.09 ms, enqueue 10.39/1.62 ms,
await result 210.45/5.11 ms. Nested spans overlap; wall minus thread CPU
is not an isolated GIL or SQLite wait measurement. Prior profile records
remain historical observations, not the new matched baseline. The 500ms
standalone target remains unmet. Next isolate bounded authorization-stage
scheduling in the corrected fixture (no held-result slot coupling), then
adopt only evidence-backed safe improvements; retain all fresh policy and
audit gates. No product transport or authorization change in this batch.
Evidence directory nra-canonical-performance.A7ZG2K: mcp-unprofiled-periodic,
mcp-unprofiled-endpoints, mcp-direct-endpoints, mcp-legacy-endpoints-confirm,
mcp-direct-profile (JSON). Corrected harness sha256
57dd2a5d71d7e6f9b6aae0fa6f3761bb32dc3a7cd9cc1de77a815909ab921806.


## Owner implementation-first sequence (2026-12-14; supersedes the earlier batch order)

The current Rust MCP transport/OAuth front end, asynchronous connected-socket
Egress relay, native bounded output/process capture, event notifications and
Python authority remain the foundation. Stop incremental performance tuning
until the selected conversion inventory is implemented and integrated.

| Implementation tranche | Remaining work and boundary |
|---|---|
| I1 Egress native public ingress | Move readiness/accept ownership to Rust; reuse existing private worker and validated TCP descriptor boundary; bind/listener configuration and admission authority stay with Python. Integrate HTTP/CONNECT and dynamically managed Fixed TCP listeners; preserve overload audit, shutdown and no replay/fallback. Move protocol framing/streaming runtime work as feasible without duplicating policy, SNI/SSRF checks or widening request limits. |
| I2 Native MCP runtime integration | Reuse the existing public Rust listener; finish bounded internal scheduling, result transport and cancellation integration, eliminating avoidable runtime copies/thread churn. Python authenticates and authorizes fresh requests, owns durable job/nonce/audit and result consumption. No second dispatcher or policy implementation. |
| I3 Executor/supervisor lifecycle | Complete selected event-driven POSIX process and I/O lifecycle helpers in the existing runtime, with cleanup, bounded streams, cancel and reattach contracts. Keep account selection, durable job ownership and policy in Python; use existing Windows Job Object implementation and evaluate the conditional Windows native executor without silently authorizing a full rewrite. Keep official FRP in Go. |
| I4 Integration freeze | Wire every admitted change, resolve conditional inventory with evidence, audit boundaries and compatibility, regenerate the canonical native assets/package/provenance once after the source batch. No installed activation. |

Then run consolidated functional/security/platform and representative load
checks, tune measured defects and bottlenecks, and complete NRA-6 exact-head
qualification (including mixed load, soak and actual User E2E gates). During
I1–I4, compile and run only minimum deterministic affected contract and
security regressions; no repeated performance runs or full package cycles.
Existing CI may finish without duplication. Do not relax 500/550 ms or
other recorded targets. Grant Relay management TLS stays unchanged absent
a separately justified TLS-preserving design. All historical measurements
remain evidence, not a final qualification.


### I1 design: native public accept task (source batch)

Use one reusable Tokio task per owner-provisioned TCP listener on the native
runtime, not a new public protocol or a process per connection. The trusted
owner retains bind/listener configuration and authoritative policy/setup.
A private connected Unix SEQPACKET channel authenticates the owner UID; one
credit permits one native accept and one descriptor response. No read of
client application bytes, outbound dial, policy decision or replay occurs in
this task. There is no unbounded descriptor backlog; a failed transfer closes
the accepted descriptor and ends the task. Stop or owner loss closes the
listener. The receiver must validate the transferred connected socket and
listener identity, run existing admission and fresh policy checks, and
close it on any error. The shared runtime's listener registration/removal,
Python receiver and actual HTTP/Fixed TCP wiring remain I1 integration work.
No public CLI/schema/config/privilege change, installed activation or legacy
rollback removal. Verify exact credit/FD ownership, peer UID, descriptor type,
shutdown, invalid/truncated control and no second accept without credit.


### I1 source integration: shared native listener registry and gateway dispatch

The existing Egress worker now optionally receives an inherited private
SEQPACKET registry descriptor at startup. Its existing Tokio runtime hosts
the relay listener and dynamically registered public accept tasks together.
A registration transfers exactly two descriptors (owner-bound TCP listener
and dedicated credit channel) in one versioned record. The registry validates
local owner credentials, rejects duplicate socket cookies and caps live
listener tasks at 4096. Each listener acknowledges readiness only after its
own TCP type/listen and channel checks. Each credit permits one accepted
TCP descriptor; no client bytes or policy decisions are handled in this
registration protocol. Owner half-close revokes the listener, drops the
native listener reference before channel EOF, and the owner drains any
raced accepted descriptor under a bounded deadline. The new production-path
worker readiness record is DRNE3 READY; source-mismatched old workers fail
closed. The old no-registry launch remains for existing private relay probes.

The Python NativeWorker provisions the private registry and validates each
accepted descriptor against its registered local address/port, family,
TCP type, connected peer and non-listening state. The dedicated channel
binds it to the existing configured listener; no public caller can register
one. A shared socketserver adapter selects the credit channel instead of
the TCP listener in native mode. HTTP/CONNECT serve() and dynamically
managed Fixed TCP RelayServer now use that adapter. Existing Python
admission limits, overload audit, policy, DNS/SSRF, SNI, setup pool and
connected-socket relay authorization remain unchanged. A broken native
channel terminates acceptance without silently falling back; legacy mode
remains explicitly selectable and unchanged. Fixed TCP retains its existing
per-listener Python dispatch thread, not a thread per native relay session.
No new package payload paths or installed-service activation in this batch.

Pinned Rust 1.75 worker compilation and five targeted Python contract tests
passed: actual two Gateway classes through one worker with Python socket
accept forbidden, duplicate registration and removal/rebind, mismatched
accepted descriptor rejection, worker exit and parent-guard revocation,
and startup failure cleanup. The gateway dispatch seam test substitutes the
post-accept handler; it is not full policy/data-plane acceptance. No new
performance benchmark, full regression, package regeneration or release
qualification is claimed. I1 still needs the selected HTTP framing/body
runtime migration and an integrated audit of setup/lifecycle boundaries.


### I1 source integration: bounded native HTTP I/O

Linux Egress worker mode now loads the existing companion Rust cdylib
from the selected executable's sibling path. Installed selection validates
both files and manifest in the same trusted root-owned tree, without
ambient library search or fallback. The versioned narrow ABI borrows the
owner's descriptors; it never binds, dials, closes descriptors or selects
policy. Rust receives the header boundary in the existing 4096-byte read
increments and 65536-byte captured limit, retaining the body/CONNECT prefix.
Exact remaining Content-Length bytes are received in bounded chunks into
memory or the existing owner-created anonymous spool descriptor. Disk spool
transmission uses bounded native pread/send to the previously authorized
upstream. Existing per-read timeouts and body limits are maintained; no
additional request bytes are read by the exact-body operation. Explicit
native failure does not retry partially consumed data. Small already-spooled
memory sends retain the existing socket.sendall path. Canonical Python
HTTP parsing, header/CL/TE/Connection validation, authorization before
body spooling, aggregate and per-source spool budget, DNS/SSRF, exact-peer
revalidation, CONNECT ClientHello/SNI and audit stay authoritative. The
native I/O executes through the existing bounded setup pool rather than
introducing a separate public dispatcher. Legacy mode remains explicit.

Source-built pinned Rust1.75 compilation and five focused tests passed:
fragmented header/prefix, capture limits, exact body/next-byte boundary,
EOF/timeout, anonymous 512KiB spool and exact transmission, actual SQLite
policy denial/incomplete/duplicate Content-Length before dial and spool
release, worker lifecycle and companion library integrity. These are
implementation contracts, not final positive policy-path/load qualification.
No package rebuild, performance measurements or full-suite redispatch.
I1 selected ingress and HTTP body I/O are wired at source level; integrated
boundary review remains part of I4. Continue I2 native MCP scheduling/result
transport/cancellation and I3 executor lifecycle before tuning.


### I2 source integration: bounded native MCP control transport

The existing Rust MCP public server now owns four independent private
transport admission lanes (tool calls 64, general/control 32, Agent claim
32, Agent completion 32). These are initial bounded transport capacities,
not an alteration of the AI Access policy or the existing post-authorize
endpoint dispatch budget. They apply before sending the private frame.
A saturated tool lane returns the existing retryable busy result before
dispatch; other transport exhaustion is unavailable, not bad credentials.
Held claims and tool waits cannot consume completion permits. The one
Python authority replaces per-request thread creation with a reusable
160-worker maximum pool and nonblocking admission, with no unbounded
executor queue. The native lanes are distinct from the signed management
Agent path. These limits are explicit implementation choices, to be
qualified and tuned in the consolidated campaign, not proven optimal.

One owned Rust task holds a transport permit until the authority exchange
finishes even if its HTTP waiter disconnects. No automatic replay occurs
after a write, invalid reply or disconnect; the existing durable execution,
job ownership, spool consumption, cancellation policy and audit remain
Python authority. The change does not add a public MCP cancellation
notification or equate disconnect with cancellation of an authorized job.
Private connection/write setup is bounded at five seconds; execution
retains the actual policy timeout. Python frame ingress and response
writes have bounded idle timeouts. Both ends retain the 2 MiB frame limit
including newline; Rust parses directly from bytes, checks the boolean
reply envelope and moves tool result values rather than cloning them.
No second policy implementation, bearer cache, permission relaxation,
new dependency or installed-service activation.

Pinned Rust1.75 compilation and three focused transport tests passed
(independent admission lanes, dropped waiter retains capacity through
exactly one exchange, malformed response never replayed). The bounded
Python pool reuse/refusal contract (1), existing post-authorization call
budget (6), and actual source-built native HTTP/OAuth/AI Access/Agent
completion and official SDK interoperability (1) passed. Eleven focused
tests total; no performance benchmark, full suite or package regeneration.
I2 selected scheduling/result transport/disconnect lifecycle are wired at
source level. Continue I3 executor/supervisor integration and I4 whole
runtime review, canonical package regeneration, then qualification.


### I3 source integration: process exit and bounded stdin lifecycle

The existing native MCP runtime now uses Linux pidfd_open and polls the
child exit descriptor together with stdout/stderr, while preserving the
existing waitid(WNOWAIT) observation and Python-owned reaping. Older
kernels retain bounded waitid checks; the existing macOS NOTE_EXIT
watcher retains its bounded checks and receives CLOEXEC. Actual macOS
lifecycle qualification remains outstanding; no claim of a new macOS
event-driven path. The native drain's existing post-leader-exit bounds,
timeout, final EOF and process-group cleanup contracts remain intact.

A versioned Rust pump ABI extends the same drain implementation to
nonblocking stdin plus both output streams for one-shot captures. The
caller provides the existing authorized input buffer and owns descriptor
closure; the callback closes stdin at complete input or incomplete/failed
input. No Python stdin writer thread is created on this path. Existing
account-bound file executor, isolated server-local executor and Agent
capture callers reuse capture_process; legacy native libraries retain
the old writer compatibility path. No new process launcher, job owner,
credential selection, signal authority or command policy.

The durable POSIX Agent supervisor now uses the native bounded input
writer with a deadline and exact partial-byte receipt. Python retains
the 64KiB chunk / 1MiB cumulative quota, identity, ownership, metadata,
process group, restart recovery and exit receipt. Partial failure is
persistently accounted and logically revokes stdin; no retry through
another path or successful EOF claim after closure failure. Explicit
Python/legacy auto fallback uses the same bounded partial accounting.
A native selection failure also closes the already-spawned stdin.
The native write/pump requires the embedding Python process's ignored
SIGPIPE disposition. No ownership/policy or signal boundary is relaxed.

Linux source-built Rust1.75 and 19 distinct focused tests passed across
the I3 checks (one initial capacity-dependent test skip corrected by
filling the pipe and rerun). Actual pidfd and forced old-kernel path,
child exit without reaping, descendant-held pipe bounds, partial input
deadline and closed pipe, native 1MiB input with both outputs without
a Python writer, timeout/reap and final-drain errors, durable Agent
stdin/EOF, partial replay refusal and restart/PID reuse, plus native
HTTP/official MCP SDK interop. No full regression, performance test or
canonical build during I3. Existing Windows FrpAiExecutor.ps1 uses
CreateJobObject/AssignProcessToJobObject and KILL_ON_JOB_CLOSE. Keep that
implementation; full native Windows rewrite is conditional on the
integrated actual Windows resource/lifecycle measurements and separately
authorized scope. Actual Windows/macOS/Rocky8 tests remain unqualified.

I3 selected native source integration is complete; I4 must reconcile
the complete runtime inventory and boundary audit, fix any integration
defects and regenerate the canonical assets/provenance/package once.
Then begin consolidated testing and measured tuning, not another
isolated performance-first loop.


### I4 integrated source inventory and native build provenance

Reviewed I1-I3 runtime entry points and packaging boundary. The selected
source inventory is wired: Egress shared listener registry, bounded HTTP
framing/body I/O and async connected-socket relay; native MCP front end
and bounded authority transport with one durable job authority; POSIX
native child exit observation, bounded input/output pump and Agent input.
No second policy engine, new public service, account-selection change,
database migration, or installed activation. Existing Go FRP, explicit
legacy Egress/runtime fallback and Python policy/SQLite/metadata remain.
Windows Job Object execution remains the current implementation;
conditional full native rewrite awaits actual Windows measurements and
separate scope. macOS retains bounded NOTE_EXIT checks. The existing
Python authority's shutdown waits for active requests, as before; final
long-request shutdown/recovery behavior is a qualification item.

The new MCP control_transport module exposed an incomplete source hash
inventory in the packaging verifier. Both builders now hash the whole
Rust source inventory and the verifier checks the complete source tree
for committed/working-tree drift, required module presence and exact
source hashes. Focused provenance tests cover changed and unlisted
modules and existing recipe/binary checks. No provenance relaxation.

Native source build input is frozen for one existing native-assets-only
matrix run (Linux x86_64, Linux aarch64, macOS arm64). The macOS package
must be rebuilt too: the all-target runtime verifier rejects stale
Darwin source provenance. Do not replace its manifest with a fabricated
source SHA. Import only successful exact-source artifacts, verify all
assets and rebuild the derived distribution once, then start consolidated
qualification. Source completion is not product qualification or release.


## Expanded implementation inventory — owner update 2026-12-14

The first source batch I1–I4 is complete and package `c1414072` is frozen as
prior development evidence, not the final candidate. The verified Claude
audit (17645af6, supplementary c1e5864b; SHA256
5e33ef67ffb4a68d44b62ffe75f51167f4daa990b3b1ce4843ce7e66be7a55cb)
and supplemental code audit at c1414072 were reconciled in the
[canonical roadmap](../../docs/DATA_RELAY_ROADMAP.md). Claude did not
deeply inspect Inbound Access or Port Allocator; the current audit adds
those paths without contradicting the single-authority architecture.

| Remaining implementation tranche | Status / boundary |
|---|---|
| NRA-1A Egress setup | OPEN: bounded async validated-IP dial, cancel/loser cleanup and ClientHello framing using existing worker; Python DNS/SSRF/SNI policy. |
| NRA-2A Management API | OPEN: bounded native ingress and event-driven held claim; separate completion capacity; Python signed identity/nonce/claim/attempt/complete/audit authority. |
| NRA-2B Agent communication | OPEN: reusable bounded native transport under identical TLS/CA/proxy/identity context; no replay or trust fallback. |
| NRA-4A File/Process Worker | OPEN: native bounded account/path-scoped helpers; reuse existing I/O lifecycle and public error/permission contracts. |
| NRA-3A FRP Access Plugin transport | OPEN: native bounded callback ingress/dispatch; official Go FRP and Python Remote Access policy unchanged. |
| NRA-5 structural fixes | Preserve single durable authority; resolve redundant nonce I/O and contention safely, no DB rewrite or weaker durability. |
| NRA-5A / NRA-4B | Conditional Grant Relay TLS-preserving transport / Windows full executor; record design disposition, no automatic scope expansion. |
| Integrated freeze/NRA-6 | After all selected paths wired, audit/fix, regenerate canonical assets/package once; consolidated tests and tuning, actual native host lifecycle, mixed load/soak and same-HEAD acceptance. |

Prior isolated 30/100-Agent 82/82 receipts, p95 2.162–2.582s /
5.202–6.086s and queue p95 143.65/1534.5ms remain baseline evidence only.
Worker CPU 3.5633 vs FFI 3.7704 vs Python 6.2766 s/GiB in connected TCP
comparison is not actual-policy full-path or the FFI30% target. Management
fixture identity/1s claim hold do not establish production root cause.
No new benchmark during the added implementation batch. Earlier completion
statements in this ledger apply only to I1–I4, not expanded scope.


### NRA-1A source integration: validated numeric dial and ClientHello framing

Linux Egress worker mode now loads two narrow versioned ABI functions
from the same verified companion library. The native connection race
operates in the existing bounded Python setup pool, with nonblocking
numeric IPv4/IPv6 sockets, poll readiness, family interleave and stagger,
an overall deadline, and bounded shutdown observation (100ms). No
resolver, new per-candidate thread, new runtime service, TLS termination
or policy evaluator. Python reserves the existing shared outbound attempt
semaphore (one blocking bounded acquisition, additional nonblocking slots)
before entering Rust. Native in-flight FD count cannot exceed the reserved
slots; remaining candidates reuse them, maximum eight. RAII closes all
losing or cancelled descriptors; only one connected CLOEXEC FD is
transferred and Python verifies actual numeric peer and port before use.
Native failure is terminal, no legacy retry. Explicit internal injected
fixture connectors retain their original path. HTTP/CONNECT and Fixed
TCP production worker selection wire this helper, while installed legacy
default and separate management TLS Grant Relay remain unchanged.

The native bounded ClientHello record/handshake and SNI extension parser
preserves the existing status/error taxonomy, including incomplete,
malformed, ECH and duplicate-name denials. It borrows the mutable buffered
input without the old bytes(buf) copy; a complete single record requires
no handshake copy. Fragmented records are bounded and reassembled by Rust;
Python retains the existing bounded read/deadline and canonical hostname
or IP binding, and forwards the exact original bytes only on success.
This does not replace the existing policy, DNS/SSRF or audit decisions.
No production service activation. The native dial is readiness-based in
the existing bounded setup pool, not a rewrite of the whole setup pool
into the worker Tokio runtime. Cancellation here observes gateway
shutdown, not a new public cancellation protocol.

Pinned Rust1.75 source compile and five new targeted tests PASS
(sj_ed5a0ac3b5acbc4b5a46c52517a3bd68): IPv6 failure/IPv4 numeric
success without Python dial threads or DNS, shared-slot exhaustion,
candidate cap, cancellation/FD recovery, actual HTTP post-authorization
seam, ClientHello legacy parity on every truncation/fragment boundary
and deterministic mutations. Explicit ECH/duplicate SNI and three
existing legacy connection/fragment contracts PASS
(sj_93c2db2d1766144a2f80e70b96c428eb). Existing actual SQLite fixture
wrong-peer refusal and worker lifecycle tests PASS
(sj_ff5f66d0d2870a6ec59ce8c31bf5e733 for the three successful tests;
sj_8d96f756df5ac4ef802215f584f1f60d for corrected parser/test selection,
HTTP/Fixed TCP wrong-peer and worker exit; structure lint PASS).
The initial test invocation contained a wrong fixture attribute and
test name, corrected in the new test/rerun. Loopback post-authorization
seam is not full positive public policy/real target qualification.
NRA-1A selected source integration complete; actual-policy connection,
concurrent full-path, teardown and performance qualification remain
part of NRA-6. Native artifacts intentionally unchanged until the
expanded inventory freeze. Continue NRA-2A/2B/4A/3A.


### NRA-2A source checkpoint: native ingress and one-shot held claims

The actual allocator startup now selects the existing native runtime
companion in auto/required Rust mode for Linux accept4 (borrow existing
nonblocking listener, transfer one CLOEXEC socket; no new public listener)
and a versioned bounded Rust wake/deadline queue. The existing socketserver
selector provides ingress readiness. Python retains the existing SSLContext,
TLS handshake, HTTP framing/parser, routing, authenticated signature/nonce
admission, authoritative claim/attempt/completion, response MAC and audit.
Native receive does not read encrypted application data from a raw TLS FD.
The shared bounded server adds a lazy reusable daemon ingress pool,
bounded by the existing active plus parked capacity, with reservations
before submission, worker-start failure recovery and idle retirement.
Old auto-mode artifacts select the compatibility path before any request;
required Rust fails if the new ABI is absent. No fallback after native
request admission or new service/port.

The native deadline queue multiplexes opaque tokens, notifications and
deadlines using one dispatcher. A token retains its bounded capacity
until the continuation terminates; notification before arming is kept,
no duplicate concurrent ownership, remove/stop wake safely. At actual
Allocator POST /v1/ai-jobs/claim, an authenticated, nonce-committed empty
one-shot request can transfer ownership of its exact TLS handler after
the ingress worker unwinds. It releases the active slot and retains no
DB/registry lock or request-owned ControlPlane during the hold. Existing
host-specific DB watcher notification plus <=1s fallback rearm the
continuation. A fresh plane performs the existing current claimant/policy
and attempt checks; the original response key and nonce sign the reply
once, with no re-authentication or nonce replay. Continuation workers
are capped at four (and <=half the active slots for normal capacities)
and must acquire the existing active budget. Native and legacy parked
requests share one cap; allocator loader reuses the same bounded-server
module instance as ControlPlane, repairing the split thread-local slot
ownership. Existing persistent HTTP requests retain the synchronous
held-claim contract for now; this is explicit protocol compatibility,
not a retry after failed native exchange. Server shutdown stops queue,
retires subscriptions and closes original held TLS sessions. Connection
loss does not imply cancellation of an already claimed durable job.
The old daemon lifetime for active installer tunnels is retained.

This is a substantial NRA-2A source checkpoint, NOT completion of all
native Management transport. Persistent held-claim/keep-alive integration
and bounded decrypted HTTP framing ownership remain to be reconciled
with NRA-2B's actual Agent connection reuse; preserve current parser and
TLS semantics, not duplicate the TLS authority. Current continuation
opens a fresh plane on relevant wake/fallback; its CPU/DB behavior,
overload and real installed full-path behavior remain to be measured
after source freeze. No performance claim or installed activation.

Rust1.75 builds and native deadline queue unit tests2/2 PASS
(sj_5d5431bfc939bff52d1fccb1d9cea6e6, sj_54dc1abc3eab1716fb9940a604378c9e).
Actual allocator signed TLS test using the production listener factory,
real CA and registry/SQLite: two held claims share cap, replay denied,
capacity refusal signed empty, persistent compatibility shares cap,
one job delivered exactly once with correct nonce/MAC, completion
succeeds while another claim is held, shutdown releases subscription,
token and TLS socket. Existing signed admission/failed nonce write
2/2 and existing slot/parking tests12/12 pass
(sj_13edeadbd1bb09b1c75c6511cf6b141e; test portion passed, structure
check initially failed after factory relocation). New native accept
CLOEXEC/nonblocking and reusable pool capacity/reuse/failure tests3/3
and final actual TLS test pass (sj_691fc1f653e8f7c38c760e5cbf4d4a7a).
Initial test harness HTTPSConnection context manager error and
single-slot test admission race corrected; preexisting stale Egress
test fixture missing native_broker set to None. No product security
relaxation. Moved factory exposed three preexisting swallowed TLS
cleanup/timeout errors: fail closed on timeout setup failure, log
cleanup failure; canonical structure baseline pruned three stale
entries only (296->293), check PASS sj_141b102305f3ce2b5368f72339fdfe7e.
Native package rebuild and integrated test/performance campaign remain
deferred until all additional implementation is integrated.


### NRA-2A/2B source closure at the existing TLS boundary (2026-12-14)

The same MCP runtime companion now owns bounded decrypted read/write
framing via versioned drlink_framed_read_v1/write_v1. The Rust loop uses
a bounded 64KiB working chunk, enforces the caller's exact length or
canonical parser EOF, rejects incomplete frames and advances partial
writes without rewind/retry. Callbacks borrow the existing Python
SSLSocket/HTTPResponse and buffered handler streams; no raw encrypted
FD access, duplicate HTTP parser, resolver, TLS configuration or new
authority. Native writes preserve the original overall per-send
deadline. Actual Allocator POST and DELETE body reads preserve existing
content-length and route limits, reject incomplete bodies before
signature/nonce admission; JSON response bodies use native writing and
a partial response is terminal (no second status/body). Existing
rejected-body drain, Grant Relay and TLS/HTTP framing rules remain.

Held Claim registration now accepts both close and keep-alive request
forms. On successful deferral the current handler exits without closing
the original TLS session; its eventual authenticated response carries
Connection: close. This is legal HTTP/1.1 server-directed retirement,
not an extra request, fallback or new protocol. Ordinary immediate
requests may retain their connection; bounded Native/Legacy parked
capacity and completion/control slots are preserved.

NRA-2B implements the reusable TLS-preserving transport in the actual
AI AgentLoop and long-lived Lifecycle worker, including nested catalog,
heartbeat, receipt and status operations. One thread-owned connection,
one context, one lazy reusable idle retirement thread (one-second idle
cap), no per-request Timer or unbounded pool. Rust owns decrypted
frame transfer; stdlib HTTPSConnection retains the existing TLS
handshake, certificate/hostname validation, CONNECT and canonical
HTTP state machine. Native writes over established SSLSocket only;
initial connection/CONNECT uses the stdlib. Exact signed request bytes
and original Python response MAC/nonce verification retained. Context
and connection reuse only with matching pinned CA content, origin,
root, machine identity/key/MAC fingerprints and customer proxy
fingerprint. Trust/identity/proxy change closes before reuse. Default
platform trust or explicit insecure lab mode has fresh context and no
connection reuse. Proxy is selected by the existing config, authenticated
CONNECT stays at the proxy, ambient proxy/no_proxy ignored. No implicit
redirect, retry, direct fallback or replay after failure. Invalid or
unverified responses retire the session. CLI one-shot, HTTP lab and
unsupported auto-mode native ABI retain existing compatibility path
selected before exchange; explicit required Rust fails if unavailable.
Windows full native port remains conditional. Lifecycle intent/reconnect
semantics and existing idempotent completion retry contract unchanged.

This is source integration of the selected hybrid runtime boundary,
not a full Rust TLS stack or end-to-end async network engine. The
existing Agent loop/event wait and Python canonical TLS/HTTP parser are
deliberately retained rather than duplicate trust/framing. Actual native
OS/Single-443 compatibility, sustained connection churn/CPU/latency,
mixed load, recovery and throughput remain NRA-6 qualification; no
performance claim, installed activation or package regeneration.

Pinned Rust1.75 build and native frame read/write3/3 PASS
sj_e8d631046a970f0cbd97764a7387366c; actual signed Allocator/Agent TLS
admission4/4 (including keep-alive Held Claim and actual direct/auth
CONNECT connection reuse, no ambient proxy bypass, pinned CA change,
lost response no replay), Agent loop/client bundle11/11, response
integrity12/12, structure lint PASS sj_138df589747247fccd803d627e103dbf.
Lifecycle reconnect/transport scope8/8, existing TLS4/4 and Proxy3/3
PASS sj_420ec102f9113f637ad5da41a2a592ea. Final expanded actual TLS
test verifies wrong proxy credentials do not use Direct, truncated
signed body rejects before nonce consumption and injected partial
response cannot emit a second response; PASS (expected injected
server traceback), structure lint PASS sj_223ddcdf57f85d4a4da51fda972de007.
Total 45 distinct focused tests across final relevant runs (3 native,
4 admission, 11 Agent,12 MAC,8 lifecycle,4 TLS,3 proxy), not full E2E.
Prior native accept/queue/pool evidence remains valid for earlier
checkpoint, no redundant full regression/performance.
Continue NRA-4A and NRA-3A, structural/conditional dispositions, then
one integrated native asset and development package freeze.


### NRA-4A source integration: shared native file operations and selected-account child

The shared `drlink-mcp-runtime/src/file_ops.rs` handles exact bounded
read/write/delete (including upload/download aliases) under the current
OS account. Agent `execute_local` selects its library ABI before
operation. Python retains canonical path and pattern authorization,
content/base64 decoding, response shape and typed LocalFileNotFound;
native receives only the already-authorized literal operand. The
native descriptor walk rejects traversal and symlink components,
uses nonblocking no-follow read and opened descriptor regular/single
link checks, enforces the existing 1MiB byte cap, preserves read
truncation and missing/error distinctions. Write creates missing
in-scope directories, requires verified parent, exclusive 0600 temp,
sync, exact inode/link recheck and relative replacement, removes only
its own unchanged temp. Delete preserves existing regular-file unlink
semantics, including not exposing bytes via hard links. Descriptor
identity rechecks narrow pathname races; no claim of stronger
filesystem sandbox or immunity to all concurrent namespace mutations.

Server-self Full Control selects an existing locally configured
account/roots and authoritative rule before native execution, retains
the 2MiB request limit, sanitized environment, existing Popen uid/gid
and supplementary group selection, private pipes, own process group,
35s timeout and bounded native capture/cleanup. The existing managed
Rust MCP executable accepts a private single `--file-worker-v1`
mode before Tokio/listener startup (DRF1 bounded binary request/receipt,
no policy, new port, shell or privilege transition). Its shared file
operation source is included in both runtime and MCP build provenance.
Installed selection validates trusted regular executable and managed
directory modes plus matching package record/source inventory/hash,
caches identity-bound verification; old native ABI selects explicit
compatibility before execution, never reruns a native failure. Source
fixture uses existing test-only binary selector. Process query uses
existing ps columns under the same selected account, 5s timeout and
first 200 lines directly; no intermediary Python interpreter. Agent
process query already calls ps directly. Preserve the distinct
restricted Server-local Executor's protected-segment/owner/mode and
Git/test allowlist child; do not substitute Full Control semantics.
Rule-prefix aliases whose resolution may depend on the selected OS
account retain the existing Python policy child before dispatch.
Ambiguously encoded write operands are conservatively denied. This
hybrid source integration is the admitted Full Control/Agent scope,
not a port of every legacy executor or Windows native runtime.

Rust1.75 runtime and MCP source builds PASS. Agent safety11/11 and
native descriptor/byte/missing/temp tests2/2, full-control worker and
actual Bridge policy tests4/4, shared source provenance2/2, structure
lint PASS sj_6e33c9474325bc7396fc3fb23d91a42e (19 distinct tests).
Final affected error taxonomy/byte copy and child selection rerun5/5
PASS sj_0d6cbd5be903f18e8f8993b551fdbb27. Existing root-side isolated
fixture selects actual non-root aella uid/gid, newly written file has
correct owner/group, root-only 0600 fixture denied and cleanup PASS
sj_18a5887393fed746d093c0f625d257c3. Initial debug executable was
0775 and correctly denied; fixture installed a separate 0755 copy,
no weakened artifact checks. No source or test execution on customer
files. Actual native macOS/ARM/installed permission compatibility and
full positive/negative qualification remain NRA-6. No package
regeneration, benchmark, deployment or new account/permission change.


### NRA-3A source integration: existing FRP Access Plugin transport

The production AccessServer constructor enables the same versioned
native accept4 and framed read/write helper and reusable bounded
ingress worker pool as the Allocator, on the existing loopback listener.
No held claim or new port: max_parked=0, pool cap equals existing
ACCESS_MAX_CONCURRENT; independent SQLite DB reader cap unchanged.
Existing socketserver readiness, HTTP/JSON parsing, FRP callback
protocol, official Go FRP, policy/DB integrity/revision, audit and
expiry relay stay authoritative. Native exact Content-Length transfer
preserves the 1MiB request cap and existing timeout; truncated input,
duplicate/invalid lengths or Transfer-Encoding are denied as malformed
rather than evaluated as a valid callback. Responses retain status,
JSON and Connection: close. Overload uses existing fail-closed 503,
no alternate listener or policy cache. No security or permission
relaxation, no installed activation. The same pool/legacy explicit
compatibility is chosen before a request, not retried after native I/O.

Focused actual loopback production-class callbacks with real SQLite
whitelist: native accept verified without Python socket.accept,
native read/write verified, allow/deny/malformed/truncated/ambiguous
framing, current committed rule change and correlated persisted
decision/proxy audit log PASS. Existing saturation/FD recovery and
one integrity scan per request (including forced fault denial) PASS
sj_1e503fbafcff9ee3c9f143ba3c8d46ec, structure lint PASS; final
audit assertion and SQLite reuse/current-policy/default-close 2
tests PASS sj_57de7d5e6e937fd92a5184e007f5006a. Five distinct
focused contracts. No actual FRP installed mixed-load, performance or
capacity claim. All five additional selected native runtime source
areas integrated; NRA-5 structural and conditional NRA-5A/4B design
dispositions, cross-component source audit and one integrated
asset/package freeze remain before consolidated qualification/tuning.


### NRA-5 structural checkpoint and conditional dispositions

AI Claim/Completion admission now uses a request-owned checked nonce
snapshot within the existing single registry lock. The ordinary unexpired
path reads and atomically persists the JSON store once; expiry cleanup
retains its existing durable behavior. Generic management admission
continues to reload on commit. No cross-request cache, schema change,
cap or replay-window relaxation. Sorting is deferred until needed for
eviction (legacy non-integer behavior retained). Startup cleanup uses
the same registry lock with a nonblocking attempt: if restore or another
owner holds it, cleanup waits for the next authenticated request instead
of rewriting concurrent state or blocking service startup under restore.
The AI-specific admission branch also enforces the existing response-MAC
key requirement before trusted-host admission, nonce commit or job
mutation (missing-key fail-closed defect corrected; no grant change).
Six distinct focused tests PASS: single lock/read/write, concurrent
replay and failed write, compact atomic serialization, lock-owned
snapshot expiry/cap/replay/lifecycle, startup lock deferral, production
Claim/Completion missing-MAC rejection without nonce/job mutation.
Jobs sj_98a5c27ba944ef928568191560fdc327 and
sj_3c6eec46a19452f3f4d6399d3bfe6a5e EXIT0; structure lint and diff check
PASS. No performance claim. Remaining DB/transaction/tail tuning is
measurement-driven after freeze.

NRA-5A: RETAIN existing Installation Grant Relay TLS transport in this
batch. Source review of lib/drlink_install_transport.py and
lib/drlink_install_grant.py confirms customer CONNECT, CA/SNI, HTTPS
upgrade and active grant/session/revocation checks on actual TLS objects.
Raw FD relay would not preserve the TLS session or grant checks. No
additional native implementation, trust or endpoint change.
NRA-4B: RETAIN current Windows PowerShell/C# Job Object executor.
windows/lib/FrpAiExecutor.ps1 retains KILL_ON_JOB_CLOSE, assignment,
termination, bounded capture, signed Claim/Completion and existing
unsupported asynchronous operations. No actual Windows resource/startup
measurements establish a rewrite requirement; no feature or installer
change. Both conditional paths remain in actual-platform qualification;
reconsider only with separate evidence and owner scope.

Five selected additional source areas and structural checkpoint are
complete at the documented boundaries, not whole-product Rust conversion
or installed qualification. Next: integrated boundary audit/fixes, one
canonical native asset/package freeze, consolidated tests and measured
tuning, actual-platform and release gates.

### Integrated main reconciliation (2026-12-14)

Merged current main `93224ea7` into the NRA development branch only.
Six generated-file conflicts retained the NRA candidate copies temporarily;
canonical native assets and distribution must be regenerated before any
installation. Source merge initially failed Rust test compilation because
main’s OAuth rate-limit fixture used the retired `control_socket` field.
Updated the fixture to construct the existing `ControlTransport`; no
production policy/transport change. Rust MCP 16/16, runtime allocator 56/56,
Windows preinstall probe 12/12, portable awk 6/6, legacy journal recovery
14/14 and partial Darwin uninstall 4/4 checks passed on the integrated
source. Shell syntax and Git whitespace checks passed. Not installed or
release qualified. Next: canonical native asset CI and exact package freeze.

### Actual Allocator TLS performance fixture preparation

The historical managed-load driver uses InMemoryMgmtVerifier and loopback
HTTP, so it cannot exercise the new durable nonce admission or TLS-preserving
native ingress, deferred claims and Agent transport. Managed performance now
defaults to an isolated actual Allocator TLS listener with temporary registry,
CA-pinned Agents, actual signed requests/MACs, native paths required, and
readiness from committed nonce identities. Preserve --management-path
legacy_http for historical comparisons. No installed daemon, public endpoint,
real credential or production qualification; no product source changes.
Actual TLS and legacy two-Agent smoke subcases and orderly child shutdown
PASS (sj_6e3be2662301e647258bf79717772763). No final performance claim.
Native build run 49191550297 from 4a23082d remains applicable only if native
source/build inputs are unchanged. Run measured campaign after assets freeze.

### Owner implementation-first large batch (2026-12-14)

Reopen structural implementation before one integrated test/tuning campaign.
Keep actual fresh request-private SQLite connection/schema/integrity checks,
separate per-Allocator recovery schedule keyed by DB identity/root/retention,
no pooled authority, no TLS/nonce/permission changes. Start/changed DB gets
existing bounded startup recovery; unchanged DB uses existing 60s periodic
maintenance. Recovery CAS now includes exact stage/output metadata. A
transient DB/I/O startup recovery failure preserves committed output metadata;
invalid spool directory retains explicit loss behavior. Added regression
source for scheduling/identity/connection isolation and transient failure,
actual fixture-only bounded stage metrics (request DB open, integrity,
nonce load/save, registry lock wait/hold, auth, deferred/resume, recovery,
claim/completion), and durable job-state histogram before final assertion.
No runtime tests or benchmarks in this implementation batch; syntax/diff
checks only. Product and native build source changes must remain distinct.


### Completeness re-audit source closure — 2026-12-14

Re-audit of original Claude report and actual a52dde3e callsites found R0
metrics coverage and Claim work reservation unfinished. The five admitted
native paths remain integrated. Added process-local fixed metrics, separate
native use and fixed fallback reasons, actual selected-account worker path
counts, and rate-limited nonsecret existing service-log snapshots. Egress
broker effective mode/active/peak/operation counters and Rust Worker actual
pending payload/high-water bytes use one private inherited Unix datagram
channel with fixed versioned query and opaque correlation; no public route,
timer, policy dependency, extra socket per session or payload exposure.
DRNE4 READY supersedes DRNE3 for the production Worker/broker pair; old
probe invocation stays compatible. Missing/stale telemetry is unknown, not
zero. Native and Python policy paths remain fail-closed. Claim-specific work
gate applies to initial and resumed native claims and reserves four
non-claim slots within the existing 32-slot global bound (one at cap2).
Overload before signed admission consumes no nonce and changes no state.
TLS/headers and idle HTTP connection admission remain shared and bounded;
not a guarantee against arbitrary unauthenticated ingress flooding.
Keep old Worker opt-in default until qualification and owner-approved
deployment. No full TLS/Windows/Grant Relay rewrite or authority change.
Focused checks only: pinned Rust compile, helper selection/usage metrics,
private snapshot, real Worker active/peak/queued bytes/receipt, native
listener classes, actual signed TLS Claim admission/resume saturation,
Completion, Heartbeat, replay and shutdown. No full suite, performance
benchmark/tuning or installed service mutation in this implementation batch.
