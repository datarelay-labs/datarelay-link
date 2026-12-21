# DRLink 2.4 — F001/F007 runtime continuity remediation boundary

**Source:** frozen Codex Full User E2E `codex-reviewed-20261010T085035Z`, actionable `F001` and `F007`. This is **ChatGPT engineering analysis**, not a substitute for the black-box operator's findings, not full E2E evidence, and not authorization to change shared/production configuration.

## Current credential-free Linux remediation (Issue165 ROUND7)

The owner explicitly requested the confirmed R6-F001 root-cause fix after runnable native testing, while prohibiting new Admin credentials. The Linux implementation therefore isolates each proxy in a child frpc process **inside the existing drlink-client systemd unit**. It reuses the enrolled transport identity and certificate verification, stable proxy names and allocator ownership. It creates no listener or new credential. Windows and macOS retain their existing separate runtime paths and require independent qualification.

Canonical client-state.json/frpc.toml and the existing Agent synchronization/runtime locks remain authoritative. A product-owned reconciler projects each proxy into a mode0600 TOML under private /etc/frp/runtime-proxies. Unchanged proxy processes keep their PID and connections; only changed/removed proxy processes stop. Common transport/auth changes and explicit lifecycle restart intentionally affect the whole runtime. Existing securely provisioned Admin configurations retain the legacy authenticated reload path.

A private nonsecret status snapshot binds the exact canonical configuration hash, systemd invocation, live parent/child process start times and each child's latest successful login/proxy-registration epoch. Readiness fails closed for disconnected, dead, stale or mismatched generations. Atomic canonical writes drive reconciliation; failed activation restores the prior canonical files and waits for verified convergence without a whole-unit restart. The standard product updater converges the unit once when migrating; ordinary reboot/start restores the desired proxy set. Derived private TOML remains product secret-bearing state and must never be exported into receipts.

Acceptance requires deterministic process-lifetime/epoch/privacy regression plus matched installed native HTTP/TCP collision and long-session traffic. Historical results below remain historical; this design alone closes no original E2E parent and grants no release authority. The earlier Admin-only provisioning dependency below applies to that older optional path, not to this credential-free implementation.

## Verified from source and deterministic regression

- `lib/drlink_v24_runtime.py::apply_agent_runtime` rebuilds `frpc.toml` from canonical Remote Services. Before commit `df101fbf`, any difference between the full JSON client-state and the generated state forced a **complete `drlink-client` FRP restart even when the actual rendered proxy TOML and verified runtime generation were unchanged**.
- Dedicated test `test_F001_F007_same_proxy_config_metadata_delta_does_not_restart_frpc` failed on old code (unwanted reapply) and passed after `df101fbf`. It also proves unverified generation and explicit `force_reapply` still cause reapplication; with genuine current-generation evidence, an explicit metadata-only Agent `system synchronize` preserves healthy state and does not restart.
- Scoped runtime allocator, status parity, bootstrap, distributed atomicity and procedure tests passed. This removes a genuine unnecessary restart path but **DOES NOT close F001 or F007 overall**. An actual Fixed TCP enable/disable changes the rendered proxy list, so the default implementation still performs a full FRP restart and may interrupt unrelated HTTP/TCP services.
- F001's historical `Synchronization DEGRADED` vs later `show remote-service ssh HEALTHY` needs same-provenance live generation/Agent+Server ACK correlation. One real SSH success does not prove that every configured proxy exists in the verified **current** FRP connection epoch. Do **NOT** fake a HEALTHY response based on reachability alone.

## New code capability — conditional, NOT live-qualified

- The Agent recognizes an **existing operator-provisioned** FRP webServer stanza **only** when the installed frpc.toml and immediate directory are owned by the invoking privileged user and not group/other writable. The file must be a non-symlink single-link regular file, mode no broader than 0600. The listener must already be **127.0.0.1 only**, with a nonprivileged port, restricted username and a strong distinct secret. Malformed/weak/wildcard/ambiguous admin settings are rejected.
- The code does **not** create a new webServer listener, mint a password, alter firewalls, authorize management privileges or change previous B014/Windows/Rocky denials. Initial enabling is **not done by this change**; an authorized owner must provision and approve the existing listener separately.
- With an existing verified Agent and unchanged FRP common configuration, changes only to proxies may use FRP 0.71 verify, authenticated reload and status. Qualification checks require all desired proxies running, removed proxies not running, the **same** systemd InvocationID and current proxy-generation evidence. A failed hot reload restores prior configuration, attempts authenticated rollback and **never silently restarts all other proxies**. Unverifiable rollback reports RECOVERY_REQUIRED.
- The synchronize code now recognizes a signed Server ACK containing HEALTHY text but runtime_verified=0 as NOT FULLY VERIFIED and reports DEGRADED consistently with the Agent's effective public view. This does not assert that every historical false DEGRADED cause has been solved.
- Focused regressions validate secure/unsafe configuration, local-only binding, strict status checks, removed-proxy protection, process generation, missing-admin legacy behavior, rollback without broad restart and nonsecret failure output. These are **isolated code tests**, not Full User E2E.

**Remaining live-retest requirements:**
- F001: CURRENT_GENERATION_AND_SIGNED_ACK_LIVE_RETEST_REQUIRED.
- F007: OPERATOR-APPROVED SECURE HOT RELOAD AND REAL THREE-ROUND FIXED-TCP CONTINUITY RETEST REQUIRED.
- PASS1=0, PASS2=0, RELEASE=HOLD.

## Required zero-collateral-change design (must be approved before implementation/deployment)

1. Analyze and review FRP's documented dynamic client proxy reload. The upstream FRP client docs describe `frpc reload -c ./frpc.toml` but require a local `webServer` control API. The current DRLink renderer does **not** create this endpoint. Source: https://gofrp.org/en/docs/features/common/client/.
2. A reload implementation must not silently open a control listener or introduce an unauthenticated HTTP API. Require a separately reviewed, loopback-only, authenticated, least-privilege admin endpoint; protect credentials and file modes, allow an existing approved runtime owner to initiate changes only, and never bypass any previous authorization denial.
3. Ensure a staged new-frpc configuration is validated without exposing secrets. Require deterministic Service Object/Remote Service/port ownership, fresh signed Agent/Server management ACK and **new/current proxy registration evidence**. Existing unchanged proxies and established client connections must retain continuity; a successful `frpc reload` exit code alone is **not** enough.
4. On failure to authenticate/reload/verify, fail closed, preserve the previous effective configuration when possible, expose `PARTIAL/RECOVERY_REQUIRED` with next public diagnostics, and avoid an unannounced full restart of other published services. Do not claim that a rollback is complete until the public paths and receiver-confirmed effects are rechecked.
5. Independent negative checks must cover: missing/revoked admin auth, stale and mismatched Source HEAD, partial Server enrollment, old vs new generation logs, race with connection/restart, disabled/re-enabled Fixed TCP 3 rounds, unchanged SSH/HTTP/HTTPS/TCP traffic and UDP rejects, port allocation and leave-safe semantics, Linux native and separately authorized Windows/Rocky routes.
6. Performance acceptance in a **dedicated legitimate disposable lab**: warm up the same frozen source, record stable baseline, then command-stamped Fixed TCP mutations at realistic load and continuously probe unrelated unchanged endpoints (F007). Keep high 64-worker saturation separated from low-rate lifecycle collisions. Distinguish intentional Fixed endpoint denial from collateral reset; both count honestly. Record initial/final PIDs, current-generation proxy status, immutable artifact IDs and timestamps.
7. If a secure local admin listener/operation cannot receive legitimate approval or no safe proof is possible, F007 remains OPEN, dependent release quality gates remain blocked and there is **no** Full User E2E or CLI-FCS PASS claim. The current explicit owner instruction selects the implementer, including Codex when authorized; preserve independent Direct/AI roles and freeze run evidence before source remediation. Global lab GO is not a prerequisite for independent authorized retests; actual security denials remain binding for the affected operation.

## Handoff state

- `F001=PARTIALLY_MITIGATED; CURRENT_GENERATION_LIVE_RETEST_REQUIRED`
- `F007=PARTIALLY_MITIGATED_FOR_METADATA_ONLY; DYNAMIC_PROXY_CHANGES_OPEN`
- `PASS1=0`, `PASS2=0`, `RELEASE=HOLD`.

## Native Runtime follow-up (NRA-3/4, planned)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) reuses the verified runtime continuity remedies and existing process supervisors. Plan event-driven lifecycle, bounded restart/recovery and generation reconciliation without invalidating prior receipts or changing the canonical state/trust authority. Use targeted continuity regressions while implementing the full admitted batch, followed by one integrated NRA-6 qualification campaign. These historical findings remain evidence only.

Preserve first-batch runtime continuity and POSIX I/O evidence at `c1414072`. The expanded NRA-1A/2A/2B/4A/3A batch must keep the existing state/trust and rollback contract across disconnect, partial transfer, upgrade and process loss; new transport may not replay mutations or acknowledge unconfirmed execution. Actual platform lifecycle gates remain open.
