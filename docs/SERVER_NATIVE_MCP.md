# Data Relay Link — Native Server MCP execution contract

> **Status:** approved target redesign, not installed-runtime qualification.
> Canonical user workflow and authorization semantics: [AI_ACCESS_MCP.md §4.1](AI_ACCESS_MCP.md#41-canonical-execution-account-contract).

Native MCP controls `server:self` without an Agent on the Server; Managed Hosts use the authenticated Agent path. Historically only native Server execution supports account selection. UEI (2026-12-16 target, not qualified) extends the same account/Grant contract to Managed Hosts using one approved host default and optional alternatives. Existing Server and Managed Host tools remain compatible. No new gateway, sandbox, or OAuth model is required.

General command execution grants the chosen OS account's actual authority. Native execution defaults off unless locally enabled. An explicit local root approval and a matching AI Access rule for root are both mandatory. A privileged Bridge does not implicitly grant root. Child execution preserves the selected account's UID/GID, groups, HOME, Git and file ownership context without inheriting Bridge credentials. Existing OS escalation privileges are real authority, not a DRLink sandbox.

Every invocation rechecks current AI Access, target-local account eligibility and applicable paths. Job ownership binds identity, target, selected account/UID and cwd; subsequent input/poll/stop never changes account. Deny unauthorized/revoked access and terminate tracked jobs on loss of grant. Existing process-group execution does not guarantee detached-process containment; UEI must qualify native descendant containment and durable recovery.


## Native transport integration follow-up (NRA-2; expanded 2026-12-14)

The [integrated NRA roadmap](DATA_RELAY_ROADMAP.md) retains existing #331/#332 Rust Native MCP front end, and the `c1414072` development candidate has bounded native control lanes/owned exchanges with a bounded Python authority pool. Do not create another public MCP transport. The independent signed Management API and Agent communication paths (NRA-2A/2B) and per-invocation File/Process Worker (NRA-4A) still need native runtime integration. Python retains current identity, account selection, path/policy authorization, durable job/nonce/attempt and audit authority. Keep the existing public tools, signature/response MAC, TLS, reconnect, cancellation/revocation, no mutation replay, exact error taxonomy and rollback. Native File/Process Worker must execute under the existing selected OS account, not the privileged transport identity. Existing POSIX native I/O and Windows Job Object are reused. Complete implementation and one package freeze before the combined four-client, actual-host, security and performance qualification in NRA-6. No standalone full E2E cycle or deployment/release authority.

## Connection renewal

Public tool security schemes and both HTTP/tool authentication challenges request
`drlink.ai offline_access`. The token endpoint grants a refresh token only when
the client requested and was authorized for `offline_access`; an explicitly
primary-only grant stays primary-only. AI Access and OS execution permissions
are independent and unchanged.

Access tokens last one hour. Refresh tokens last 30 days and rotate on each
successful renewal, restarting that 30-day window. A connection with an
unexpired refresh token can renew without a new operator consent.
Revoked/expired refresh tokens require a new authorization flow.

A pre-existing ChatGPT connection reporting `oauth_refresh_token_missing`
cannot be repaired by restarting the server: the host has no refresh token.
When this specific client credential failure is confirmed, reconnect the existing app once and complete normal OAuth/operator approval; refresh cached tool metadata only if necessary. A normal compatible Server upgrade does not by itself require reconnecting. Do not recreate the app, copy credentials, disable expiry, or
silently broaden a registered client's scope. Verify the new connection
renews after access-token expiry before calling host interoperability fixed.

## Operator settings and public tools

The canonical `set mcp-server` menu combines public endpoint, TLS and local execution setup; Diagnostics is the second item. Reuse an active valid certificate, preserve the existing approved ceiling and explicitly review new account eligibility. Optional dedicated `drlink-mcp` preparation is not a remote grant. Preserve Linux ACL preparation, ownership, no privileged-group fallback, rollback on failed activation and truthful Unknown diagnostics. The rule binds identity-specific accounts/default, not a second global execution-user setting.

The public rule wizard is the account configuration entry point. Review the local execution ceiling and permitted accounts together with the AI rule; no second mandatory manual environment-variable or path configuration for normal setup. The local executor enforces allowed accounts and paths independently of the central rule. Use root for explicit full administration, a real project owner for development, or a locally approved read-only reader. The existing `drlink-mcp` user remains optional, not mandatory. Existing singleton settings are migration inputs only; do not reintroduce a global execution account as the target design.

| Tool family | Target contract |
|---|---|
| `get_server`, `get_host`, `list_hosts` | Discover identity-filtered effective execution context and capabilities; Server-self remains distinct from Managed Host inventory |
| `server_run`, `server_exec`, `server_git` | Optional `run_as` and optional cwd; default account/cwd from authorized context |
| Existing file read/write/delete/upload/download aliases | Optional `run_as` on eligible execution targets after UEI qualification; identical rule/local path checks and OS ownership |
| `list_processes` | Read-only capability or approved account context, according to effective rule |
| `server_job_poll/input/stop` | Bound original job account and identity, no account override |

Keep existing tool names/argument compatibility, retain existing Managed Host transport; replace inherited service identity with qualified UEI account execution. Expose only supported capabilities. New optional parameters are genuinely optional in public JSON schemas. Existing clients omitting them use their explicitly authorized default. Tool descriptions explain account selection; do not classify command strings to choose root. All errors identify the failing boundary, with authorized context only. Command, writable Git, stdin and mutation tools retain accurate destructive/open-world annotations. The canonical path/default, overlapping-rule, root, migration and diagnostic semantics are in AI_ACCESS_MCP.md.

### Existing singleton profile migration

Use the existing profile menu to add accounts while preserving existing scopes, or explicitly review replacement of accounts, paths and reader. A replacement shows previous and proposed settings and can change effective grants; removing an account denies its operations, and changing former singleton authority invalidates the inherited grant. The same activation/rollback procedure applies. Managed Hosts use their own host-local account eligibility under the shared UEI contract, not a copy of the Server profile.

The combined setup validates the managed drop-in against the live Bridge by comparing allowlisted Environment settings, including strict JSON object semantics. Historical generated ordering, permitted whitespace and comments do not require manual edits. Duplicate keys, unknown directives, unsupported expansions and actual account/UID/path/default/legacy grant mismatches are refused. Exact bytes and hashes are still required for the reviewed write snapshot, immutable installed code, rollback receipts and backup integrity. A reviewed additive migration pins the previous account's UID, default cwd and roots; additional accounts receive separately reviewed local roots. It retains only unchanged, previously effective Server-self legacy grants via a bounded fingerprint snapshot of rule identity, destination, permission capabilities and paths. Disabled or unverified legacy rules, edited rules and new management rules require explicit account binding. New accounts never inherit the previous grant. Existing local account scopes are not expanded by migration. Unrecognized external overrides or incompatible changes are refused without overwriting the previous profile. An activation failure restores the exact prior profile and verifies the running service. The legacy singleton environment value is cleared in a multi-account profile so an older native executor cannot silently substitute the previous default.

`system diagnostics mcp` reports the managed profile's consistency (MATCH, MISMATCH, INVALID, UNVERIFIED, NOT_CONFIGURED). MISMATCH and INVALID fail the Doctor's overall result; configured but unverifiable state is not a plain PASS. This remains read-only and does not prove a live AI operation. Explicit administrator and UID 0 approval is unchanged. Account choices, reader readiness, and execution Grant Test use the same stored/running consistency check: an inconsistent or unverifiable managed profile offers no verified execution accounts and returns NOT TESTED for execution grants. Repair hints remain separate; an unreadable existing profile is never treated as an empty installation with a default filesystem-wide root.

## Worked example: from the install account to a real job

Two independent approvals decide which OS account an AI may use. Neither one
replaces the other, and neither is inherited from how the software was
installed.

| Step | Who | What they do | What it does **not** do |
| --- | --- | --- | --- |
| 1. Install | The account that installed the Agent or Server (here `installer`) | Installs and enrolls the host. | It grants no execution permission. `installer` and the service account are never copied into the approved accounts. |
| 2. Host-local execution approval | The host's local administrator, as root on that host | Records which existing OS accounts may run AI work: `deploy` (ordinary, the default) and `root` (administrative, approved explicitly). Every approval, replacement and withdrawal gets a fresh approval generation; a withdrawal is itself recorded and stays in force. | The server cannot write or widen this record, and an ordinary config write cannot change it. |
| 3. Server AI Access | The Link server owner | For one AI identity, creates one complete rule: the default account is `deploy`, and `root` is listed as a selectable account for command execution. | The rule alone cannot use an account the host did not approve. |
| 4. Real work | The AI, within one request | Job 1 (no `run_as`) runs as `deploy`. The one step that needs administrator rights is a separate job with `run_as=root`. The next job (no `run_as`) runs as `deploy` again. | Root is never the default and is never chosen after a failure. |

If either approval is missing for `root` (the host did not approve it, or the AI
Access rule does not list it), the `run_as=root` job is rejected. Nothing
escalates automatically and nothing is retried as root. Check the effective
accounts with `get_server` and the real user with `id -u` in each job.

Restore and rollback keep the host-local approval record:

- A normal software rollback or `system restore` from a snapshot or backup taken
  at the same approval generation is not blocked.
- A snapshot or backup cannot bring back an approval that was withdrawn or
  replaced, cannot create an approval the host never granted, and cannot erase a
  retained record. These are refused before any file changes.
- Once a record exists, software below `UEI_SECURITY_FLOOR` cannot be restored
  over it.

The owner of this Server records the approval of its own accounts with `sudo drlink system execution configure` and takes
it back with `sudo drlink system execution withdraw`. Accounts of a Managed Host are approved with `sudo drlink set
managed-host <HOST>`, AI execution accounts. The record is protected on disk, and restore and rollback check it.

## Process and output contract

- `timeout_seconds`: 1–86,400; default 3,600.
- `wait_ms`: 0–5,000; default 1,000 on starts and 0 on polls.
- Starts return `job_id`, running/completed state, execution account, cwd,
  bounded stdout/stderr, exit status, timeout and duration. `reason` says why a
  job had no ordinary end. With `output_incomplete` it ended, but a process that it
  moved elsewhere still held its output; `output_complete` is false then.
- At most 32 live/retained entries exist. Completed entries expire after ten
  minutes or are reclaimed oldest-first to admit another command. Running
  jobs are never reclaimed to bypass the concurrency limit.
- Each output stream retains at most 1 MiB; each page contains up to 64 KiB.
  Byte cursors, `truncated_before` and `cursor_was_evicted` disclose loss.
  `data_b64` preserves exact bytes across UTF-8/page boundaries; `text` is
  a readable decoded view.
- Stdin accepts at most 64 KiB per request and returns `accepted_bytes`.
  Retry the unaccepted UTF-8 suffix; acceptance always ends on a character
  boundary. EOF is applied only after that request's entire input is accepted.
- Stop and timeout terminate the managed process group. Normal leader exit
  also cleans up remaining same-group descendants before completion.
  The leader is retained until cleanup to avoid signaling a reused process ID.
- Explicitly detached daemons are outside process-group lifecycle management;
  use the OS service manager for persistent services. Inherited output pipes
  are closed with bounded reader cleanup and `output_complete=false` if
  a detached process keeps them open.
- The Bridge unit runs under a 6-second systemd watchdog. The service reports itself alive only
  while the sweep that ends jobs after a withdrawal keeps completing. If that sweep hangs, systemd
  replaces the service, and the commands it was running end with it.
- A Bridge restart ends its in-memory Server-local job registry and managed running jobs.
  Old transient job IDs are not portable across restarts. Preserve durable Managed Host job records and audit; drain or cancel affected transient jobs before upgrade, and never automatically replay an interrupted command.

## Packaging and deployment

The [Rust Native Universal MCP Server](DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30) candidate (draft PR #332) replaces the Python public Bridge, not native execution policy or Agent/FRP. Keep the existing authority and executor contract, with one authorized internal dispatch path. The superseded Python public-listener entry points and their tests are retired in the candidate; `tests/test-umcp-rust-server.py` and the adapter boundary tests replace them. Production cutover still requires actual four-client parity.

For maintenance, implement in the Rust server, the Control Plane adapter, native executor, Agent execution path, shared authorization and public CLI/configuration code. UMCP replaced only the public Bridge transport and associated obsolete paths; the same executor and policy contract is reused. Package the actual changed modules and Agent payload through the existing manifest and immutable build process. Migrate legacy singleton Server settings without widening effective grants. UEI must deny unconfigured or incompatible Managed Host AI execution and never silently approve legacy root/SYSTEM. Historical rollout helpers are not a public configuration path. Retire superseded helpers from the final UMCP candidate and use immutable previous artifacts for qualified rollback; retain only migration or shared helpers with verified current callers.

Use exact-HEAD, reviewed development qualification before rollout. Preserve TLS/OAuth, DB, audit, the Relay Engine, unrelated services and existing operator permissions. Back up changed configuration and runtime, verify artifact hashes, apply atomically or restore the previous effective state on failure; report incomplete rollback. No production deployment or permission change is authorized by this document. A current tool/platform denial is binding. Reconnection is required only for actual credential or host tool-discovery changes, not ordinary policy edits.

## Validation and acceptance

Focused source checks:

```bash
python3 tests/test-mcp-server-full-control.py
python3 tests/test-mcp-full-control-rollout.py
bash tests/test-project-file-manifest.sh
python3 tests/test-mcp-server-self.py
python3 tests/test-mcp-server-local-executor.py
python3 tests/test-umcp-python-baseline.py
python3 tests/test-umcp-python-server-retired.py
python3 tests/test-umcp-oauth-adapter.py
cargo +1.75.0 test --locked --manifest-path native/drlink-mcp-server/Cargo.toml
python3 tests/test-umcp-rust-server.py
```

The runtime suite includes real temporary Git add/commit/push/clone, file CRUD,
general commands, prompt/stdin/EOF, output continuation, bounded registry,
same-group cleanup, account/root opt-in, identity and live-policy denial.
The Rust server suite exercises the authenticated public HTTP `tools/list` and
`tools/call` endpoints, OAuth DCR/PKCE/token lifecycle, AI Access allow/deny,
and the isolated Agent claim interface. Python bridge listener tests are retired;
the Python module remains only as the Control Plane adapter.

Source/loopback tests do not establish actual ChatGPT acceptance or the planned Claude Web, Claude Code and Codex acceptance. After the
qualified candidate is deployed, use the genuine existing Native MCP connection
to demonstrate hostname/account, file CRUD, shell/argv, Git write/commit/push
in a disposable repository, process input/output/stop, and the authorized
service/deployment workflow with negative authorization checks.

Extend the existing tests with multi-account/default selection, no implicit root, root opt-in per identity and target, conflicting rules, missing account/cwd, scoped paths, file ownership, migration without expansion, unchanged Managed Host central-policy regressions and real natural-language workflow tests.

Request tool refresh/reconnection only after implementation and deployment,
and only if new tool discovery needs it. Keep Desktop Commander until actual
parity is evidenced. Main merge, stable release and the unrelated whole-product
E2E roadmap are outside this MCP-only task.

## Isolated HTTPS E2E environment (operator-applied)

`tools/operator-native-mcp-e2e-isolated.py` prepares a separate instance of the exact candidate
HEAD for real-client authentication without touching the live Server, nginx, frps or the existing
preview unit:

- `--preflight|--apply --expected-head <40-hex>` builds an immutable snapshot, a private state root
  (`/var/lib/drlink-e2e-iso`, own control DB), a loopback-only unit on port 16190 and its own control
  socket. Auto-approval, the Server-self target and Server-local execution stay off; the unit is
  written but not started.
- `--set-public-origin https://mcp.link.datarelay.run` records the public HTTPS origin and restarts
  the isolated unit with it. Public HTTPS uses the owner-designated test-only `MCP_SERVER`
  (SSH alias `mcp-link`) per `docs/E2E_EXECUTION_PROCEDURE.md`; the tool accepts only that exact
  FQDN and opens no tunnel and no SSH session. Routing the FQDN to loopback port 16190 is the
  owner's step and needs two prerequisites that this tool does not perform: clearing the `mcp-link`
  SSH host-key mismatch and confirming test-only ownership. Until both are done no public URL
  exists and the three real-client authentications stay `NOT_RUN`.
- `--status`, `--checklist` (evidence checklist for Claude Code, ChatGPT Web and Claude Web, every
  item `NOT_RUN` until the owner completes it) and `--teardown [--purge-state]`.

The owner-run authentication of the three clients is not performed by this tool.

## UEI target tool contract (not advertised by the existing executable)

| Existing tool family | UEI target input/behavior |
|---|---|
| get_server / get_host / list_hosts | Identity-filtered effective approved account names, default and readiness; get_host includes the accounts this Identity can use on that Managed Host under current AI Access Rules. |
| exec / server_exec / server_run / server_git | Existing required command or argv, optional run_as and cwd. Omitted account uses complete-rule-approved default, no root retry. |
| read_file / write_file / delete_file / upload_file / download_file and server aliases | Existing required path/content, optional run_as where authorized. I/O as approved account, not management owner. |
| list_processes | Existing target and optional run_as only when permitted; read-only has no arbitrary account switch. |
| job_start | Existing endpoint/command/execution_timeout, optional run_as; identity frozen at admission and the account is re-authorized at admission and execution. |
| job_poll / job_input / job_stop and server aliases | Original job identity and existing bounded cursor/input/stop fields, no run_as or cwd override. |

What the current source does on a Managed Host differs from the table:

- `get_host` returns the effective account names allowed by current AI Access Rules for the authenticated AI Identity on that Managed Host.
- On an account-bound Agent that supports the existing job API, `job_start` accepts optional `run_as` and rechecks the same execution grant at admission and execution. Older job APIs reject an account override; no Agent protocol extension is used.
- `exec`, the file tools and `list_processes` pass `run_as` on to a Managed Host with approved accounts, and the tool descriptions say so. The name must be one that the Rule allows.

- `job_start`, `server_exec`, `server_run` and `server_git` take an optional `request_id`. When the answer to a call is lost, the same call with the same `request_id` returns the job that was started and starts nothing; see [Long jobs](MANAGED_HOST_LONG_JOBS.md). With the restricted Server executor `request_id` is refused.

An additional account in a Rule is discoverable through `get_host`; `job_start` may select one of those names with `run_as`.

Preserve existing public names, compatibility and actual metadata annotations; deny unknown or forged internal fields. A global tool schema must not imply every target supports the operation: discovery and execution readiness must distinguish qualified from incompatible targets. Keep actual current-version signature examples until the implemented schema is verified.
