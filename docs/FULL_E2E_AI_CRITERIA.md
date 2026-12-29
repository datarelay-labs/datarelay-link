# Full User E2E — criteria of the AI and MCP roles

These criteria split the AI and MCP assertions of [the contract](FULL_USER_E2E_SCENARIOS.md) into parts that can pass or fail on their own. The scenario body stays authoritative. `D` is work with the Server CLI, `A` is work done by an AI client. The [runbook](FULL_USER_E2E_RUNBOOK.md) says how to run and record them; `tools/full_e2e_campaign.py` reads this table.

- **Cells.** `clients` means ChatGPT Web, Claude Web, Claude Code and Codex, each with its own identity and its own proof. A platform name means a call that took effect on that platform; `server` is the MCP Server itself. `-` means one proof.
- **Shown by.** `cli`: typed Server commands. `allow`, `deny`, `both`: calls with that result in `show ai-access-log`. `two`: calls of two identities in one proof. `refused`: a request that the Server refused before it knew the identity, so the log has no row; the client's own response is the proof. `seen`: a real client session whose effect no log row can show.
- **Proof from.** Other AI entries whose proof may be used. `*` means any AI entry of the run.

| ID | Cells | Shown by | Proof from | Assertion |
|---|---|---|---|---|
| U-007.D01 | - | cli | A-006 | Server in single443 mode; certificate status and MCP diagnostics name the same public HTTPS host. Direct mode offers no public MCP address |
| U-007.D02 | - | cli | A-006 | Endpoint, TLS, identity, permission and Rule set only with the Server CLI. The identity step neither repeats authentication nor creates a policy |
| U-007.A01 | clients | allow | - | Fresh OAuth consent on the public trusted HTTPS address in the client itself, then tool discovery and a first allowed call. Plan, surface, version and date recorded |
| U-007.A02 | clients | allow | - | The existing connection works again in a new session without a new consent |
| U-007.A03 | clients | allow | - | host-info, process-read and file-read succeed on a Managed Host inside the Rule |
| U-007.A04 | clients | deny | - | Command, file write, upload and download refused under the read-only permission |
| U-007.A05 | clients | deny | - | A target that only another identity may use is refused; no account sees another account's hosts |
| U-007.A06 | clients | refused allow | - | After the credential was revoked the next request is refused; a new login works again |
| U-007.A07 | clients | allow | - | Under a separate wider Rule one command and one file round trip on the Server itself and on a Managed Host; result equal to the target |
| U-007.A08 | - | refused | - | Invalid, expired and revoked credentials refused before any tool runs |
| U-007.A09 | - | deny | U-011 | Path traversal and symbolic-link escape refused |
| U-007.A10 | - | both | U-011 A-006 C-006 | The log names identity, target, operation, result and Rule for each allowed and refused call and holds no secret |
| U-011.D01 | - | cli | A-006 | Permission Objects, a Permission Group and Rules for a single host and for a group set only with the Server CLI |
| U-011.A01 | - | both | U-007 | host-info allowed and refused |
| U-011.A02 | - | both | U-007 | process-read allowed and refused |
| U-011.A03 | linux windows server | both | - | A known file read; a file outside the path scope refused |
| U-011.A04 | linux windows server | both | - | An allowed file written with the right owner; the same request without the permission refused |
| U-011.A05 | linux windows server | both | - | Upload and download with equal checksum; both refused without the permission |
| U-011.A06 | linux windows server | both | - | Allowed command; refused command; time limit ends it; output bounded; no process left |
| U-011.A07 | - | deny | - | Traversal, symbolic-link escape and absolute path outside the scope refused on read, write and transfer |
| U-011.A08 | - | both | - | Target chosen as a single host and through a group |
| U-011.A09 | server | both | A-006 | Account selection on the Server: administrator only, default user, several further users. UID, GID, HOME, groups and Git ownership as selected |
| U-011.A10 | server | allow | A-006 | New chat, task in plain language without account or path: works as the project owner, does the authorized system action as administrator, returns to the owner. No automatic retry as administrator |
| U-011.A11 | server | both | - | Missing directory uses the checked default; wrong directory, path or account refused with a usable next step |
| U-011.A12 | - | deny | - | Overlapping grants do not add up; conflicting defaults refused; a read-only identity runs no shell command |
| U-011.A13 | - | both | A-009 | After an update the earlier accounts and paths still hold and no administrator right appeared. A Managed Host works without local execution settings; an account override for it is refused |
| U-011.A14 | - | both | A-006 C-006 | A policy change decides the next call. A running command follows the documented rule; revoking a tracked job ends it |
| U-011.A15 | macos | seen | - | An operation for a macOS host is refused with the documented reason and nothing runs there |
| U-011.A16 | linux windows server | both | - | A long command started as a job: state, output read on from the last position, input sent, stopped, no process left. A second identity gets no state, output or stop of this job |
| U-011.A17 | linux windows server | both | - | A file inside the path scope deleted and gone on the host; the same request outside the scope refused and the file still there |
| A-006.A01 | - | allow | U-007 | Beginner on a Server without TLS and identity: settings, identity, access, then a real client works |
| A-006.A02 | - | both | - | Second client with ready TLS: refused while no policy exists, allowed after a reviewed Rule with a built-in permission |
| A-006.A03 | - | both | - | Rule for selected hosts against the explicit scope of all trusted hosts; a newly enrolled host follows the chosen scope |
| A-006.A04 | server | both | U-007 | The Server itself is reachable only when its scope was enabled explicitly |
| A-006.A05 | - | refused allow | U-007 | OAuth and credential failure stated apart from missing permission; recovery with the shown next step |
| A-006.A06 | - | both | - | `set ai-access disabled` and `enabled` change real calls as documented and keep Mode and Rules |
| A-006.A07 | server | both | U-011 | One reviewed account selection, its cancel and rollback; offline target and later group member with unchanged central policy |
| A-006.A08 | server | allow | U-011 | New chat completes an administration task in plain language without account or directory |
| C-006.D01 | - | cli | A-006 U-011 | Two identities with different and overlapping targets and permissions |
| C-006.A01 | - | two | - | Overlapping calls of both identities; each call decided by its own Rule |
| C-006.A02 | - | both | - | A withdrawn right refuses the next call while the other identity continues |
| C-006.A03 | - | two | - | Each row of the log belongs to the identity that made the call |
| C-006.A04 | - | two | - | No identity uses a session, job or permission of another one |
| P-011.D01 | - | cli | A-006 U-011 C-006 | Direct baseline, Rules and test client named; owner consent of U-007 done |
| P-011.A01 | - | allow | - | host-info and process-read under load: rate and latency; p95 within the acceptance contract (2 s in normal operation, 3 s in the initial phase) |
| P-011.A02 | - | allow | - | File read and download under load with equal checksums |
| P-011.A03 | - | allow | - | File write and upload under load with equal checksums |
| P-011.A04 | - | two | - | Concurrent sessions: login and decision latency, log complete under load |
| P-011.A05 | - | deny | - | Refused operations stay refused under load |
| U-003.A01 | - | both | A-006 | AI Access Rule that expires in an hour and a permanent one: the expired one refuses new calls and is listed as expired, the permanent one works, an extension returns access, no running job is claimed as ended |
| U-009.A01 | - | allow | U-007 | The MCP address follows the public host name; after the name is cleared the documented fallback is shown and no wrong address |
| U-013.A01 | - | seen | * | Commands and terms that an AI client gives for a user goal exist in the installed product and work as given |
| U-013.A02 | - | seen | * | Identity (who connects) and access (what is allowed) named the same way in client, CLI and errors |
| A-004.A01 | - | both | A-006 | A reset of Remote Access changes no AI decision; a reset of AI Access refuses all AI calls |
| A-007.A01 | - | cli | A-006 | An AI identity, permission or host used by a Rule cannot be deleted; the Rule is named; after its removal the deletion works |
| A-009.A01 | - | refused allow | - | After a restore the old credential is refused; the reviewed identity, Rule and host approval return access for the intended identity only |
| A-011.A01 | - | allow | - | MCP diagnostics give a usable next step; after certificate renewal or import the real client connects again |
| A-012.A01 | - | both | A-006 | A host enrolled by ticket is reachable for an AI identity only when a Rule covers it; the ticket is no AI credential |
| A-016.A01 | - | seen | * | Every command and scenario that needs AI evidence has it in the trace; an Agent-only request through MCP is refused or handled as documented |
| A-016.A02 | - | allow | * | Every MCP tool that the candidate offers did its work for a real client at least once in this run. The tool counts them and refuses to close this entry while one is missing |
| S-017.A01 | - | allow | - | Wrong name or certificate for MCP stops the client with a clear error; the restored name and certificate work again |
| S-024.A01 | - | both | A-006 U-011 | Wrong identity, target or permission in a real AI task: refused, state unchanged, corrected with the shown guidance |
| C-015.A01 | - | both | - | AI work with its own names during each of three rounds of overlapping mistakes and recoveries on the same Server |
| P-023.A01 | - | both | - | AI calls stay correct and separate at the highest mixed load on the same Server |
| P-024.A01 | - | both | - | An AI operation with its own names while mixed load runs on the same Server |
| X-001.D01 | - | cli | - | Server version and endpoint recorded for the exact pair of Core and Plugin versions |
| X-001.A01 | - | seen | - | Plugin version and relay endpoint recorded from the installed Plugin |
| X-002.D01 | - | cli | X-001 | The MCP address of the Server equals the address in the Plugin package |
| X-002.A01 | - | seen | X-001 | The package declares the intended address, holds no credential and invents no tool |
| X-003.D01 | - | cli | A-006 | Plugin identity pending, approved and revoked with the CLI |
| X-003.A01 | - | allow | - | Consent with code, PKCE and client registration, token, refresh and reconnect |
| X-003.A02 | - | refused | - | After revoke or disconnect the next request is refused; no test mode takes over |
| X-004.D01 | - | cli | X-003 | Tools listed by the Server without the relay |
| X-004.A01 | - | both | - | initialize, tools/list, tools/call, error path and session continuity unchanged through the relay |
| X-005.D01 | - | cli | X-003 | Identity, permission, target and Rule set only with the CLI |
| X-005.A01 | - | both | - | Allow and deny pass unchanged; a policy change decides the next call |
| X-005.A02 | - | two | - | Each Plugin identity gets the result of its own Rules |
| X-007.D01 | - | cli | X-005 | Result of the Server CLI stated on its own |
| X-007.A01 | - | seen | X-005 X-010 | Direct MCP and Plugin results stated on their own |
| X-008.D01 | - | cli | X-003 | Pending requests and their limit read with the CLI |
| X-008.A01 | - | two | - | Concurrent registrations, consents and tokens inside the documented limits |
| X-008.A02 | - | allow | - | After a restart clients, refresh and revocation keep their documented state |
| X-009.D01 | - | cli | X-008 | Identities listed before and after the restore |
| X-009.A01 | - | both | - | After Plugin state backup and restore the documented reconnect and revoke results |
| X-010.D01 | - | cli | X-005 | Rule and Managed Host prepared with the CLI |
| X-010.A01 | - | allow | - | Real ChatGPT owner session: Plugin, consent, relay, Server, AI Access, Managed Host. Environment and date recorded |
