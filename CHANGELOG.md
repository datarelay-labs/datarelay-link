# Changelog

All notable released changes to Data Relay Link are recorded here.

Released tags/artifacts are immutable. Historical source is never rewritten to make version numbering or current architecture look cleaner.

## [Unreleased]

### Changed for operators upgrading to this version

- Setting something up starts with a short command and a Wizard: `set enrollment zero-touch` with the Remote Services of the
  new host (SSH, HTTP, HTTPS, RDP, any TCP port), `set managed-host`, `system certificate`, `set server`, `system execution`
  and `set ai-access`. Each has `?`, `0` for one step back, a Review with Edit, and changes nothing before Apply. The
  one-line forms stay.
- HTTP and HTTPS services chosen in an enrollment get a hostname, and a Port is an explicit choice. Earlier enrollments stay valid.
- An enrollment and a new service no longer ask who may connect, and never change Remote Access. They say who reaches the new
  service, and `set managed-host <HOST>`, "Who may connect to this host", makes a Rule for one service. `set server` has the
  policy of the whole Server and the next step of the setup. Until now choosing "everyone" there let everyone reach the
  services of all hosts.
- A certificate that browsers do not trust is no longer shown as ready: the menus, the Review and `system diagnostics` say that
  visitors get a warning. The import of a certificate asks for a chain only when the file does not hold it, and checks each file
  when it is named.
- Link decides who may connect, and the target machine checks the SSH login with its own accounts and keys, as before. The lists
  of the Server and the end of an enrollment now say which of the two refuses a connection.
- A menu names the next step by its own items and no longer adds the command for it. A certificate from files is "stored", not
  "staged", and a missing one is "none yet".
- With many visitors at once, a web service published under a hostname could answer one of them with error 502 (about one in
  30,000 at 100 visitors at once). The end of one connection took the admission of the next one away. Fixed.
- AI commands on the Server itself that were never turned on are reported by `system diagnostics` as off, not as a warning.
- Enrolling an Agent and approving an account for AI commands are two steps. A Zero-Touch enrollment ends with the state of the
  Agent and never asks; `sudo drlink system execution` on that host approves an account. Only an installation with an Enrollment
  Code at a terminal still offers it, after the installation has ended. Before, the question could stop an enrollment on
  Ubuntu 26.04. Nothing is approved without an answer.
- Behind a proxy that asks for a login (407), `set enrollment zero-touch` prints a second line for Linux and macOS that asks for
  the password before `sudo` starts. The enrollment command itself is unchanged. Adding `-U` to that command, as the help said
  before, could wait without an end on Ubuntu 26.04.
- `show ai-access`, `show ai-identity`, `show managed-host` and `system diagnostics mcp` name for each host what is
  missing for AI operations and the next command. An Agent reports when an approved account changed.
- AI commands on a Managed Host need an execution approval typed on that host
  (`drlink system execution configure`). A host without one keeps its connection and its Remote
  Services, and its AI commands are refused with the missing step. `system execution exception`
  on the Server can allow one host, account, permission and period; nothing is allowed silently.
- An Agent reports a Remote Service on a Port whose target no longer accepts connections as DEGRADED. A service published
  under a hostname is visited by the Server every five minutes; one that stops answering is shown as UNVERIFIED with the reason.
- An Internet Access Rule whose source is a Managed Host no longer opens the Internet for other Managed Hosts behind the
  same address. Where several have one address, select all of them as source, or a Network Object with that address.
  `set internet-access` and `test internet-access` name the hosts concerned.
- An Agent records its platform, so the advice for AI approval fits the host. AI operations do not run on macOS.
- A path rule of AI Access is one exact path or a directory followed by `/**`. Other wildcards are refused.
- The one-line Zero-Touch command is one short line, the same for every kind of Server certificate. It does not check the
  certificate of the Server for its first download, so send it only over a channel you trust. The long tickets and `/i/`
  links of version 2.3 are not accepted any more.
- What the product shows says DataRelay Link, Link Server, Link Agent, Link Control and Relay Engine. FRP is named where the
  engine itself is meant: `Relay Engine (FRP): 0.72.1`. File names, variables, commands and JSON identifiers stay.
- The installation explains the two deployment modes by network and purpose, and checks before any change whether another
  program uses a Port that the new Server needs. It names the program and never stops it.
- The CA of your own HTTPS applications is stored once on the Server, with the name in its certificates. New HTTPS services
  use it without another question.
- When an enrollment command for a host was not used yet, `set enrollment zero-touch` offers to issue it again, to cancel it
  or to use another name.
- The update removes program files of the earlier version that this version no longer has. Returning to the earlier
  version brings them back.
- `system restore` refuses a backup in which a BLACKLIST rule has lost what it blocks, and names such rules of a WHITELIST.
- The product update compares Agents, Remote Services, web names, access rules and AI commands with
  their state before the update, and returns to the earlier version when they do not come back.
- `system backup [FILE] encrypted` protects a backup with a passphrase.
- The guided menus can delete rules, objects, groups and AI Identities, set the proxy of an Agent, show the local
  execution approval, and return to the version before the last update.
- The review before `system restore` counts the Managed Hosts and Remote Services of the backup itself.
- `--json` on commands that read, `--yes` on commands that ask, and fixed exit codes.
- A busy Server no longer delays an AI command by seconds. An Agent whose request for work was refused for the moment
  or whose connection was closed unanswered asks again after 0.1 to 2 seconds (Windows: 0.25 to 5) instead of a fixed pause of 2 (Windows: 5 to 60) seconds, and
  the MCP server answers `busy` with a retry time instead of `control plane unavailable`. Update the Agents to get this.
- An AI command that ran out of time is answered with `TIMEOUT` again. Earlier versions could answer
  `internal error` for every such command from a moment of overlapping requests until the MCP service was restarted.
- AI file tools read files up to their limit of 1 MiB. Files larger than about 770 KB ended in a time-out or in
  `control plane unavailable`.
- A Remote Access Rule for one Managed Host no longer covers other Managed Hosts behind the same public address. Rules
  that relied on this must name the other hosts as well. Rules for an address or network work as before.
- Two Remote Services of one Managed Host whose names would share a connection name (for example `web` and `rs-web`, or
  long names that differ only after 29 characters) are refused when created. An existing pair is refused by itself and
  no longer affects other services.
- Access policy taken over from version 2.3 is taken over once. Afterwards the rules on the Server count: a rule that was
  disabled, deleted or narrowed stays that way through restarts and updates, a new Remote Service gets no rule by itself,
  and own rules no longer stop an update. **Review the Remote Access and Internet Access rules after this update** if the
  Server came from 2.3: earlier 2.4 builds could have restored rules.
- The management service of a busy Server no longer grows with every worker that once wrote the store of used request
  numbers; before, its memory rose for hours (114 to 186 MiB within one hour at 100 Agents) until all had done so.
- `system update product` on an Agent whose Server uses a private certificate compares the versions of both again.
- Removing an Agent also removes `frp-update`, and the Server shows the host as disconnected at once.
- The public MCP certificate is renewed 30 days before it expires.
- An Agent keeps exactly the pinned certificate of the Server.
- A Permission Object or Group may not carry the name of a permission unless it holds exactly that permission.
  `system diagnostics` names existing ones; they no longer influence other rules.
- Connections refused without a decision under overload are recorded, one line per port, source and
  reason every 10 seconds.
- Internet Access answers over HTTP end when the rule that allowed them is withdrawn, as other connections already did.
  Names are looked up only when a rule could allow the connection.
- A Managed Host is selected by its name first and by the beginning of its ID from eight characters on. A command that
  used a shorter part of an ID must name the host.
- The output kept for a long AI command on the Server is its latest 1 MiB, with the total size, instead of the first part.
- A database that is missing or damaged can be restored: `system restore FILE withdraw-execution` brings the configuration
  back with every AI approval, credential and rule withdrawn. The same command completes a restore that was interrupted.
  Ctrl-C or a lost terminal during a restore returns to the state before it.
- `show status` and `system diagnostics mcp` ask the MCP service whether it answers.
- An Agent names a wrong clock or an unreadable identity file as the cause instead of asking to be enrolled again.
- A setup command replaces an unfinished setup that the Server no longer accepts or that belongs to another Server.
- An AI file tool that replaces a file keeps its owner, group and permissions, or refuses when it cannot.
- `system update engine` on an Agent waits until the Agent is connected again and returns to the earlier engine when it is
  not. It works with the Bash 3.2 of macOS.
- Ctrl-C in the interactive CLI lets a command return to the earlier state before it ends; a second Ctrl-C ends it at once.
- A Managed Host Group that an AI Access Rule uses cannot be deleted, and adding a host to one asks first, because the rule
  then covers that host too.
- The wizards show the current members of a group and the rules that a change affects, and ask before access changes. The
  Remote Service wizard on an Agent starts the connection, as the one-line command does.
- `unset remote-access RULE` and `unset internet-access RULE` take the rule name only. A command that was interrupted no
  longer says that nothing changed; its exit code is 130.
- Checking an AI Identity with its existing client credentials keeps the secret valid. A secret that stopped working after
  such a check needs `credential rotate`.
- A host can be enrolled when a Network Object or Group has its name; its policy name then carries the beginning of its ID.
- A setup command can install missing packages through the Server before the enrollment. `install_repository_allowlist` in
  the Server configuration decides which repositories an installation may use, also for a mirror of your own.
- `system certificate remote-service import` replaces stored certificates that cover some of the same names after a
  question, and one damaged stored certificate no longer keeps others from being stored.
- An interrupted change of the MCP certificate is completed or undone by the next attempt instead of blocking all later
  ones. MCP certificates of the private CA name their CA, as strict clients require; older ones are replaced by themselves.
- An expired certificate of an operator's own site on the shared port is a warning and stops no other change.
- The setting `remote_service_sni_enabled` is gone. TCP/443 leads to a service only through web publishing, where Remote
  Access rules see the visitor's address. A Port service keeps its hostname with its port.
- The frontend goes on working after the distribution has updated nginx: the next change of a certificate or a published
  name restarts `drlink-frontend` once. Published names can use more connections at a time.
- A paused Agent stays paused through an update, a new proxy setting and `system restart`; only `system resume` starts it.
- A full or read-only disk of an Agent no longer ends its Remote Service connections.
- Reinstalling a Server or changing its deployment mode works after `system execution configure`.
- On Windows, setup works in every display language and leaves the window open when it fails; AI commands run beside the
  supervision of the connection, two at a time.
- `system diagnostics` and the support bundle include the services for AI commands and published hostnames of an Agent.
- A Remote Service whose destination is another Managed Host behind the same router as the Agent is DEGRADED with the
  reason; use a Network Object with the address in the local network instead.
- The automatic wildcard certificate works with the wildcard CNAME record that the Server recommends.
- The Internet Access connection log names the reason when a browser is refused because of Encrypted ClientHello.
- A Server installation with the shared HTTPS port refuses to take over any running `nginx.service`, whatever its package.

### UEI P0 — source integrated; installed qualification open (owner 2026-12-16)

Unified Execution Identity supersedes the historical Server-self-only account-selection target. Source integration covers the common account and grant path; supported-platform installation, full-surface parity and release qualification remain open. See the roadmap. Existing version and qualification gates are unchanged.

### Native Runtime source integration and qualification status

- The first-batch Rust Egress/MCP/POSIX runtime development package `c1414072` is preserved as exact-source evidence.
- The [NRA roadmap](docs/DATA_RELAY_ROADMAP.md) records the selected Egress setup, Management API, Agent communication, File/Process Worker and FRP Access transport source integrations at their approved hybrid boundaries. NRA-5A and NRA-4B are CLOSED/RETAIN. Packaging, measured performance, installed deployment and release qualification remain open.
- Python remains the single control authority; public contracts and release gates are unchanged.

### Implemented (feature branch)

- Independent software rollback (Server): `system update check-rollback` (read-only pre-check)
  and `system update rollback` (pre-check, explicit y/N, apply) return a host to the release from
  before its last successful product update, using the snapshot that update recorded
  (`lib/frp_software_rollback.py`, `frp-project-update --rollback`). Refuses without any change when
  snapshot integrity, host, security floor, configuration identity or approval generation cannot be
  confirmed; never restores approvals, withdrawals or runtime state; recovers the running release
  when the return fails and reports that as FAIL. Arbitrary-SHA and archive recovery, `system restore`
  semantics and snapshot retention are unchanged.
- Isolated HTTPS E2E environment for the Rust Native MCP server
  (`tools/operator-native-mcp-e2e-isolated.py`): own unit, loopback port, control socket and
  state root; never the live Server DB, nginx, frps or the preview unit; auto-approval,
  Server-self and local execution off; time-limited tunnel only with explicit consent.
- ConfigurationBundle Change Plan engine (`lib/drlink_configuration_bundle.py`) with public CLI:
  `system export configuration`, `test configuration`, `system diff configuration`,
  `system apply configuration` (file or stdin).
- Shared mutation path: Bundle apply uses ControlPlane batch mode + one revision/audit/compile cycle.
- Bounded Zero-Touch issuance enforced in `issue_bootstrap_ticket` / batch API:
  max 10 per issue, max 10 active unused, default TTL 1h, max TTL 24h, verifier-only persistence,
  batch revoke by `batch_id`. Bundle enrollment plans issue zero tickets.

### UX-02 / UX-03 / UX-06 (feature branch, owner-approved CLI usability workstream)

- UX-02: the existing Remote Service, Internet Access and AI Access Wizards complete a routine task without
  an extra Object-menu visit: exact matches are reused, a missing object can be created inline, ambiguous
  or broader matches are never chosen silently.
- UX-03: existing `show internet-access`, `show ai-access` and `show remote-service` views report a service
  level status, the first failing stage and the next action; stages without evidence read `NOT TESTED`.
- UX-06: optional `expires` on WHITELIST allow Rules of Remote, Internet and AI Access (one-shot field and
  ConfigurationBundle). Stored in UTC, admission-only, evaluated per new authorization including queued AI
  jobs, retained when expired, audited without flooding. No new command, menu or resource.

### Source-integrated follow-on (qualification and release evidence open)

- Rust Native Universal MCP Bridge & Server source for ChatGPT Web, Claude Web, Claude Code and Codex only. See [DL-9 UMCP-1–7](docs/DATA_RELAY_ROADMAP.md#rust-native-universal-mcp-bridge--server--owner-decision-2026-11-30). Actual four-client parity and state-preserving upgrade/rollback qualification remain open. Current Control Plane, Agent and relay contracts are preserved; source integration is not installed or release qualification.

## 2.4.0 — development target

### Candidate target: 2.4.0

v2.4.0 remains a development target. The following is approved architecture scope, not a stable-release claim. Final notes must be reconciled against the exact qualified HEAD before publication.

### Added — target scope

- Embedded SQLite control plane at `/var/lib/drlink/drlink.db` with migration, revision, audit, and runtime-generation metadata.
- Managed Host / DRLink Agent identity with Managed Hosts selectable as Network Objects where policy context allows it.
- Network Objects / Groups for IP, CIDR, FQDN, and Managed Host selectors.
- Service Objects / Groups, including Fixed TCP as a Service Object subtype.
- Permission Objects / Groups for reusable AI-operation permissions.
- Agent-owned Remote Services binding one destination and one Service Object, with TCP and Fixed TCP support and stable endpoint allocation.
- Remote Access supports BLACKLIST or WHITELIST; Internet Access and AI Access are WHITELIST-only and deny-by-default.
- AI Identity authentication plus server-side MCP Bridge and per-invocation AI Access authorization.
- Optimistic-concurrency protection for interactive control-plane mutations.
- Consistent SQLite backup/restore and DB-to-runtime recompilation.
- Canonical ConfigurationBundle with role-specific `context` for idempotent multi-resource change sets using the same Change Plan/control-plane engine as direct CLI.
- AI-assisted configuration contract: simple changes as canonical public CLI; dependent changes as copy/paste ConfigurationBundle via standard input.
- Redacted configuration export plus validate/test/diff/atomic-apply workflow.
- Zero-Touch bounded issuance: max 10 tickets per request, max 10 active unused, unique single-use tickets, default 1-hour TTL and maximum 24-hour TTL.

### Changed — target scope

- Beginner-first AI Access: MCP Server Settings (`set mcp-server`), verified AI connection (`set ai-identity`), and firewall-style authorization (`set ai-access`) have separate canonical entries. Duplicate setup menus are removed; existing identities and rules are preserved. See `docs/AI_ACCESS_MCP.md`; installed release qualification is separate.
- Server-wide read-only Managed Services inventory and Managed Host Group member views; exact Managed Host ID/name selectors and LAN-target exclusion from AI rule selection.
- Windows enrolled-Agent product refresh, native AI execution opt-in and product-code ACL protection; Server execution preparation with a dedicated non-admin account and Linux named ACL without optional tools.

- Control-plane authority is transferred from multiple authoritative JSON state files to embedded SQLite.
- Public terminology is frozen around Managed Host, Network/Service/Permission Objects and Groups, AI Identity, Remote Service, Remote Access, Internet Access, and AI Access.
- Remote Access starts with No Policy / No Rules and ALLOW; Internet Access and AI Access start DENY. BLACKLIST is Remote Access only; WHITELIST permits matching enabled Rules and denies unmatched traffic.
- Rules are not ordered and do not carry per-rule ALLOW/DENY actions; Policy Reset and Enforcement disable/enable have explicit semantics.
- Remote Services can be changed on the owning Agent Host or by a Server-side Managed Host request; direct Server inspection remains read-only.
- Internet Access source selectors may include Managed Hosts; destinations reject Managed Hosts directly or through a Network Group containing one.
- Fixed TCP endpoint allocation uses a separate implementation-managed port pool and does not create a separate policy hierarchy.
- Canonical guided Server CLI root becomes Managed Hosts / Network Objects / Service Objects / Remote Access / Internet Access / AI Access / System / Help / Exit.
- Canonical Agent Host CLI root becomes Remote Services / Agent / Configuration / System / Help / Exit.
- MCP/AI Access is part of the v2.4.0 target and must be qualified before stable release.

### Security — target scope

- Invalid, ambiguous, corrupt, or unsafe state fails closed; policy behavior itself follows the explicit BLACKLIST / WHITELIST model.
- Managed Host, Object/Group, Remote Service, policy Mode/Enforcement, and AI permission changes participate in policy-impact analysis.
- Access broadening requires explicit interactive confirmation where the CLI contract requires it.
- Referenced policy entities are protected from cascade delete.
- Unsupported/corrupt DB or unsafe runtime-generation mismatch fails closed where safe enforcement cannot be proven.
- Internet Access retains server-side DNS, DNS-rebinding resistance, SSRF/special-address protection, and validated exact-destination connection.
- MCP operations require authenticated AI Identity and per-invocation AI Access authorization; authentication remains mandatory even when AI Access enforcement is disabled.
- Read-only AI permissions do not grant `command-exec`, file-write, or file-upload. Direct file reads require reviewed path scope.
- Stable v2.4.0 owner/UI evidence is no longer terminal authority by caller input alone; release attestation additionally requires the protected `stable-release-owner-ui` GitHub Environment approval signal.
- Stable PASS1/PASS2 qualification is no longer accepted from caller-supplied HEAD strings: each Full Real E2E pass records terminal summary evidence, the two summaries are SHA256-bound into one qualification package, and release attestation revalidates that package before deriving PASS1/PASS2/final HEADs.
- Because the qualification package is implementer-produced evidence, stable publication additionally requires the protected `stable-release-qualification` GitHub Environment; its approval is bound to the exact prevalidated package SHA256 and administrator bypass is disabled.

### Removed from target public model

- Authoritative `registry.json` control-plane model.
- Authoritative `egress-control.json` control-plane model.
- Canonical public `service-profile` resource.
- Canonical public `internet-profile` resource.
- Intermediate public models and nouns that conflict with the frozen v2.4 Product Master / CLI-AI Master.
- No alternate public policy evaluation or command compatibility model.

### Before release

- Implement all approved architecture on one exact candidate HEAD.
- Verify feature presence and qualification independently in the release schema, tests and governance.
- Generate a candidate manifest that reflects actual included features.
- Complete automated validation, multi-host Real E2E, MCP interoperability qualification, backup/restore/migration, and security regressions.
- Clear the current ChatGPT owner/UI user-authentication release blocker on a currently supported full-MCP plan/surface with real OAuth Authorization Code/consent, tool discovery, one allowed operation, and one expected policy denial; record the actual plan/surface/date and do not hard-code a consumer plan name. Machine-side MCP tests alone do not clear this gate.
- Qualify ConfigurationBundle file/stdin, idempotency, atomicity, revision conflict, direct-CLI semantic parity, AI copy/paste Real E2E, and bounded Zero-Touch ticket issuance.
- Pass Full Real E2E twice on the same exact final HEAD.
- Create the immutable `v2.4.0` tag only afterward.

## Historical releases

## 2.1.1 — hardening
## 2.1.0 — baseline

Historical tags remain the authority for released/historical content. Current repository history includes immutable tags through `v2.3.0`; do not reconstruct old release notes from memory or move old tags.

Historical tags remain the authority for released/historical content. Current repository history includes immutable tags through `v2.3.0`; do not reconstruct old release notes from memory or move old tags.

## Entry template

```markdown
## [X.Y.Z] - YYYY-MM-DD

### Added
### Changed
### Deprecated
### Fixed
### Security
### Removed
### Known limits
### Provenance
- Source HEAD: `<40-character SHA>`
- Relay Engine: `<version>`
- Control DB Schema: `<version>`
- Manifest: `<release-manifest artifact>`
```
