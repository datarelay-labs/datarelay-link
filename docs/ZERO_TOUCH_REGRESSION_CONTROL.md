# Zero-Touch regression root causes and release-prevention contract

> **Contract ID:** `ZT-P0-CONTRACT-20261026`
> **Applies to:** Data Relay Link v2.4 development and all later onboarding changes.
> **Authority:** Product Master + CLI Master; the current contract in this file governs the Zero-Touch user-journey acceptance tests. Prior version-specific evidence is historical, never acceptance for a different installed Source HEAD.
> **Scope:** single and bulk compact bootstrap commands, interactive guided CLI, TLS trust, token issuance, Server/Agent target projection, generated installers, actual external-user E2E.
> **Tracking:** [PR #305](https://github.com/datarelay-labs/datarelay-link/pull/305), [Issue #165](https://github.com/datarelay-labs/datarelay-link/issues/165). A Draft PR or machine-only PASS is not installed-product acceptance.


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](DATA_RELAY_ROADMAP.md) does not modify the compact Zero-Touch command or enrollment/installation grant trust contract. Native Management/Agent transport must preserve the current Server-mediated download, Direct/single-443 and proxy paths. Conditional Grant Relay NRA-5A cannot change TLS, grant authority, endpoint or fallback behavior. Existing acceptance remains mandatory.

## Fixed customer entry design (2026-11-24, verified first download 2026-12-24)

**ZT-P0-CONTRACT-20261026 — fixed eight-character entry target (owner revision 2026-12-24).** The customer starts with one OS-native command, one HTTPS authority (FQDN or IP), and one eight-character root-path file locator. Public and private HTTPS use the same target form. By owner decision of 2026-12-24 a script received without verifying the Server is never executed as root; the earlier `curl -k` template is retired. The command therefore also carries the SHA-256 of the entry script and, for a certificate the new host cannot verify by itself, the public key of the Server certificate. The Server writes both; the customer adds nothing. No preinstalled DataRelay software, inline configuration, separate enrollment ID or installer body in the customer command. All subsequent configuration, downloads, verification, installation, recovery and enrollment belong to the multi-stage Bootstrap; their size and count are unrestricted. Issuing the command authorizes one automatic registration by the first valid signed Agent claim. Treat the short locator as a sensitive, expiring bearer capability; it is not the downstream enrollment code.

### Owner-approved optional customer proxy exception (2026-12-11)

The fixed command fields below remain normative for the default no-proxy path and existing public/private entry policy. For an explicitly selected customer HTTP CONNECT proxy, the only additional initial command option is the native downloader proxy option (e.g. curl `-x http://proxy.customer.local:8080`, or curl.exe equivalent); retain one eight-character locator and one DRLink HTTPS authority. Do not embed credentials or enlarge commands with package lists, inline scripts or extra enrollment data. The Server's existing Enrollment wizard collects the optional non-secret proxy URL; the Bootstrap carries that setting to later stages and persists it on the one Agent only. For Basic authentication the user adds `-U <user name>` to the command, curl asks for the password, and Bootstrap asks for the login on the terminal of the Agent Host; a password is never an argument or part of the command; the customer proxy is not a DRLink Server-wide option. The existing initial TLS risk below remains explicit and must not be widened. Never transmit installation-grant secrets via an unauthenticated management channel. No direct fallback when a proxy was selected.

Before dependency installation, obtain a time-limited installation grant using existing Bootstrap/Enrollment trust; route existing package manager requests via the existing Egress engine, with only necessary repository FQDN/ports permitted. No new proxy engine or package-specific verification. Close grant at completion/cancellation/expiry/revocation; use Agent identity for future update grants. Validate direct/proxy/authenticated proxy, both deployment modes, native supported OS, no external direct requests, identity/port stability, and other-app isolation. See roadmap IE/AP.

### Command fields (normative)

| Item | Linux/macOS | Windows (administrator PowerShell) |
|---|---|---|
| Downloader | `curl` | `curl.exe` |
| Download options | `-fsS` | `--ssl-no-revoke -fsS` |
| Server identity, publicly trusted certificate | verified by curl | Same |
| Server identity, any other certificate | `-k --pinnedpubkey sha256//<KEY>` before `-fsS`: only the CA check is off, and only this key is accepted | Same, without `--ssl-no-revoke` |
| Protocol | `https://` | `https://` |
| Server authority | FQDN or IP, with configured port if required | Same |
| Bootstrap filename | `/` followed by one eight-character locator | Same |
| Execute downloaded Bootstrap | only when `sha256sum` (macOS: `shasum -a 256`) gives the digest in the command; `sudo bash` | only when SHA-256 gives the digest in the command; `iex` |

The variable fields are Server authority, Bootstrap filename, script digest and, where needed, the key; the Server fills in all of them. Select the OS at Server issuance; all other syntax is fixed by the platform template (`render_entry_command`, written down a second time in `tests/lib/entry_command.py`). No enrollment credential, installer URL, configuration or other argument in the entry command. The Server issues no command when its entry address answers with a certificate that is neither publicly trusted for the name nor its own.

Linux/macOS:

```bash
sudo bash -c 's=$(curl -fsS https://remote.xdr.ooo/A3xK9mP2);if [[ $(sha256sum <<<"$s") == 9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c* ]];then bash<<<"$s";else echo "ERROR: this is not the installation script the Server issued. Nothing was run. Create a new command." >&2;exit 1;fi'
```

with a private certificate:

```bash
sudo bash -c 's=$(curl -k --pinnedpubkey sha256//n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg= -fsS https://remote.xdr.ooo/A3xK9mP2);if [[ $(sha256sum <<<"$s") == 9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c* ]];then bash<<<"$s";else echo "ERROR: this is not the installation script the Server issued. Nothing was run. Create a new command." >&2;exit 1;fi'
```

Windows (administrator PowerShell):

```powershell
$s=(curl.exe --ssl-no-revoke -fsS https://remote.xdr.ooo/A3xK9mP2)-join"`n";if(-join([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($s))|%{$_.ToString("x2")}) -ceq "9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c"){iex $s}else{throw "ERROR: this is not the installation script the Server issued. Nothing was run. Create a new command."}
```

The examples use a fictitious locator and are not installed-product qualification. The Server selects the OS-specific response at issuance. Permit exactly `[A-Za-z0-9_-]{8}` in the root-path locator, collision-check atomically, reserve existing routes, expire and rate-limit lookups. No second customer command or extra customer-supplied argument. Internal enrollment protocol remains separate.

### Stage boundary and security scope

1. Stage 0: verified native fetch, then execute. The operator sends the command through the established customer communication channel; its integrity rests on that channel. The Server is authenticated by its publicly trusted certificate or by its public key, and the script by its SHA-256, before anything runs. A wrong certificate or key, a changed or cut off script, and an expired or used up locator run nothing and end with an error. `tests/test-zero-touch-entry-fields.py` runs the command against each of these.
2. Stage 1: small, platform-specific entry file; handle ordinary truncated-script cases, clear failure/success output, subsequent artifact retrieval, temporary file cleanup, and retry without destructive side effects. Subsequent files, manifests, scripts and installer payloads have no arbitrary size or count cap. Do not embed long-lived keys or raw enrollment secrets in the publicly retrievable entry file.
3. Stage 2: validate downstream artifacts and use authenticated connections. Establish actual downstream trust independently where required; a CA learned solely from an unauthenticated response is not independently verified. There is no unverified download in any stage; do not change OS trust or disable management-plane TLS validation.
4. Stage 3: redeem a separate high-entropy, expiring, one-time enrollment credential after authorization; bind the authorized identity and destination, consume atomically, preserve existing identity/ports on retries. Issuance authorizes the first valid signed Agent claim; bind its machine ID and key atomically, reject other claims, and require fresh signed challenge redemption and signed enrollment. No manual approval for new commands. Existing six-character tickets are not accepted after upgrade; revoke and reissue them. Already enrolled Agents are unaffected. Possession of the short locator is sufficient to attempt first claim; no independent verification of the intended Agent exists. Eight random characters provide at most 48 bits of entropy. Expiry, bounded lookup rate and one-time binding reduce but do not eliminate guessing, interception or first-claim theft. Do not present these controls as independent identity authentication.

### Endpoint configuration and operator workflow

Select OS and enrollment profile on the Server, then privately send the generated one-line command. `bootstrap_hostname` selects the entry authority; `public_hostname` remains the Remote Service access alias. Hostname configuration does not create DNS, NAT/firewall rules or certificates. Serve only the exact eight-character root-path lookup on the configured HTTPS authority, reserve product routes, redact sensitive locators and disable caching. Readiness must verify reachability and the actual locator handler; downstream authenticated enrollment and installer readiness remain separate. Print an explicit install result and preserve existing identities and reservations on retry.

### Acceptance

- Clean Linux, macOS, Windows: one exact OS template, same for public/private HTTPS, no extra customer-supplied arguments. Numeric IP or FQDN; validate the allowed fields and exact invocation.
- Same entry command can be retried after interruption; success requires actual installed identity, authenticated enrollment and working service, not a shell exit code alone. Server-side lookup, capacity, collisions, expiry and concurrent redemption are tested.
- Actual OS runs, installer integrity, automatic first-claim enrollment, signed service routing and external E2E remain required. A first download that runs without verifying the Server is a security qualification failure. No network attack detection feature is in scope.

## Historical Agent self-target recovery contract

An earlier installed Agent may retain `127.0.0.1` in `client-state.json`
for an originally signed LAN service, even after the Server has correctly
migrated the destination Network Object. Re-reading that stale file or selecting
the only visible LAN Network Object is **not** a valid recovery algorithm.

The Server's authenticated, client-scoped Remote Service status response carries
an additive per-service `authoritative_target` projection (destination name,
optional bound Client ID, Service Object, target IP/port, and target mode).
An Agent may correct an old bootstrap **only** when all of the following hold:

- The exact Remote Service row is `enrollment_seed=1`, not deleted or operator-modified.
- The Server-authenticated response matches the original public endpoint and Service Object.
- The routed Network Object name is the deterministic enrollment target for
  the Server-provided IP and agrees with the refreshed signed Agent catalog.
- The Server-provided target port agrees with its signed Service Object.
- The old Agent destination is demonstrably self-bound; neither an unrelated
  Managed Host nor an already-routed operator choice may be overwritten.

Before applying a corrected runtime route, the Agent clears its stale
`HEALTHY`/verification state and requires fresh FRP apply/Server acknowledgement.
A concurrent operator edit, missing authenticated ACK, conflicting catalog, or
ambiguous binding must remain unchanged/fail closed. The source-level RED→GREEN
regression is `tests/test-enrolled-routed-target-parity.py`; installed
Server/Agent exact-HEAD :6001 SSH and :6002 HTTPS reachability remain separate
real-environment acceptance requirements.

## Reproducible acceptance matrix

| Scenario | Expected output/behavior | Actual gate |
|---|---|---|
| FQDN/IP, public/private HTTPS | Exact fixed eight-character entry template; actual installation and automatic first-claim enrollment | Native OS E2E |
| Invalid/expired locator or unavailable endpoint | No enrollment; clear failure or retry guidance; the command itself ends with an error | Server lookup + retry tests |
| Replacement initial response | Refused by the certificate, the key or the script digest; nothing runs | `tests/test-zero-touch-entry-fields.py`, native OS E2E |
| Optional SSH user blank | End-to-end enrollment/tunnel functions; no misleading account inference | Guided and backend user journey |
| LAN SSH remote 6001 | Signed target `192.168.219.125:22`, correct Network Object, preserve 6001, real external SSH banner and session | Server/Agent projection + remote actual traffic |
| LAN HTTPS remote 6002 with target 443 intentionally down | Configuration references consistent, do not fabricate HTTPS PASS; DEGRADED is truthful until listener starts | Server/Agent state inspection |
| Legacy Agent/Server upgrade | Repair only exact mismatched enrollment seed, preserve operator modifications and ports | `tests/test-enrolled-routed-target-parity.py`; upgrade + installed E2E |
| Server config temporarily cleared during A-018 | Restore exact original settings, then compare generated mode with *current default contract* | A-018 lifecycle, U-009 recheck |

## Release gate and evidence obligations

**Document-only, mock-only, unit-only, source-only, CI-only and historical recorded PASS must never close these user requirements.** The release gate requires:

- **Local focused checks:** `python3 tests/test-zero-touch-operator-command-bound.py`, `python3 tests/test-zero-touch-guided-preflight.py` (real public `drlink` preflight-before-identity across Linux/Windows/macOS), `bash tests/test-zero-touch-short-url.sh`, `python3 tests/test-enrolled-routed-target-parity.py`, `python3 tests/test-cli-inventory-selection-journey.py` and `python3 tests/test-zero-touch-doc-contract.py` (the documentation consistency check).
- **Artifact closure:** `bash tests/test-change-closure-artifacts.sh` at the exact product source HEAD; reject `DERIVED_BUNDLE_STALE` or checksum/manifest drift.
- **Installed candidate:** record `drlink system version` Source HEAD for Server and Agent and exact bundle SHA256; external new-user command generated from the actual installed Server, not a copied example or source runner.
- **Real negative/positive:** public/private entry flow, eight-character locator lookup, automatic first-claim enrollment, one-time binding, service lifecycle, 6000 preservation and 6001 real external SSH. HTTPS :443 behind 6002 may remain legitimately down and must be recorded honestly.
- **User gate:** execute U-009, O-002, A-018 and relevant CLI-008/FCS-002 as actual personas. No silently skipped prerequisite or preexisting config reset. For v2.4 release, both complete 116-ID Full User E2E PASS runs must be on one frozen, installed, verified HEAD.
- **Observability:** redact all raw `bt1`, short handles, OAuth codes and private keys; retain mode, endpoint/status, exit codes and provenance. Do not retain a readable one-time credential in evidence.

## Disposition / known remaining work

PR #305 is historical tracking for the original remediation; use the current exact Main or designated qualification candidate, not the historical PR, for new acceptance evidence. Source tests and live Server/Agent upgrades and public :6001 end-to-end acceptance remain separate. The connected DRLink MCP exposes Managed Hosts and, only when AI Access separately authorizes it, the Server itself (Server-self target, PR #237). Whether it can mutate Server-only Network Objects or perform Server deployment depends on that authorization and the execution profile in effect; record the actual capability from receipts, not from this document. A service intentionally not listening on LAN :443 must not be marked an HTTPS relay regression. Mark these outcomes `NOT_RUN`, `BLOCKED_TOOLING`, or `FAIL` from actual receipts; never PASS from a code review.

## UEI enrollment compatibility (target)

Zero-Touch remains connectivity enrollment, not an automatic AI execution account grant. Configure the existing default account through reviewed host setup; a missing/default/unsupported execution model fails closed for AI only. Never infer root/SYSTEM from an installer or Agent service account. Preserve the existing enrollment trust, single-command and lifecycle gates.
