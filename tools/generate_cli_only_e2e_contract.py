#!/usr/bin/env python3
"""Derive the independent CLI-only functional contract from the canonical 116-ID Full User E2E.

This generator deliberately preserves every non-AI/MCP original scenario body,
including negative, concurrency, lifecycle and performance criteria.  Only the
explicit seven core AI/MCP scenarios plus the nine X/Plugin scenarios are omitted.
Mixed scenarios have narrow documented substep excisions.
"""
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs/FULL_USER_E2E_SCENARIOS.md"
OUTPUT = ROOT / "docs/CLI_ONLY_E2E_SCENARIOS.md"
EXCLUDED = {
    "U-007", "U-011", "A-006", "C-006", "P-011",
    "X-001", "X-002", "X-003", "X-004", "X-005", "X-007",
    "X-008", "X-009", "X-010",
}
MIXED = {
    "U-003", "U-009", "U-013", "A-001", "A-004", "A-007", "A-009", "A-011",
    "A-012", "A-016", "S-017", "S-024", "C-015", "P-023", "P-024",
}
ID_PATTERN = re.compile(r"^## ((?:U|O|A|S|C|P)-\d{3})\s+[—:-]\s+(.+)$", re.M)
BLOCKED_TERMS = re.compile(
    r"\b(?:AI Identity|AI Access|AI-assisted|AI adviser|AI mirror|"
    r"ChatGPT|Plugin|MCP|OAuth|AI one-shot|AI workflow|AI-generated)\b", re.I
)

INTRO = """# Data Relay Link v2.4.0 — CLI-only Full Functional E2E (102 scenarios)

> **Status:** Independent, executable CLI-only user test contract. **Not** Full User E2E / MCP / AI qualification.
> **Source:** `docs/FULL_USER_E2E_SCENARIOS.md` (all 116 original IDs and headings preserved in its canonical document).
> **Product baseline:** v2.4.0 **includes** AI Access and MCP Bridge; they are excluded **only from this test profile**, not removed from the product.
> **Executor:** current owner-selected runtime (default `CHATGPT_CHAT`); current explicit instruction overrides historical Codex-only text.
> **Generation:** `python3 tools/generate_cli_only_e2e_contract.py --write`; `--check` verifies no source drift.
> **2026-12-24 execution revision:** [Runbook](FULL_USER_E2E_RUNBOOK.md) and [complete execution matrix](CLI_E2E_EXECUTION_MATRIX.md) govern new runs; 359 criterion groups retain all 102 original IDs. For all CLI features, complete the companion ledger as well. Keep actual AI/MCP acceptance separate.
> **Safety:** preserve current authorization, exact live platform/tool refusals, other actors, host ownership and management access; never reroute a denied effect.
> **Candidate:** do not infer installed Source HEAD from a Git checkout; record each installed Server/Agent's provenance.
> **Test environment:** Use owner-registered native OS hosts, including existing owner-assigned KVM guests. Do not create VMs or use containers as test hosts; isolated local processes provide supporting evidence only. Use only existing hosts mapped from the dev-drlink SSH Config and private inventory.

## 1. Scope and complete original-ID traceability

- **Canonical parent:** 116 scenarios (13 U, 15 O, 20 A, 20 S, 15 C, 24 P, 9 X).
- **CLI-only:** 102 retained original IDs, including the direct CLI and Bundle workflows O-013/O-014 and mixed IDs with only the specifically excluded AI/MCP substeps removed.
- **Excluded AI/MCP-only:** U-007, U-011, A-006, C-006, P-011, X-001, X-002, X-003, X-004, X-005, X-007, X-008, X-009, X-010. Record `EXCLUDED_AI_MCP`, **never PASS**.
- **Mixed IDs, non-AI parts mandatory:** <MIXED_IDS>.
- The existing `tools/cli_only_e2e_inventory.py` is the authoritative 116-ID ledger initializer. Every scenario heading and applicable requirement from the parent is retained below, not only linked indirectly. The precise excluded substeps are described at the affected headings; no other steps may be excused for being in a mixed ID.
- Direct CLI, help/`?`, menu, REPL, Tab and wizard UX, installers/upgrade/uninstall, configuration bundle, Remote/Internet Access, real SSH/SCP/HTTP/HTTPS/TCP, proxy application traffic, host lifecycles, policy ALLOW/DENY, failure/recovery, all available-host concurrency and real performance remain in scope.
- Each direct-user PASS needs **actual public** drlink command, observed effects, truthful exit codes and full evidence. CLI-only evidence never grants full 116-scenario User E2E PASS or a v2.4.0 release gate. Full User E2E still requires genuine AI/MCP tests, full release gates and two complete same-HEAD passes.

## 2. Start eligibility: no global test-start gate

**Owner directive (2026-11-25): No separate connection preflight.** Use the owner-configured SSH aliases and existing SSH settings as-is. Do not run standalone SSH login/reachability probes, ping, TCP/port scans, SSH host-key checks, readiness scripts, or preliminary TLS/DNS checks merely to decide whether to start E2E. Read local inventory/config without network probes and execute the first actual scenario action directly. Record connection errors from that action only, classify the affected criterion, and continue independent scenarios; do not stop for repeated preflight or operator reconfirmation. Preserve normal SSH/security enforcement and genuine product DNS/TLS/OAuth, lifecycle and access-control assertions within their actual scenarios.

1. Resolve `datarelay-labs/datarelay-link`, read `AGENTS.md`, `.engineering/project.yaml`, this entire executable contract before the first user action. Record installed candidate identities as part of the first actual scenario action, not a separate connection probe.
2. Inspect branch/HEAD/dirty status, active owners and existing RUN_ID/processes **once**. Do not start a competing actor, repin its candidate, edit its owned state or replace its evidence. Use independent safe resources/hosts. A live actor owns only its own mutable scope, not the entire lab.
3. **There is no global LAB_GO** or `phase-state.json`, universal host-GO, AI/MCP/OAuth readiness, FCS completion, whole CI wait, newly created VM/snapshot or repeated owner permission required to begin an independently runnable CLI scenario.
4. Dirty worktree: never build a falsely qualified candidate from uncommitted source. Continue public CLI observations against a truthfully pinned existing installation, with its actual `INSTALLED_HEAD`; only an exact installed HEAD or a cryptographically verified generated-only provenance commit whose first content parent matches the installed Source HEAD may qualify for candidate PASS. Never accept an older ancestor, another branch or product-file changes in that provenance commit.
5. Missing prerequisite blocks only the dependent action. `ENVIRONMENT_BLOCKER` must mean demonstrated host/topology/required external resource unavailability, not a personal preference, stale report, absent release SLO or unstarted setup work.
6. Historical platform/tool refusal is **evidence to re-check under present policy**, not a permanent ban. An actual current denial remains binding for that **exact operation**: do not bypass it by changing executor, sandbox, host, command, identity, permissions or route. Record tool, host, attempted command, literal error and impact, continue independent checks. High-risk production/credential/permission/release effects still need their own authority.
7. Use the owner-assigned functional Server (`frp-e2e-server`) for normal CLI-only tests; supplement with the dedicated `dev-drproxy` Egress/customer-proxy lane using the already assigned AT Secu KVM guests. Start each eligible criterion with its actual scenario action using configured SSH settings; do not run separate SSH, reachability, role or readiness preflight probes. Record blockers from those actions only, then continue independent criteria. Include real public DNS/FQDN, public/bootstrap hostname and fallback, enrollment, lifecycle, traffic, concurrency, performance and Soak. Resolve its real public FQDN from the owner-private host map; the SSH IP is not the FQDN. Missing DNS affects only the dependent hostname criteria. The separate MCP Server is excluded from this CLI-only profile.
8. All claims require **actual public CLI actions** through `drlink`; helper scripts can orchestrate/measure/record but cannot replace a user-role discovery path, a real confirmation or actual application traffic. Every per-host prerequisite and effect must be observed directly. Interactive PTY/TTY is required **only for an operation whose public CLI contract needs it**; a failed TTY tool blocks its interactive criterion alone. Do not turn CI, source inspection or scripted PASS into user E2E PASS.

## 3. Per-run state, ownership, lifecycle and evidence

- Generate one private persistent `RUN_ID` directory outside `/tmp`, mode 0700; secret-bearing evidence mode 0600. Initialize **116 original ledger rows** (102 CLI-only + 14 exclusions) using:

  `python3 tools/cli_only_e2e_inventory.py init --run-root <PRIVATE_RUN_ID> --source-head <FULL_40_CHARACTER_GIT_SHA>`

- Resolve test assignments from the same owner-private E2E host inventory as Full User E2E (`~/.config/drlink/e2e-hosts.json` or `DRLINK_E2E_HOST_INVENTORY`). Freeze the selected registry per RUN_ID; SSH config supplies routes, not authorization. Set `DRLINK_E2E_HOST_INVENTORY` to the frozen `ledger/host-inventory.json` for the supporting harnesses. Use the owner-designated functional Server with an explicit private `server` role, disposable assignment and exact `server_purpose: functional-performance`, `server_ip`, `public_hostname` tuple; do not automatically assign protected or reserved hosts. KVM guests on the same NAT are not independent external/cloud networks. Use every applicable disposable guest; exclude management, reserved and compatibility-readonly hosts from mutating lanes. Report missing mandatory platform evidence honestly.
- **Reuse the existing test estate:** A busy or previously tested host is not missing. Finish its current scenario, clean/reset its disposable product state, reinstall the required native role where needed, then reuse it. Queue conflicting operations; do not ask for another host or create a substitute merely to avoid cleanup. Exhaust mapped compatible alternatives and cleanup/reuse before declaring a concrete host capability unavailable.
- **Standing destructive test-host authorization:** No separate sandbox, pre-test backup, snapshot, rollback plan, restoration of old disposable test settings/data, or repeated owner approval for designated test machines. Delete stale test data and create the next scenario's required state. Preserve the management path, unrelated/other-actor state and immutable evidence. Backup/restore, rollback, identity-preservation and security assertions remain when they are the product behavior being tested. Actual current platform/tool denials remain binding for the denied effect.
- **Finish-first execution (owner 2026-12-06):** For each started original ID, complete all applicable criterion groups, negative/recovery steps, native variants and repeats before releasing its resources. Record interim progress as IN_PROGRESS. Do not close as PARTIAL because runnable work was deferred or only an easy substep was tested. A terminal PARTIAL requires actual PASS evidence for completed groups and concrete BLOCKED_* evidence for every remaining affected group; a product assertion failure stays FAIL. If no criterion ran successfully, report its actual blocker, not PARTIAL. Unknown numeric SLO follows the existing separate numeric qualification disposition. Do not re-run a denied effect via another route.
- **Suspension (2026-12-24):** when a required platform is not available, clean the leased hosts and run `cli_only_e2e_inventory.py suspend` with the next user goal. The scenario stays IN_PROGRESS and its hosts are free. The [runbook](FULL_USER_E2E_RUNBOOK.md) shows the commands.
- Use `python3 tools/e2e_scenario_lifecycle.py begin --run-root <RUN_ID> --scenario-id <ID> --targets <semicolon-separated canonical aliases> --namespace <unique-name>` before actual actions. Reserve the shared Server plus actual Agent/target resources; independent namespaced lanes may overlap on distinct guests, while shared Server/global policy/restore/outage/load cases reserve an exclusive window. Keep required race/parallel/Soak actors inside their scenario. The short controller-local coordinator tracks conflicting resources across cooperating RUN_IDs, not external actors or real execution. RESOURCE_BUSY is a queue condition; use available to select free candidates and resume the same namespace without extra approval. Check existing owner scopes and preserve frozen evidence.
- Record each criterion result using the existing `record-criterion` action. Complete all runnable groups; for a genuine dependency failure, record its actual attempted operation/evidence and affected groups. Close the parent after all runnable groups are dispositioned; use the existing action receipt when it contains cleanup, or pass `--cleanup-evidence <relative receipt>` when separate evidence is useful. For cleanup, stop owned processes/traffic/helpers, remove temporary owned publications/objects/files, clear disposable settings/policy/ports/proxy and build the next scenario baseline; preserve/restore old state only when a product assertion, management path or another active lane requires it, and confirm the required post-scenario state with relevant public readback/traffic; preserve deliberate shared fixtures and management infrastructure. Record no-owned-resources with evidence when applicable. A failed cleanup quarantines affected resources; recover with verified receipt using `tools/e2e_scenario_lifecycle.py recover`. Continue other independent lanes, not a blanket global stop. Resume unfinished leases via `status` rather than starting unrelated work on the same resources.
- Record per action `RUN_ID`, scenario/substep/repeat, actual host and role, Source/Installed HEAD, public exact command, stdout/stderr (redacted), exit code, UTC start/end, observed service/traffic effect, SHA256 of receiver payload if applicable, and run-owned cleanup result.
- Before each host's first **mutating** CLI test, inventory previous actors' immutable evidence and resources. Clean **current-run and stale disposable test-owned resources**, via documented public lifecycle paths. Do not delete other worker resources, customer data, management tunnels/SSH, preserved previous-run evidence, or globally reset a host merely to obtain a label. If a clean-install scenario really requires a clean host, use an independently owner-authorized disposable host; inability to obtain it blocks **that** fresh-install scenario, not all existing-installed behavior.
- Preserve persistent client identity, Service IDs, allocated public ports, security policy and rollback state according to each scenario. Include genuine negative tests and recovery; valid pre-existing tests are not repeated merely for different ledger IDs when direct same-run evidence legitimately satisfies both.
- When a candidate mismatch exists, record stale runtime as correlation only. After fixes freeze old evidence; install a new immutable qualified candidate on a separately authorized host and re-run affected conditions at its exact HEAD.
- Any currently denied Functional Server uninstall (historically B014) or other high-risk native effect must be re-evaluated on the **same authorized tool/target under current policy**. If the current attempt is denied, retain the precise denial and leave only the dependent test blocked; never alter route or use an alternative actor to defeat it.

## 4. Real topology, timing and performance

- Run real User, Operator, Administrator, Incident Responder and Platform Maintainer missions through the visible CLI. Vary fresh/existing/stale state, command order, direct/REPL/wizard presentation, selector/role/negative input, previous failed mutation, and recovery wherever applicable. Capture genuine public `drlink` behavior before looking at implementation.
- Use actual suitable Linux/Windows/macOS Agent and target hosts where present; preserve native OS and all-host limitation receipts. Do not require hypothetical host tiers or an unrelated extra VM.
- Functional load requires **60-second warmup**, **300-second steady state for every applicable case**, and **P-013 3,600-second functional soak** once representative real application data paths work. **P-019 8h/24h is optional until explicitly selected.**
- Exact labels retained for machine audit: `WARMUP=60s`, `STEADY_STATE_EACH_CASE=300s`, `SOAK=3600s`, `EXTENDED_SOAK=8h`, `ENDURANCE_SOAK=24h`; only the last two require explicit selection.
- Run independent persistent workloads via managed `tmux`/systemd/equivalent when a connection cannot guarantee process lifetime. Retain PID/session, start/end UTC, real 60/300/3600-second samples and terminal results; do not claim elapsed PASS from an active PID or timer.
- Measure receiver-confirmed 1KiB/64KiB/1MiB and stream/full-duplex goodput, checksum, CPS, 4/16/64+ connections, p50/p95/p99 latency, CPU/RSS/FD, mixed applications, denied traffic, saturation and function-under-load collision/recovery. Apply existing approved numeric SLOs without weakening them. **Unknown numeric SLO** is `MEASURED_NOT_QUALIFIED` for numeric qualification only, never justification to skip runnable functional measurements or hide actual errors. After all functional assertions and required measurements actually pass, record `FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED` with exact-HEAD evidence, not a qualified numeric PASS. A measured sample alone is insufficient.

## 5. Dispositions and truthfully separate completion gates

Use the finite criterion groups in `docs/CLI_ONLY_E2E_CRITERIA.md` to track completed and remaining substeps with the inventory tool. A group is complete only when every corresponding original assertion has evidence; these groups do not replace the original scenario body. Freeze the per-run criterion plan from the installed public CLI catalog and selected host inventory (local information, no connectivity preflight). Record an actual unsupported feature separately from a claimed but missing user path. Do not label an unattempted or merely inconvenient test as unsupported.

Allowed outcomes: `NOT_RUN`, `IN_PROGRESS`, `PASS`, `FAIL`, `PARTIAL`, `FAIL_PRECONDITION`, `BLOCKED_ENVIRONMENT`, `BLOCKED_TOOLING`, `BLOCKED_PLATFORM_DENIAL`, `BLOCKED_MANAGEMENT_PATH`, `MEASURED_NOT_QUALIFIED`, `FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED`, `NOT_APPLICABLE`, `EXCLUDED_AI_MCP`; `P-019` may remain `NOT_RUN` when unselected. Entire-scenario NOT_APPLICABLE is restricted to the explicitly conditional P-020 when the actual infrastructure does not support controlled impairment, with evidence; missing access, a refused effect or unprepared setup is not N/A. Always distinguish `BLOCKED` vs `FAIL`, the product cause vs management/tool limitations, candidate qualification vs valid installed-version behavior, functional PASS vs unqualified numeric SLO.

- `EXECUTABLE_SCOPE_COMPLETE`: every safe runnable original CLI-only criterion has a supported result or a concrete, attributable dependency-specific blocking record. No missing substeps hiding behind a completed parent row.
- `CLI_FUNCTIONAL_E2E_PASS`: every required applicable functional assertion passes on the exact candidate, including actual mandatory load, integrity, recovery and measurements; absent numeric SLO remains explicitly unqualified. An observed FAIL is never waived.
- `ALL_APPLICABLE_CLI_E2E_PASS`: every required CLI-only criterion and its native/traffic/performance conditions is qualified PASS on the exact candidate, with no unresolved mandatory defect or blocker. Optional profiles are identified separately. Select P-019 explicitly at initialization with --extended-soak; unselected optional progress does not prevent required completion, but any observed functional failure remains visible and blocks a positive gate. Do not claim unselected optional qualification.
- Neither status implies `FULL_USER_E2E_PASS`, AI/MCP acceptance, a production deployment, a release, merge/tag or owner acceptance.
- A tool or platform failure should be attempted/recorded as a bounded concrete operation and **must not be inflated into a global blocker**. Close out run-owned resources via public paths and report which original IDs remain FAIL/PARTIAL/BLOCKED/NOT_RUN.

## 6. Non-AI/MCP scenario matrix: exact preserved original requirements

The following bodies are extracted from the current canonical Full User E2E. They retain original IDs, titles, assertions, negative/recovery/performance requirements and order, except explicit AI/MCP-only scenarios/substeps. Headings in the source remain authoritative; if the source changes, regenerate and review the diff rather than silently using a stale copy.

"""

OUTRO = """# 15. CLI-only provenance and report

Retain the 116-row original-ID inventory and machine-readable ledger from
tools/cli_only_e2e_inventory.py. A qualified PASS requires actual matching
installed Source HEAD, direct user action/traffic evidence and verified cleanup.
Report all 102 CLI-only outcomes and 14 EXCLUDED_AI_MCP outcomes with true
substep, platform, performance and safety dispositions. This does not confer
Full User E2E PASS, AI/MCP acceptance or v2.4.0 release authority.

Refer to docs/CLI_ONLY_E2E_BLOCKER_AUDIT.md for a per-contract assessment of
real prerequisites versus artificial test-start restrictions.
"""


def patch_section(sid: str, text: str) -> str:
    """Remove only the explicitly excluded AI/MCP substeps from mixed scenarios."""
    if sid == "O-001":
        text = text.replace("system certificate status, ", "")
    if sid == "U-003":
        text = text.replace("For each of Remote Access, Internet Access and AI Access", "For Remote Access and Internet Access")
        text = text.replace("Remote Access, Internet Access and AI Access", "Remote Access and Internet Access")
        text = text.replace("Remote Access, Internet Access, and AI Access", "Remote Access and Internet Access")
    elif sid == "A-001":
        text = text.replace(", and that an AI Access Rule whose destination is the group reaches exactly its current members", "")
    elif sid == "U-013":
        text = re.sub(r"(?m)^- AI Identity authentication vs AI Access authorization ambiguity;\n", "", text)
        text = text.replace("AI_TERM=", "PUBLIC_TERM=")
        text = text.replace(", and AI-generated guidance", "")
        text = text.replace("If ChatGPT must guess hidden syntax", "If an operator must guess hidden syntax")
        text = text.replace("and AI-assisted", "and direct-user")
        text = text.replace("AI-assisted", "direct CLI")
    elif sid == "A-004":
        text = text.replace("Internet Access and AI Access reset", "Internet Access reset")
    elif sid == "A-007":
        text = text.replace("Service Group, Permission Object/Group, AI Identity, and referenced Managed Host",
                            "Service Group, and referenced Managed Host")
    elif sid == "A-009":
        text = re.sub(r"(?m)^- AI identity metadata and authentication configuration status;\n", "", text)
    elif sid == "A-011":
        text = "\n".join(line for line in text.split("\n") if not re.match(
            r"^(?:system diagnostics mcp|system certificate (?:status|preflight|issue|renew|import).*)$", line.strip()
        ))
        text = re.sub(r",? MCP diagnostics are actionable,?", ",", text)
        text = re.sub(
            r"(?m)^Certificate issue/renew/import operations must be exercised[^\n]*\n", "", text
        )
        text = text.replace(", certificate lifecycle state is coherent", "")
    elif sid == "A-016":
        text = re.sub(r"^## A-016 — .*? — MANDATORY$",
                      "## A-016 — Direct CLI workflow and traceability audit — MANDATORY",
                      text, count=1, flags=re.M)
        text = text.replace("At the end of FULL_USER_E2E", "At the end of CLI_ONLY_E2E")
        text = text.replace("Every applicable runtime-discovered/reconciled public command and behavior-changing variant", "Each distinct applicable command and behavior-changing variant in the frozen current installed public CLI catalog (reconciled with section 14 and current CLI Reference)")
        text = re.sub(r"(?m)^-> RETAINED_AI_MCP_RESULT/EVIDENCE\|NOT_APPLICABLE_WITH_REASON\n", "", text)
        text = text.replace(
            "Record retained AI/MCP evidence for scenarios that exercise AI Identity, AI Access, OAuth, or Native MCP; use `NOT_APPLICABLE_WITH_REASON` for a Direct CLI scenario that does not exercise those capabilities. Do not require an external AI configuration adviser or mirror for ordinary CLI/Bundle work.",
            "Record Direct CLI execution inside a real use case for each applicable command and behavior-changing variant. This direct-only profile does not require external AI configuration adviser or mirror evidence."
        )
        text = re.sub(r"(?m)^- (?:AI Identity/AI Access|AI one-shot|cross-context (?:AI request|request through retained Native MCP/AI Access, where applicable)|Export -> AI -> Reapply);\n", "", text)
    elif sid == "S-024":
        text = text.replace(
            "Direct CLI recovery must use public CLI guidance grounded in user-visible output; actual AI/MCP behavior is exercised only where the scenario requires it.",
            "Direct CLI recovery must use public CLI guidance grounded in user-visible output.",
        )
    elif sid == "C-015":
        text = text.replace(
            ", and applicable retained AI/MCP product work in parallel with Direct lanes on isolated namespaced state",
            "",
        )
        text = text.replace("applicable retained AI/MCP, and isolated-load lanes", "isolated-load lanes")
        text = re.sub(r"(?m)^MIXED_PROTOCOL_LOAD \+ RETAINED_AI_MCP_OPERATION_ON_ISOLATED_STATE\n", "", text)
        text = text.replace("AI-assisted, and isolated-load lanes", "isolated-load lanes")
        text = text.replace("AI-assisted", "direct CLI")
    elif sid == "P-023":
        text = text.replace(" AI/MCP stress elements remain gated on the functional MCP prerequisite.", "")
        text = re.sub(r"(?m)^- concurrent AI/MCP requests including allowed and denied operations;\n", "", text)
        text = text.replace("Remote/Internet/AI Access policy reads", "Remote/Internet Access policy reads")
        text = re.sub(r"(?m)^MAX_STRESS_AI_MCP_CONCURRENCY=\n", "", text)
    elif sid == "P-024":
        text = text.replace("AI_ASSISTED_CONTROL_OPERATION_ON_ISOLATED_STATE", "DIRECT_CLI_CONTROL_OPERATION_ON_ISOLATED_STATE")
    if sid in MIXED:
        remaining = [(i + 1, line.strip()[:145]) for i,line in enumerate(text.splitlines())
                     if BLOCKED_TERMS.search(line)]
        if remaining:
            raise AssertionError(f"{sid} still has AI/MCP-only wording: {remaining}")
    return text


# Preserve all original 13/14 platform, topology, direct CLI commands, and
# corresponding criteria; omit only commands solely dedicated to AI/MCP.
AI_ONLY_CLI_COMMAND = re.compile(
    r"^(?:show|set|unset) (?:ai-|permission-|mcp-server\b)"
    r"|^test ai-access\b|^system diagnostics mcp$"
    r"|^system certificate (?:status|preflight|issue|renew|import)\b"
    r"|^supported AI/MCP client when applicable$", re.I
)

def platform_and_command_matrix(source: str) -> str:
    a = source.index("# 13. Platform matrix")
    b = source.index("# 15. Conditional ChatGPT Plugin / MCP relay integration lane")
    lines = [line for line in source[a:b].splitlines()
             if not AI_ONLY_CLI_COMMAND.match(line.strip())]
    result = "\n".join(lines).replace("FULL_USER_E2E", "CLI_ONLY_E2E")
    result = result.replace("test every platform currently claimed by the candidate at its actual qualification level.", "record every claimed platform at its actual qualification level. Test all currently assigned, suitable native hosts; missing claimed platforms remain explicit platform-qualification gaps, not a reason to stop other available-host scenarios. A configured required host that fails an actual scenario action remains BLOCKED, not N/A. Do not invent additional host-count tiers.")
    if re.search(r"(?mi)^(?:show|set|unset|test) (?:ai-|mcp-server\b|permission-)", result):
        raise AssertionError("AI/MCP command leaked into direct CLI inventory")
    return result.rstrip() + "\n\n"

def original_shared_execution_contract(source: str) -> str:
    """Retain referenced original repetition, deliberate-mistake and stop rules."""
    a = source.index("### 1.3.2 Mandatory repetition and sequence-permutation contract")
    b = source.index("### Dimension A — Direct CLI role operation")
    rep = source[a:b]
    rep = rep.replace("FULL_USER_E2E", "CLI_ONLY_E2E")
    rep = rep.replace(
        "AI_HIGH_RISK_WORKFLOW_MIRROR=AT_LEAST_2_EQUIVALENT_STARTING_STATES_WHERE_APPLICABLE\n", ""
    )
    rep = rep.replace("Direct/AI execution", "Direct CLI execution")
    rep = rep.replace(
        "They may use only the installed product's public UX plus AI assistance grounded in the same user-visible information.",
        "They may use only the installed product's public UX; this direct-only profile does not include an AI Adviser."
    )
    rep = rep.replace("AI_INPUT_DEFAULT=NATURAL_LANGUAGE_GOAL_PLUS_USER_VISIBLE_CLI_OUTPUT_ONLY\n", "")
    rep = rep.replace("wrong AI permission, ", "")
    rep = rep.replace("and/or AI assistance using only user-visible output", "using only user-visible output")
    rep = rep.replace("RECOVERY_USING_ONLY_CLI_OR_AI=100%", "RECOVERY_USING_ONLY_CLI=100%")
    rep += "\n\nFor CLI-only, freeze the finite high-risk workflow families and deliberate mistake classes in the criterion catalog; expand only for an actual new public behavior discovered during the run, record applicability with evidence, and share overlapping same-run receipts across IDs. A missing receipt is pending, not automatically a product failure. Preserve the minimum repetition counts for each applicable family.\n"
    a = source.index("### 1.4.1 Scenario prerequisites, evidence reuse, and bounded stop rules")
    b = source.index("## 1.5 Parallel execution scheduler")
    pre = source[a:b].replace("functional MCP/auth, ", "")
    pre = pre.replace("FULL_USER_E2E_SCOPE=PRODUCT_FUNCTIONAL_PERFORMANCE_OPERATIONAL",
                      "CLI_ONLY_E2E_SCOPE=PRODUCT_FUNCTIONAL_PERFORMANCE_OPERATIONAL_NO_AI_MCP")
    return "### Preserved original shared execution criteria\n\n" + rep.strip() + "\n\n" + pre.strip() + "\n\n"

def render() -> str:
    source = SOURCE.read_text(encoding="utf-8")
    a = source.index("# 7. User scenarios")
    b = source.index("# 13. Platform matrix")
    core = source[a:b]
    matches = list(ID_PATTERN.finditer(core))
    if len(matches) != 107:
        raise AssertionError(f"expected 107 original U/O/A/S/C/P scenario IDs, got {len(matches)}")
    blocks = [core[:matches[0].start()]]
    kept = []
    for i, match in enumerate(matches):
        sid = match.group(1)
        block = core[match.start():matches[i+1].start() if i+1 < len(matches) else len(core)]
        if sid in EXCLUDED:
            # Retain any next major group heading at the tail of an excluded block.
            assert not re.search(r"(?m)^# (?:8|9|10|11|12)\. ", block), sid
            continue
        kept.append(sid)
        blocks.append(patch_section(sid, block))
    if len(kept) != 102 or len(set(kept)) != 102:
        raise AssertionError(f"expected 102 CLI-only scenarios, got {len(kept)}")
    if not MIXED.issubset(kept):
        raise AssertionError("mixed scenario omitted")
    intro = INTRO.replace("<MIXED_IDS>", ", ".join(sorted(MIXED)))
    all_content = intro + original_shared_execution_contract(source) + "\n".join(blocks) + "\n" + platform_and_command_matrix(source) + OUTRO
    signature = hashlib.sha256(source.encode()).hexdigest()
    all_content = all_content.replace(
        "> **Generation:** ", f"> **Canonical Full User E2E SHA256:** `{signature}`\n> **Generation:** ", 1
    )
    detected = ID_PATTERN.findall(all_content)
    if len(detected) != 102:
        raise AssertionError("rendered count mismatch")
    return all_content.rstrip() + "\n"

def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    p.add_argument("--check", action="store_true")
    args = p.parse_args()
    expected = render()
    if args.write:
        OUTPUT.write_text(expected, encoding="utf-8")
        print(f"wrote {OUTPUT} ({len(expected.splitlines())} lines)")
    elif args.check:
        actual = OUTPUT.read_text(encoding="utf-8")
        if actual != expected:
            raise SystemExit("CLI_ONLY_E2E_SCENARIOS.md is stale or manually divergent; run --write and inspect diff")
        print("CLI_ONLY_CONTRACT_PARITY=PASS; ORIGINAL_IDS=116; CLI_IDS=102; EXCLUDED_AI_MCP=14")
    else:
        p.error("select --write or --check")

if __name__ == "__main__":
    main()
