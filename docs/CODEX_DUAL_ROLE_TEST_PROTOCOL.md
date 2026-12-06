# Direct + retained AI/MCP User Test Protocol (runtime-neutral; historical filename retained)

**Status:** Supplemental to the canonical 15 FCS and 116 Full User E2E scenarios. This document does not create an extra test-start gate.

## Keep real user evidence distinct where the scenario requires it

An auditor knows the canonical coverage inventory; the **acting users must not** receive the source, internal test oracle, another actor's results or private credentials. For **FULL_USER_E2E/FCS_FULL**, use separate genuine user contexts only where the selected scenario exercises retained AI Identity, AI Access, OAuth, Native MCP, or client behavior:

- **DIRECT_USER:** operates the real public `drlink` CLI.
- **AI/MCP_USER:** exercises the actual supported AI/MCP product surface with the same authorized goal and equivalent isolated starting state.

Each actor may continue its **own existing working native session** for later scenario turns; a different role must never inherit that context. Record the applicable scenario ID, exact candidate, actual user-visible actions and observed product effects. Do not reuse another scenario's result as evidence. For a scenario specifically evaluating a first-time user, create a new clean context for that scenario.

## Execute real tests and retain only meaningful evidence

- Freeze the `RUN_ID`, exact tested/installed Source HEAD, scenario ID, role, neutral goal and equivalent baseline **when that scenario begins**. Use distinct namespaced state or legitimate restoration; Direct changes cannot satisfy AI outcomes.
- Users use normal public CLI/menu/help/Tab/wizards and, in Full User E2E, real authorized application traffic. A shell script may collect measurements/receipts, but **is not the acting user**.
- Full E2E may perform authorized state-changing lifecycle work on the already approved disposable hosts. CLI FCS remains NON-DESTRUCTIVE. `LAB_GO`, historical `phase-state.json`, full seven-host readiness, completion of FCS, repeated approval matrices and old preflight reports **never veto independent runnable scenarios**.
- Continue each existing working native session under normal platform review; start a new independent role context only when required by the selected test contract. Do not prescribe a new batch launcher or force all user tests into read-only mode. Platform/tool refusals apply unchanged to the **specific** denied effect. Do not reroute a denial.
- Keep the canonical scenario and FCS ledgers, with actual evidence for applicable retained AI/MCP behavior. Ordinary CLI/Bundle scenarios have Direct evidence without an adviser or mirror. The canonical exhaustive-gate verifier checks the per-row required status and evidence fields; a structurally valid ledger never substitutes for actual user testing.

## Immediate evidence checkpoint, no extra approval workflow

When an actor completes one real scenario, **write its scenario-results.tsv disposition promptly** with observed outcomes and evidence paths. Missing required retained AI/MCP evidence makes that scenario incomplete, not PASS. Maintain the existing private ledgers and authentic evidence—no extra files/forms per scenario—and **never use a checkpoint as final release PASS**. The auditor freezes and verifies the same evidence only once after all safe runnable work is exhausted.

## What never changes

This role-separation protocol does not apply to `CLI_ONLY_E2E` (102 retained direct-user parent IDs) or `FCS_CLI_ONLY` (13 Direct-only FCS), and it does not apply to Full User E2E O-013/O-014, which are direct CLI/Bundle scenarios. Do not create an external adviser or collect mirrored-run receipts for ordinary CLI/Bundle workflows. Retain separate real AI/MCP user evidence only for full E2E/FCS criteria that exercise actual AI Identity, AI Access, MCP, OAuth, or client behavior; MCP remains in the product.

Do not leak credentials, use oracle/source answers in acting-user contexts, fake a result, impersonate an actor with replay scripts or bypass platform denials. A genuinely **current** denied operation (including B014 if renewed on the same tool/target) blocks only that criterion; other real tests continue. Actual real traffic, negatives/recovery, platform qualification, 3,600-second soak and **two complete same-HEAD Full User E2E PASS** release gates remain required. Release stays HOLD until independently supported; no merge, tag, release or production deployment without separate owner authorization.
