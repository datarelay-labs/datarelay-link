# Data Relay Link 3.0 — Effective Access Analysis

**Owner decision: 2027-01-03. Planned, not implemented or qualified by this document.**
Refines the existing DRL3-4 Effective Access Graph / Decision Trace / Blast Radius
capabilities; it is not a new platform or an additional 2.4 release requirement.
Start implementation only after the 2.4 release work is complete and the 3.0 scoped
Core authorization foundation is available. Keep the existing broader DRL3-4
scope and its gates; begin with the AI Access slice described below.

## Customer outcome

An authorized operator can answer four questions without manually combining rules:
- What can this AI Identity access?
- Who can access this Managed Host (including separately authorized This Server)?
- Why did a particular request fail?
- What would actually change if a rule were added, changed or revoked?

Call the feature **Effective Access** (analysis), **Access Explain** (reason),
**Access Impact** (change preview), and **Access Graph** (later Web visualization).
Do not market this as ontology/semantic inference, network discovery or proof of
every possible action an AI can perform. Groups and permission presets remain
complementary ways to simplify policy input.

## Reuse before adding code

The 2.4 UAT baseline b213733b already has identity and host access views, policy
test/explain, AI activity records and mutation-impact calculations. Recheck the
actual 3.0 baseline first: implementation may already cover some of this work.
Reuse existing `drlink show ai-identity`, Managed Host detail, `test ai-access`,
`show ai-access-log`, and canonical Change Plan/Review. Extend the existing
show/test/system grammar only where a verified gap requires it; do not add
parallel top-level reach/who/why/impact verbs. CLI tree/list and JSON first;
optional Web renders the same Core result afterward. No new MCP tools or
management authorization surfaces are authorized by this decision.

## Contract

- One authoritative SQLite policy store and actual Core evaluator, not a copy
  of policy semantics in a graph engine. Preserve the existing rule storage
  format for this increment. If a genuine gap requires a schema change, review
  it explicitly; limited existing audit-schema additions are permitted as below.
- Scope and filter every query, path, count, audit record and preview through the
  workspace/role/resource authorization contract. Foreign resource existence
  must not be revealed through a graph, counts or errors. Read-only is not
  unrestricted.
- Clearly distinguish **Configured** (rule), **Effective** (current policy,
  authenticated identity/binding, expiry, groups, approved OS account and
  path/permission conditions), **Ready** (current Agent/admission/runtime
  readiness), and **Observed** (actual recorded execution). Show evaluation
  time, policy revision and evidence freshness. Unknown/stale or unobserved
  information is explicit; no false effective ALLOW or fabricated completeness.
  Policy ALLOW is not proof of successful OS execution.
- Use one complete eligible execution grant; never union account/path/permission
  conditions from distinct rules into a synthetic grant. Show overlapping
  eligible rules and the actual selected grant when supported. Distinguish
  present group membership from conditional future membership.
- Shell commands run with the approved OS account's permissions (including
  sudo if present); direct file API path limits are not a shell sandbox.
  Do not infer all indirect network destinations or OS actions. Remote Access
  IP/CIDR sources and Internet Access host/networks are not AI identities.
- Query-only operations do not test by connecting to the target, mutate
  configuration, create Jobs, or expand actual access. Bounded, lazy derived
  queries, grouping/pagination, revision/time-aware state; never precompute an
  unbounded cross-product. Include limits and truncation/unknown indicators.

### Access Explain

For real requests, use the decision evidence recorded at the time, not today's
policy replay masquerading as historical truth. Verify existing audit fields
and add only missing stable request ID/correlation, decision stage and reason
code, decision time, policy revision and relevant rule ID/version (or no match)
to the existing audit path. Include early-denial paths; do not imply unavailable
historical evidence is known. Separate authentication, identity, mode/global
block, missing/expired grants, group/account/path mismatch, unsupported platform,
admission/runtime readiness and uncertain upstream state as applicable. Preserve
the existing redaction, retention and bounded query contract; no tokens, passwords
or extra raw command payloads. Show a safe, useful next step. Only a true missing
grant should lead to a minimally scoped rule suggestion, never automatic rule
creation or widening. Human approval through existing Change Plan is required.

### Access Impact

Evaluate the same canonical evaluator, inputs, snapshot and point in time before
and after the proposed Change Plan; no authoritative mutation during preview.
Identify added/removed/unchanged modeled effective access (including alternate
grants and overlapping groups), affected identities/hosts/accounts/permissions,
unknown or bounded results. Distinguish future admission from an existing
session, lease or Job; show exact/aggregate/unknown evidence and actual supported
revocation semantics. Never imply an active connection is terminated solely
because a rule is removed. Reuse existing security impact/Change Plan mechanisms;
apply remains separately authorized, confirmed and revision checked.

## First two weeks of DRL3-4 AI Access work

| Days | Work |
|---|---|
| 1–2 | Map existing 3.0 Core/CLI/trace/graph/preview/audit code to all four questions; identify real gaps and scope permissions. |
| 3–4 | Strengthen identity/host read-only CLI and JSON; distinguish configured/effective/ready/observed and uncertainty. |
| 5 | Differential tests: overlapping rules, dynamic groups, expiry boundaries, OS account/path constraints, server:self, stale and foreign scope. |
| 6–7 | Actual decision evidence and request-ID-based explanation, including early denial, historical revision and safe next steps. |
| 8–9 | Canonical snapshot before/after impact, alternatives, add/revoke/change, active-job/session limitations; prove no preview mutation. |
| 10 | Real CLI usability, JSON parity, performance and security regression; record PASS/FAIL/NOT_RUN on exact candidate. |

This is an initial implementation plan, not a release-date promise. Web graph
rendering and existing broader policy-plane projections follow the existing
DRL3-4 roadmap after shared Core semantics are proven. No Graph DB, external
policy language migration, ontology engine, generic graph discovery, or
automatic grant action in this increment.

## Acceptance (V30-AEA01–06)

All checks are NOT_RUN until executed on the exact 3.0 candidate. A baseline
source review is not implementation evidence.

| ID | Requirement |
|---|---|
| AEA01 | Identity and reciprocal Host query match canonical decisions and authorized scope; no disclosure or false ALLOW, including overlap, group/expiry/account/path and server:self. |
| AEA02 | At least ten real denied requests across distinct stages explained from recorded evidence with correct request/revision/rule/reason; old unavailable evidence marked unknown, no unsafe rule suggestion. |
| AEA03 | Add/change/revoke preview diff matches actual new-request decisions in isolated approved test state, including redundant alternative grants and active-session/job limits; preview creates no mutation. |
| AEA04 | Authorized CLI text/JSON and existing Web/preview projections agree, with scope, revision, timestamp, limits and freshness; Core/CLI operate without Web, no extra MCP exposure. |
| AEA05 | Measure p95 <= 1s on 100 rules on documented reference test setup; also measure >=1000 rules and varied group sizes within the existing 100-Host boundary. Report bounds and truncation; no performance claim for larger fleets. |
| AEA06 | Five novice operators answer the four questions without manual rule combination, distinguish effective vs ready/observed and understand impact limits; record task success/time and actual obstacles instead of an assumed customer benefit. |

See [Roadmap](DATA_RELAY_ROADMAP.md), [Web Management](WEB_MANAGEMENT.md),
[Management Surface Contract](MANAGEMENT_SURFACE_CONTRACT.md) and
[Acceptance Plan](V30_ACCEPTANCE_PLAN.md).
