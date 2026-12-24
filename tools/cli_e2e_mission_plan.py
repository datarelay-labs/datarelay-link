#!/usr/bin/env python3
"""Integrated user missions: static expansion and read-only remaining-work projection.

No host contact. This controller view never records PASS or substitutes for original
scenario leases, independent persona work, or canonical qualification. Generated
forms are auditor reconciliation seeds, not commands for literal execution.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import analyze_cli_e2e_time_optimization as optimization
import cli_only_e2e_inventory as cli
import cli_e2e_companion as companion
import e2e_execution_plan as execution
import e2e_scenario_lifecycle as life

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs/CLI_E2E_INTEGRATED_MISSION_MATRIX.md"
JSON_OUTPUT = ROOT / "docs/cli-e2e-integrated-missions.json"

# Scenario owner is the primary mission step. Other steps can supply exact
# assertion receipts, not merely a scenario label. Original locks still govern.
# Each row: step, owners, concrete user mission, observable oracle, repeat/condition.
STEPS = [
 ("J0.01","O-001","First-use discovery on installed Server and every distinct Agent role. Start menu, shell/REPL, help, Tab, status/version and role-aware navigation.","Actual transcript, correct routes and role/version, no mutations.","Idle and loaded contexts; independent first-use persona."),
 ("J0.02","O-012 S-006","Wrong role, wrong shell, unknown word and missing/extra argument; verify correction via public help.","Exit/diagnostic and unchanged authoritative revision, no unintended object.","Every applicable Server/Agent role; capture actual form-specific refusals."),
 ("J0.03","O-008","Run status/diagnostics/audit/support bundle; observe target service and provenance, redact any credentials.","Real package/hash, original commands and output, correct target/health; secret-free logs.","Idle and under-load read evidence, not new resets."),
 ("J0.04","U-013 A-016","Maintain live transcript/command coverage from all missions; reconcile omissions and last-rule semantics at close.","Every relevant output, user correction, independent CLI/AI mapping where required.","Do not replay all earlier steps. Execute missing actual forms only."),
 ("J1.01","U-009","Set and clear authorized public address/hostname; inspect actual generated entry on supported platforms; authenticated first fetch and fallback.","Real DNS/TLS and launcher bytes, no wrong host/insecure fallback, preserved identity and resulting service traffic.","Legitimate public/private and invalid cert/script/reuse variants; coordinate J4 DNS."),
 ("J1.02","O-002 S-023","Issue tickets and perform fresh automatic enrollment on native Agent; separate target truly down until started; inspect initial health.","Trusted identity, unique claim, first verified traffic, false-HEALTHY rejected; no leftover unused ticket.","Two fresh + one invalid/reuse/expiry, every applicable platform; customer proxy and RDP options."),
 ("J1.03","O-003 A-012","Manual then bulk enrollment, capacity/TTL/concurrent redemption/revoke and retry across owned hosts.","Unique identities, capacity boundary, expiry and raw secret protection; live traffic after retry.","Preserve real ticket cap; never create extra infrastructure."),
 ("J1.04","C-001 C-002","Bring entire assigned estate online and parallel-enroll actual hosts; intentional same-ticket race.","Per-host overlap timestamps, healthy actual connections and unique ticket accounting.","All available physical/native hosts; repeated enrollment minimum intact."),
 ("J2.01","U-001","Publish SSH and connect from actual client, SCP and SFTP upload/download, then apply allow/deny and recover.","Receiver SHA/hash and remote identity, allowed login and denied target not reached, stable endpoint.","3 lifecycle cycles; policy proof compatible with J3 only if same state."),
 ("J2.02","U-002 U-004 U-005","Publish HTTP/S, Custom TCP, Fixed TCP and separate LAN target. Bidirectional byte verification, wrong target/pool and supported close.","Endpoint, independent traffic/hash, true target health, stable allocation, separate normal/fixed pools.","Linux/Windows/macOS as required; FQDN subcase J4; three cycles."),
 ("J2.03","A-002 A-003 A-007","Create network/service objects and groups incl IP/CIDR/FQDN/TCP/UDP/Fixed TCP. Edit membership, references, delete in correct order.","State and references, invalid/duplicate refusal without mutation, actual traffic, cleanup.","3 meaningful lifecycle variants; preserve negative UDP publication restriction."),
 ("J2.04","O-004","Create/edit/disable/enable/delete both Agent-owned and Server-managed services; conflict or foreign Agent, actual listener outage.","PENDING/APPLIED/FAILED truth, no false HEALTHY, stable owner/port and traffic, no leaked state.","3 cycles, wrong selector, target down/up, failure rollback."),
 ("J2.05","U-010 O-013 O-015","Act as new user in wizard, REPL and one-shot; same intent through different surfaces. Partial edit, invalid nested choice, Back/Cancel/EOF.","Final state parity, explicit/default confirmations, JSON/exit code, no partial draft writes; omitted fields retained.","3 meaningful executions where changed; independent discovery, not scripted answer memorization."),
 ("J2.06","O-007 O-014 A-010 S-018","Export/test/diff/apply Agent and Server Bundles file/stdin; repeat identical desired state and independently change B; invalid final resource.","Atomicity, idempotency, context separation, export readback, policy and actual traffic.","3 apply variants, absent vs empty fields, wrong context and stale revision."),
 ("J2.07","A-013 S-013 S-020","Exercise normal and Fixed TCP capacity separately, max/max+1/free/reuse and exposed limits. Record exact capacity and all allocations.","No duplicate endpoint, negative refused before mutation, same released slot reused and actual traffic.","Repeated/race proof per contract; ticket boundary J1.03; no broad production load."),
 ("J2.08","S-002 S-014","Attempt malformed/incomplete one-shot and Bundle, reserved and case collision, selector and reference errors.","No new resource/revision/traffic side effect; corrected retry, truthful error.","Every public invalid grammar category; repeat meaningful state variants."),
 ("J2.09","C-003 C-010","Parallel independent normal/fixed publication and independent Bundle apply, including invalid Bundle on one lane.","Overlap, unique allocations, valid lane survives invalid lane, real traffic and cleanup.","Three intentional race rounds, no unrelated writer."),
 ("J3.01","U-003 A-004 S-001","Remote Access policy no-rule/BLACKLIST/WHITELIST/disabled, allow and deny from real clients, expiry/extend/reset and admitted session.","Denied destination not reached, unrelated path works, no unexpected policy bypass or stale rule.","3 variants. S-001 Internet part only from J3.02; repeat under load J7.05."),
 ("J3.02","U-006 U-012 A-005 C-005","Internet Access protected-source allow/deny curl/wget/git/API/package workflows, NAT match/mismatch, proxy CONNECT no-auth/auth and supported mode.","Controlled receiver/egress proof, direct upstream actually blocked where required, expiry fails closed, baseline restored.","Three lifecycle variants; apt/rpm and actual native platform cells; proxy only assigned role."),
 ("J3.03","A-001 DA-05","Managed Host groups A/B and identity/permission for dynamic membership: add/remove/rename/recreate and overlap.","Current group members get intended access; removed/wrong group denied, same-name recreation does not inherit grant.","3 group operations; actual AI call only in M; CLI test decision never substitutes."),
 ("J3.04","DA-01 DA-02 DA-03 DA-04","Configure MCP/TLS, Identity/OAuth approval/permissions, create real rule scopes and negative invalid path/role/expiry; no unauthorized broad grant.","CLI readback, pending/verified/disabled/revoked status, no approval resurrection; exact local account and permission settings.","Human consent only when specified; actual external operation in M. Disabled/revoked/unverified approval must not enable, rotate revoked only, disabled config remains disabled (90aec3db)."),
 ("J3.05","DA-08 DA-10","Inspect AI audit/job limits, rule disable/expiry/delete and retirement/purge of owned identities; test refusal.","Rule/credential lifecycle truth, no residual authority; actual AI access/revocation proof separately M.","Repeat as specified; clean only owned test identities."),
 ("J4.01","A-018","Set/unset Server hostname/install settings and publication-domain/web publishing; actual propagation and fallback.","Public CLI state and generated launchers, expected DNS binding and restored baseline.","3 setting variants, global change alone."),
 ("J4.02","S-017","In scoped test zone publish automatic sanitized host-service labels and numeric collisions, manual name/FQDN, return automatic; DNS/TLS wrong/absent, valid wildcard/exact/revoked, port→FQDN start/cancel/finish.","Actual external DNS/TLS connection, cert SAN/chain precedence and existing traffic, only original port released; no stale owner takeover.","All distinct DNS/TLS/publishing subcases. Real Cloudflare token only least-scope; issue/renew/remove TXT and preserve other records. U-002.04 and A-018.04/.05 linked."),
 ("J5.01","U-008 O-006 S-008","Agent pause/resume/restart and target listener down/up with live unrelated traffic; test local autostart and allowed path after policy changes.","Authoritative health vs actual traffic, endpoint/identity retained, timestamp first good connection.","3 restart cycles where safe, target health-check enabled/disabled separately."),
 ("J5.02","O-005 S-007 C-009","Server outage with all Agents; offline local create/edit/delete then supported restart and synchronization.","Endpoint/identity and authoritative reconciliation, stale deleted object absent, actual traffic after recovery.","2 injected outage/recover, 3 reconnect where safe; global Server exclusive."),
 ("J5.03","S-011 S-012","Stale catalog and offline Remote Service deletion: reconnect and verify deferred release/re-resolve.","No stale traffic route or reservation, correct final registry, real recovered traffic.","Independent negative and recovery cases."),
 ("J5.04","S-015 S-022","Controlled interruption of own Agent/target path during long-lived SSH/HTTP/S/TCP, normal/abrupt/idle/half-close where supported.","Per-protocol data integrity, close/FD recovery, first correct user traffic and no unrelated interruption.","Two injected/recovered faults; supported half-close only; no management-route mutation."),
 ("J5.05","C-004 C-008","All-host simultaneous application traffic and parallel Agent restart storm; keep Agent A long HTTPS/WebSocket/download while B changes.","Overlap, per-host real integrity, unchanged A endpoint/stream and B recovery, per-host timing.","All available physical hosts, three rounds as applicable; P-017 can use timing only if full oracle."),
 ("J5.06","C-011 C-014 C-015","Intentional same-name/object/ticket/last-slot conflicts and mixed lifecycle/mistake storm with role rotation.","Per-lane timestamps, real outcomes, no duplicate/overwrite/leak, untouched lanes recover.","Three distinct rounds, deliberate contention only."),
 ("J6.01","A-015","Actual fresh install on explicitly disposable Server, uninstall/preserve/purge/reinstall, enterprise single443 enrollment SSH/HTTPS then return Direct.","Correct initialization, scoped purge, preserved or recreated state per explicit mode, actual restored traffic.","Initial fresh stage early when available; destructive removal last within owned path, no blanket reset."),
 ("J6.02","O-009 A-019 C-013","Nonempty prior stable fixture, real public product update and distinct engine version; parallel native Agent upgrades and reboot.","Before/after identity/trust/reservation/config/backup/approval, real Remote and Internet traffic.","Real supported baseline on all applicable platforms; 2.4 only, migration exception scoped/expiry/revoke; explicit preserved vs withdrawn."),
 ("J6.03","A-020 S-009 S-021","Inject unavailable/corrupt artifact, activation/restart and invoking TTY interruption in owned update; check-rollback, explicit rollback, retry.","Old state usable, no orphan lock/stale socket, truthful status, endpoint/ACL/AI behavior after rollback, supported retry.","Two distinct fault/recover cycles and all specified negative classes; never hand-edit production state."),
 ("J6.04","A-009 S-010 DA-09","Plain/encrypted backup and valid/invalid/corrupt/truncated/newer-state restore; authority withdrawal/recovery and fresh traffic.","PKI/identity/objects/ports and state correctness, unsafe restore rejected; approvals disabled and revoked through restore/rollback.","After restore new credential via rotate, OAuth reconnect/reapprove, rule enable explicitly and local host approval again; no implicit resurrection (90aec3db). Loaded restore separately J7.07."),
 ("J6.05","A-008 A-014 A-017","Revisions/diff/audit/rollback, same/stale/independent writers and direct-vs-Bundle/rollback races.","Revision atomicity, correct winner and no silent overwrite, authoritative traffic and audit.","3 mutation and 3 contention rounds, global rollback exclusive."),
 ("J6.06","O-010 O-011 A-011 C-012","Local execution/system status/diagnostics, authorized reboot/autostart, uninstall/reinstall and parallel native reboot.","Native actual service start, stable or re-enrolled identity per intended mode, real traffic and cleanup.","Every required native platform; 3 restart/reconnect where safe, no hypervisor changes."),
 ("J6.07","DA-06 DA-07","Local execution approval/withdraw/expiry and explicit existing-host migration exception before/after upgrade, regular/root execution account transitions.","Local status/readback, rules cannot create local privilege, no implicit approval/restore; actual UID or OS account through M only.","Required before candidate migration where applicable, all supported platforms; direct versus AI evidence distinct."),
 ("J7.01","P-001","Measure same-environment direct target baseline without Link where possible.","Per-direction throughput, CPS, p50/95/99, resource/error and integrity proof.","60s warmup, 300s distinct steady case, >=3 point samples; no fabricated baseline."),
 ("J7.02","P-002 P-003 P-004 P-007","Separate upload/download/full duplex, direct/relay/fixed/HTTPS connect/request latency workload.","Goodput, receiver hashes, independent direction metrics, p50/95/99 and resource time series.","Each required homogeneous case and profile window distinct; preserve three samples and current 3x300 default until approved clarification."),
 ("J7.03","P-005 P-006 P-021","CPS ramp/active tiers/saturation boundary and bounded authorized fixture-only single-port pressure.","Attempt/success/error, isolation, denied path not reached, recovery/CPU/RSS/FD, no corruption.","Each required tier distinct, no external/unowned load; controlled profile and explicit recovery."),
 ("J7.04","P-008 P-009 P-010 P-015 P-016","Mixed services, physical 1/2/N host topology, all-host throughput fairness, outbound and simultaneous CPS/policy load.","Per-host metrics and fairness, separate logical vs physical scale, receiver integrity, allow/deny and recovery.","N=every suitable reachable assigned host. Required different workloads cannot share incompatible samples."),
 ("J7.05","C-007 P-018 P-022 P-024","Maintain representative safe load while independent actual CLI show/diagnostics/audit, service CRUD, ACL, egress, Bundle, backup and Agent changes; wrong input and continued FQDN/port traffic.","Each collision row distinct event, actual command latency, traffic/receiver integrity, before/after state and resource return.","Overlap compatible windows only; all collision rows 100%; actual AI under-load separately M; no quiet-only inference."),
 ("J7.06","P-012 P-017 P-020","Measure churn, Agent/Server/target flap, capacity recovery timing and controlled impairment if supported.","Timestamp each failure/recovery/first successful connection, throughput/error and endpoint health semantics.","Use existing J5/J2 proof only if its timing/load/metrics exactly satisfy this criterion; otherwise run missing windows."),
 ("J7.07","P-014","Actual supported backup/restart/recovery and restore under active workload.","Backup valid, state and intended policy/traffic restored, no data corruption, return resources.","Disposable exclusive Server/R only if assigned; not the clean soak interval."),
 ("J7.08","P-023","Maximum practical all-host mixed real operations and progressive controlled stress.","Per-lane topology/limit attribution, independent resources, data/authorization correctness, recovery and control responsiveness.","Do not repeat full saturation if known functional precondition prevents PASS; no synthetic host claims."),
 ("J7.09","P-013","Run representative uninterrupted mixed load after healthy baseline; time-series and post-load recovery.","3600 seconds real sustained workload, no unexplained crash/endpoint change/integrity error, bounded resources.","1 hour mandatory for every full pass; interrupted soak starts over. No incompatible destructive work during this interval."),
 ("J8.01","S-024 S-025","Reconcile all wrong usage, lifecycle repeat, stale/cancel/retry, concurrency, credentials and failure permutations from J0–J7.","Coverage by criterion, actual repeat index/context and negative observed effects; only execute missing assertions.","Never treat review as a substitute for absent live proof; all required repeats intact."),
 ("M.01","U-007 U-011 A-006","Actual supported client connects/OAuth consent, exact identity/permissions, read/write/exec/file allowed and denied, local account and revocation checks.","Actual real client + installed Server/Agent and independent receiver/UID proof; direct decisions not enough.","All supported real clients per canonical scope; DP/production not target; separate AI persona evidence."),
 ("M.02","C-006 P-011","Concurrent actual MCP identities and qualified workload with allowed/denied operations.","Per-identity isolation, data integrity, auth/audit and p95<=550ms where approved.","Requires functional MCP prerequisite; retain all repeat/measurements; do not replace with CLI timings."),
 ("M.03","X-001 X-002 X-003 X-004 X-005 X-007 X-008 X-009 X-010","Actual conditional Plugin identity/package, OAuth and relay/pass-through, policy, concurrency/state, backup/restore and real user.","Exact Core/Plugin SHA, distinct consent and real allowed/denied effects; no mock replacement.","Conditional only per canonical product scope; never use CLI proof for plugin."),
 ("OPT.01","P-019","Explicitly selected extended 8h or 24h endurance.","Continuous time-series, traffic integrity and post-load recovery.","Optional until selected; does not replace mandatory 3600-second soak."),
]

# Criteria that need proofs in multiple missions. This is a required
# cross-reference, not automatic PASS sharing, and does not change owner.
CROSS = {
 "U-002.04":["J4.02"],"U-009.01":["J4.01"],"U-009.03":["J1.02"],
 "U-009.05":["J1.02","J4.02"],"U-013.03":["J0.02","J2.08","J8.01"],
 "U-013.05":["J0.01","J0.02","J2.05","J8.01"],"A-016.03":["J3.01","J3.02","M.01"],
 "S-001.02":["J3.02"],"S-020.01":["J1.03"],"S-020.03":["J5.06"],
 "A-018.04":["J4.02"],"A-018.05":["J4.02"],"A-019.04":["J6.07"],
 "A-009.06":["J6.07","M.01"],"A-011.04":["J6.07"],"C-004.03":["J4.02","J7.05"],
 "P-017.01":["J5.01","J5.02","J5.05"],"P-017.02":["J5.01","J5.04"],
 "P-017.03":["J2.07","J5.03"],"P-012.01":["J5.05"],"P-012.03":["J5.02"],
 "P-014.01":["J6.04"],"P-014.03":["J6.04"],"P-018.01":["J0.01","J0.03"],
 "P-024.01":["J0.03","J7.04"],"P-024.02":["J2.04","J3.01"],
 "P-024.03":["J3.02","J2.06","J6.04"],"P-024.04":["J5.01"],
 "P-024.05":["J2.07","J5.04"],"P-024.06":["J7.06"],
 "P-024.07":["J2.08","J8.01"],"P-024.09":["J4.02","J5.05","J6.02"],
 "S-024.01":["J0.01","J0.02"],"S-024.02":["J2.03","J2.08"],
 "S-024.03":["J2.06","J2.08"],"S-024.04":["J2.05","J6.05"],
 "S-024.05":["J1.01","J1.02","J4.02"],"S-024.06":["J5.04","J5.06"],
 "S-024.07":["J2.08","J5.06"],"S-024.08":["J2.05","J3.04"],
 "S-025.01":["J0.01","J7.05"],"S-025.02":["J2.03","J2.04","J3.01","J3.02"],
 "S-025.03":["J1.02","J1.03"],"S-025.04":["J2.06","J6.04","J6.05"],
 "S-025.05":["J5.01","J6.02","J6.03","J6.06"],
 "S-025.06":["J2.07","J5.06","J6.03"],"S-025.07":["J3.04","J4.02"],
}

# Operational dependency hints are *not* new global blockers; verify
# per-action actual prerequisite state. Independent steps may execute earlier.
HINTS = {
 "J1.02":["J1.01"],"J1.04":["J1.02"],"J2.02":["J1.02"],
 "J2.07":["J2.03"],"J3.01":["J2.01"],"J3.02":["J2.03"],
 "J3.03":["J3.04"],"J3.05":["J3.04"],"J4.02":["J4.01"],
 "J5.02":["J1.04","J2.01"],"J5.05":["J1.04","J2.02"],
 "J6.02":["J6.07"],"J6.03":["J6.02"],"J7.02":["J7.01"],
 "J7.03":["J7.01"],"J7.04":["J7.02"],"J7.05":["J7.04"],
 "J7.07":["J6.04"],"J7.08":["J7.04"],"J7.09":["J7.04"],
 "M.02":["M.01"],"M.03":["M.01"],
}

def build():
    text = cli.CANONICAL.read_text()
    titles = dict(re.findall(r"(?m)^## ([UOASCPX]-\d{3}) [—:-] (.+)$", text))
    catalog = cli.criteria_catalog(text)
    scope = {r["SCENARIO_ID"]:r["SCOPE"] for r in cli.scopes(text)}
    owner={}; steps={}
    for step, ids, action, oracle, repeat in STEPS:
        ids=ids.split()
        if step in steps or set(ids)&set(owner): raise ValueError("duplicate mission ownership")
        steps[step]={"id":step,"owners":ids,"action":action,"oracle":oracle,
                     "repeat":repeat,"prerequisite_hints":HINTS.get(step,[]),
                     "criteria":[],"forms":[],"da":[]}
        owner.update({sid:step for sid in ids})
    if set(owner)!=set(execution.PLAN) or set(titles)!=set(owner)-set(companion.ai_cells()):
        raise ValueError("scenario or DA coverage differs from canonical plan")
    if set(CROSS)-set(catalog) or {s for ss in CROSS.values() for s in ss}-set(steps):
        raise ValueError("invalid cross-proof")
    criteria={}
    for cid, title in catalog.items():
        sid=cid.split(".")[0]; row=execution.PLAN[sid]; step=owner[sid]
        criteria[cid]={"title":title,"scenario":sid,"step":step,
            "additional_proof_from":CROSS.get(cid,[]),"platform_spec":execution.CELLS.get(cid,row["cells"]),
            "fixtures":execution.needs(cid),"legacy_lock":row["lock"]}
        steps[step]["criteria"].append(cid)
    da=companion.ai_cells()
    for sid,v in da.items():
        steps[owner[sid]]["da"].append(sid)
    forms=companion.variants()
    # The existing command catalog supplies recommended owner scenarios.
    # DA ranges are expanded; actual recording must use one authorized lease.
    for fid, item in forms.items():
        candidates=re.findall(r"(?:[UOASCPX]-\d{3}|DA-\d{2})",item["owner"])
        if "DA-01..DA-10" in item["owner"]:
            candidates=[f"DA-{n:02d}" for n in range(1,11)] + candidates
        candidates=list(dict.fromkeys(s for s in candidates if s in owner and not owner[s].startswith("M.")))
        if not candidates: raise ValueError("no CLI owner for "+fid)
        # Route the AI path to its actual feature rather than the generic A-006.
        if item["path"].startswith(("set ai-identity","show ai-identity","unset ai-identity","show ai-identities")):
            primary="DA-02"
        elif "ai-access" in item["path"]:
            primary="DA-04"
        elif "permission" in item["path"] and "DA-03" in candidates:
            primary="DA-03"
        else: primary=candidates[0]
        if primary not in candidates: primary=candidates[0]
        item.update({"primary_scenario":primary,"step":owner[primary],"permitted_owner_candidates":candidates})
        steps[owner[primary]]["forms"].append(fid)
    # Full-only and mixed AI responsibility remain explicit, not fake Direct passes.
    mixed = sorted(life.MIXED)
    full_only = sorted(s for s in titles if scope[s]=="EXCLUDED_AI_MCP")
    return {"schema":1,"base_contract_sha256":hashlib.sha256(text.encode()).hexdigest(),
            "scenario_titles":titles,"scenario_owner":owner,"steps":steps,"criteria":criteria,
            "forms":forms,"da":da,"full_only":full_only,"mixed_ai":mixed,
            "counts":{"scenarios":len(titles),"cli_scenarios":len(titles)-len(full_only),
                      "criteria":len(criteria),"paths":len({v["path"] for v in forms.values()}),
                      "forms":len(forms),"form_cells":sum(len(v["cells"]) for v in forms.values()),
                      "da":len(da),"steps":len(steps)}}

def render(plan):
    c=plan["counts"]
    lines=["# Integrated CLI User E2E execution matrix", "",
           "Generated by tools/cli_e2e_mission_plan.py. **Planning and proof routing, not PASS evidence.** Original scenario bodies, roles, repetitions, native platform applicability and existing lease/record/close rules remain authoritative.",
           "",f"Contract SHA256: `{plan['base_contract_sha256']}`. Counts: "+", ".join(f"{k}={v}" for k,v in c.items())+".",
           "","## Execution steps (perform actual public commands and observe real effects)","",
           "| Step | Original scenario/DA owners | Action | Independent oracle | Repeat / condition | Criteria / forms |",
           "|---|---|---|---|---|---|"]
    for s in plan["steps"].values():
        lines.append("| "+" | ".join([s["id"]," ".join(s["owners"]),s["action"],s["oracle"],s["repeat"],f"{len(s['criteria'])} / {len(s['forms'])}"])+" |")
    lines+=["","## All criterion groups: owner, cross-proof, native coverage", "",
            "| Criterion | Original coverage | Step | Additional proof candidates (verify compatibility) | Platform spec | Fixtures | Existing lock |",
            "|---|---|---|---|---|---|---|"]
    for cid,v in plan["criteria"].items():
        lines.append("| "+" | ".join([cid,v["title"],v["step"],", ".join(v["additional_proof_from"]) or "—",v["platform_spec"],", ".join(v["fixtures"]) or "—",v["legacy_lock"]])+" |")
    lines+=["","## Complete public command forms and platform cells","","Each row is an exact variant ID from the companion catalog. Examples are templates; actual discovered command, effect and platform receipts are required.",
            "","| Form ID | Type | Public path/form | Primary original scenario | Step | Platform cells |",
            "|---|---|---|---|---|---|"]
    for fid,v in plan["forms"].items():
        lines.append("| "+" | ".join([fid,v["kind"],v["form"].replace("|","\\|"),v["primary_scenario"],v["step"],", ".join(v["cells"])])+" |")
    lines+=["","## Full User evidence (not covered by CLI ledger)",
            "M-only/conditional original IDs: "+", ".join(plan["full_only"])+".",
            "Mixed-role original IDs: "+", ".join(plan["mixed_ai"])+". Each applicable AI role/substep retains actual independent receipt and canonical Full gate.",
            "P-019 is optional until explicitly selected; P-013 remains mandatory for each qualified full run.", ""]
    return "\n".join(lines)

@cli.serialized
def remaining(root, plan):
    """Single validated ledger read; no writes, leases, host probes or PASS changes."""
    criteria=cli.read_criteria(root)
    if criteria is None: raise ValueError("mission routing requires current criterion ledger")
    if criteria["catalog"]!={k:v["title"] for k,v in plan["criteria"].items()}:
        raise ValueError("run uses a different frozen criterion catalog; use its own contract")
    comp=companion.read(root)
    if comp["plan"]["commands"]!=companion.variants() or comp["plan"]["ai"]!=plan["da"]:
        raise ValueError("run uses a different frozen companion catalog")
    rows={r["SCENARIO_ID"]:r for r in cli.read_ledger(root)}
    if criteria["source_head"]!=comp["source_head"] or any(r["SOURCE_HEAD"]!=criteria["source_head"] for r in rows.values()):
        raise ValueError("candidate identity mismatch in run ledgers")
    with life.transaction(root,audit=True) as (state,_):
        active=set(state["sessions"]); suspended=set(state.get("suspended",{}))
        quarantine=sorted(state["quarantine"]); closed={r["scenario_id"] for r in state["history"] if r["result"]!="SUSPENDED"}
    out=[]
    for sid,step in plan["steps"].items():
        if sid.startswith("M."): continue
        if sid.startswith("OPT.") and rows["P-019"]["PERFORMANCE_PROFILE"]!=cli.OPTIONAL_SELECTED: continue
        pending=[]; failed=[]; blocked=[]; measured=[]; close=[]
        def classify(item, result):
            if result in {"NOT_RUN","IN_PROGRESS"}: pending.append(item)
            elif result.startswith("BLOCKED") or result=="PARTIAL": blocked.append(item)
            elif result in {"FAIL","FAIL_PRECONDITION"}: failed.append(item)
            elif result not in {"PASS","NOT_APPLICABLE","FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED"}: measured.append(item)
        for cid in step["criteria"]:
            v=criteria["results"][cid]
            if rows[cid.split(".")[0]]["RESULT"]=="NOT_APPLICABLE": continue
            for cell,proof in (v.get("cells") or {"server-or-scenario":v}).items():
                classify({"id":cid,"cell":cell,"scenario":cid.split(".")[0]},proof["result"])
        for fid in step["forms"]+step["da"]:
            for cell,proof in comp["results"][fid].items():
                item={"id":fid,"cell":cell,"scenario":plan["forms"].get(fid,{}).get("primary_scenario",fid)}
                classify(item,proof["result"])
        for parent in step["owners"]:
            if parent in rows and rows[parent]["RESULT"] in {"NOT_RUN","IN_PROGRESS"}:
                close.append(parent)
            elif parent in active|suspended or (parent in plan["da"] and parent not in closed): close.append(parent)
        if pending or failed or blocked or measured or close:
            out.append({"step":sid,"active":sorted(set(step["owners"])&active),
                        "suspended":sorted(set(step["owners"])&suspended),
                        "pending":pending,"failed":failed,"blocked":blocked,
                        "qualification_gap":measured,"needs_parent_close":close})
    out.sort(key=lambda s:(not s["active"],not s["suspended"],s["step"]))
    # Per-original-ID closure checklist, separate from positive qualification.
    # Never close a parent merely because its criterion names have some receipts.
    close_checks={}
    for parent,step_id in plan["scenario_owner"].items():
        if step_id.startswith("M.") or (parent=="P-019" and rows[parent]["PERFORMANCE_PROFILE"]!=cli.OPTIONAL_SELECTED):
            continue
        step=plan["steps"][step_id]
        need_criteria=[cid for cid in step["criteria"] if cid.startswith(parent+".")]
        need_forms=[fid for fid in step["forms"] if plan["forms"][fid]["primary_scenario"]==parent]
        if parent in plan["da"]: need_forms.append(parent)
        pending=[]; nonpass=[]; missing=[]
        for cid in need_criteria:
            if rows[parent]["RESULT"]=="NOT_APPLICABLE": continue
            item=criteria["results"][cid]
            for cell,proof in (item.get("cells") or {"server-or-scenario":item}).items():
                if proof["result"] in {"NOT_RUN","IN_PROGRESS"}: pending.append(cid+"@"+cell)
                elif proof["result"]!="PASS": nonpass.append(cid+"@"+cell+":"+proof["result"])
            missing.extend(cid+"@"+cell for cell in criteria.get("platforms_not_assigned",{}).get(cid,[]))
        for fid in need_forms:
            for cell,proof in comp["results"][fid].items():
                if proof["result"] in {"NOT_RUN","IN_PROGRESS"}: pending.append(fid+"@"+cell)
                elif proof["result"]!="PASS": nonpass.append(fid+"@"+cell+":"+proof["result"])
            if fid in plan["forms"]:
                missing.extend(fid+"@"+cell for cell in set(plan["forms"][fid]["cells"])-set(comp["results"][fid]))
        close_checks[parent]={"step":step_id,"open":sorted(pending),"unassigned":sorted(missing),
                              "nonpass":sorted(nonpass),"active":parent in active,
                              "already_closed":parent in closed,
                              "review_close_possible":not pending and not missing,
                              "late_gap_after_close":parent in closed and bool(pending or missing)}
    return {"run_id":root.name,"source_head":criteria["source_head"],"quarantine":quarantine,
            "unassigned_platforms":criteria.get("platforms_not_assigned",{}),
            "unassigned_form_cells":{fid:sorted(set(v["cells"])-set(comp["results"][fid])) for fid,v in plan["forms"].items() if set(v["cells"])-set(comp["results"][fid])},
            "steps":out,"scenario_close_checks":close_checks,"note":"Advisory only; reserve actual resources via original lifecycle before action; consult final authoritative summaries."}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["write","check","remaining","check-close","record-criteria","record-forms"])
    p.add_argument("--run-root",type=Path)
    p.add_argument("--scenario-id",help="original ID or DA cell for check-close")
    p.add_argument("--batch-file",help="relative reviewed JSON record list inside RUN_ID")
    a=p.parse_args(); plan=build()
    try:
        if a.action in {"record-criteria","record-forms"}:
            if not a.run_root or not a.batch_file: p.error("batch recording needs --run-root and --batch-file")
            root=cli.safe_root(a.run_root); proof=life.evidence(root,a.batch_file)
            record_bytes=(root/a.batch_file).read_bytes()
            if hashlib.sha256(record_bytes).hexdigest()!=proof["sha256"]: raise ValueError("batch input changed")
            batch=json.loads(record_bytes)
            result=cli.record_criteria_batch(root,batch) if a.action=="record-criteria" else companion.record_forms_batch(root,batch)
            print(json.dumps({"recorded_reviewed_dispositions":result,"qualification":"NOT_EVALUATED"}))
        elif a.action in {"remaining","check-close"}:
            if not a.run_root: p.error("remaining/check-close requires --run-root")
            result=remaining(a.run_root,plan)
            if a.action=="check-close":
                if a.scenario_id not in result["scenario_close_checks"]: raise ValueError("choose applicable original ID or DA cell")
                check=result["scenario_close_checks"][a.scenario_id]
                print(json.dumps(check,ensure_ascii=False))
                return 0 if check["review_close_possible"] and check["active"] else 3
            print(json.dumps(result,ensure_ascii=False))
        else:
            outputs={OUTPUT:render(plan),JSON_OUTPUT:json.dumps(plan,ensure_ascii=False,indent=2)+"\n"}
            for path,content in outputs.items():
                if a.action=="write": path.write_text(content)
                elif not path.exists() or path.read_text()!=content: raise ValueError("generated mission artifact drift: "+path.name)
            print("CLI_E2E_MISSIONS=PASS (static only)",json.dumps(plan["counts"]))
    except (ValueError,OSError,KeyError) as exc:
        p.exit(2,"CLI_E2E_MISSIONS_ERROR: "+str(exc)+"\n")

if __name__=="__main__":
    main()
