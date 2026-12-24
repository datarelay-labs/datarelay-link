#!/usr/bin/env python3
"""One Full campaign, one lease registry, Direct CLI sidecar plus actual AI roles.

Auditor bookkeeping only: never connects to hosts, never awards release PASS.
Historical Full/CLI ledgers are not migrated. All actual proofs stay in the RUN.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import tempfile
import os

import cli_only_e2e_inventory as cli
import cli_e2e_companion as companion
import e2e_scenario_lifecycle as life
import e2e_host_inventory as hosts
import e2e_proof as proofs
import generate_full_user_e2e_inventory as full
from e2e_candidate_identity import bound_installed_head

ROOT=Path(__file__).resolve().parents[1]
FIELDS=("SCENARIO_ID","USE_CASE_ID","APPLICABLE","MANDATORY","DIRECT_RESULT",
        "RETAINED_AI_MCP_REQUIRED","RETAINED_AI_MCP_RESULT","FINAL_RESULT","BLOCK_REASON","EVIDENCE")
DA_OWNER={"DA-01":"A-006","DA-02":"A-006","DA-03":"A-006","DA-04":"A-006","DA-05":"A-006",
          "DA-06":"A-006","DA-07":"A-006","DA-08":"A-006","DA-09":"A-009","DA-10":"A-006"}

def path(root):return life.safe_root(root)/"ledger/full-campaign.json"
def canonical(root):return life.safe_root(root)/"ledger/scenario-results.tsv"
def digest(data):return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
def read_campaign(root):
    m=json.loads(path(root).read_text())
    if m["schema"]!=1 or m["run_id"]!=Path(root).name or m["plan_sha256"]!=digest(m["plan"]):
        raise ValueError("Full campaign identity/plan changed")
    meta=json.loads((root/"ledger/contract-source.json").read_text())
    if meta["repository_head"]!=m["source_head"] or meta["canonical_sha256"]!=m["contract_sha256"]:
        raise ValueError("Direct and Full campaign identity differ")
    return m

def write_tsv(path,rows,fields=FIELDS):
    with tempfile.NamedTemporaryFile(mode="w",newline="",encoding="utf-8",dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            os.chmod(tmp,0o600)
            writer=csv.DictWriter(f,fieldnames=fields,delimiter="\t")
            writer.writeheader();writer.writerows(rows);f.flush();os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True);raise
    os.replace(tmp,path)

def init(root,source_head,pass_name,inventory,extended_soak=False):
    root=life.safe_root(root)
    if any(root.iterdir()):raise ValueError("new empty private RUN_ID required; do not migrate a run")
    if not cli.HEAD_RE.fullmatch(source_head) or pass_name not in ("PASS1","PASS2") or inventory is None:
        raise ValueError("exact candidate, PASS1/PASS2 and registered inventory required")
    # Verify actual Git object before any action, not a product-installed proof.
    import subprocess
    if subprocess.run(["git","-C",str(ROOT),"cat-file","-e",source_head+"^{commit}"],capture_output=True).returncode:
        raise ValueError("candidate Git commit unavailable")
    text=cli.CANONICAL.read_text()
    rows=full.parse_scenarios(text)
    plan={r["SCENARIO_ID"]:{"heading":r["HEADING"],"ai_required":r["SCENARIO_ID"] in cli.MIXED or r["SCENARIO_ID"] in cli.EXCLUDED,
                            "cli_criteria":r["SCENARIO_ID"] not in cli.EXCLUDED} for r in rows}
    meta={"schema":1,"run_id":root.name,"source_head":source_head,"pass_name":pass_name,
          "contract_sha256":hashlib.sha256(text.encode()).hexdigest(),"extended_soak":bool(extended_soak),
          "plan":plan,"plan_sha256":digest(plan)}
    (root/"ledger").mkdir(mode=0o700)
    life.atomic(path(root),meta)
    # One inventory freeze and one lifecycle across both roles, including DA.
    companion.initialize(root,source_head,extended_soak=extended_soak,host_inventory=inventory,proof=True,full_campaign=True)
    inv=root/"ledger/scenario-inventory.tsv"
    write_tsv(inv,rows,full.FIELDS)
    life.atomic(root/"ledger/scenario-inventory-source.json",{
        "source_path":"docs/FULL_USER_E2E_SCENARIOS.md","source_head":source_head,"source_sha256":meta["contract_sha256"],
        "scenario_count":116,"scenario_ledger_sha256":hashlib.sha256(inv.read_bytes()).hexdigest(),
        "role_counts":full.EXPECTED_COUNTS,"host_inventory_sha256":hashlib.sha256((root/"ledger/host-inventory.json").read_bytes()).hexdigest(),
        "scenario_lifecycle_required":True,"evidence_kind":"AUDITOR_SUPPORTING_INVENTORY_NOT_ACTUAL_E2E",
        "actual_codex_persona_test_completed":False})
    checkpoint(root)
    return meta

def scope_reason(sid):
    return "Direct-only scenario under original Full contract; no external AI mirror required: "+sid

def read_role(root,name,sid,role,expected,meta,requires_ai):
    """Review explicit real persona receipt; hashes/shape cannot certify human observation."""
    ref=life.evidence(root,name);r=json.loads((root/name).read_text())
    if any(r.get(k)!=v for k,v in {"scenario_id":sid,"role":role,"run_id":meta["run_id"],"source_head":meta["source_head"]}.items()):
        raise ValueError("wrong role, scenario, RUN or source in persona receipt")
    bound_installed_head(ROOT,meta["source_head"],r.get("installed_head",""))
    if not all(str(r.get(k,"")).strip() for k in ("actor","client","actual_action","observed_effect")):
        raise ValueError("persona receipt requires actual actor/client/action/effect")
    groups=r.get("criteria",[])
    if len(groups)!=len(expected) or {g["id"] for g in groups}!=set(expected):
        raise ValueError("persona receipt does not cover exact frozen criteria")
    for g in groups:
        status=g.get("result")
        if status not in life.TERMINAL-{"PARTIAL"}:raise ValueError("explicit criterion disposition required")
        if status!="PASS" and not g.get("reason"):raise ValueError("non-PASS needs reason")
        life.evidence(root,g["evidence"])
        if role=="ai" and requires_ai and g["id"]==sid+".AI" and status=="NOT_APPLICABLE":
            raise ValueError("required actual AI/MCP proof cannot be waived")
        if role=="ai" and requires_ai and status=="PASS":
            if not g.get("targets"):raise ValueError("actual AI effect requires scoped target(s)")
    if role=="ai" and sid=="U-007" and any(g["id"]==sid+".AI" and g["result"]=="PASS" for g in groups):
        clients=r.get("client_witnesses",{})
        required={"ChatGPT Web","Claude Web","Claude Code","Codex"}
        if set(clients)!=required or len(set(clients.values()))!=4:raise ValueError("four distinct actual client witnesses required")
        for n in clients.values():life.evidence(root,n)
    return r,ref

def seal_role(root,sid,role,report,original):
    """Keep actual persona evidence plus nested hashes; no synthetic role verdict."""
    directory=root/"ledger/full-roles";directory.mkdir(mode=0o700,exist_ok=True)
    f=directory/f"{sid}-{role}-reviewed.json"
    value={**report,"input_receipt":life.evidence(root,original),
           "criteria":[dict(g,evidence_sha256=life.evidence(root,g["evidence"])["sha256"]) for g in report["criteria"]],
           "client_evidence_hashes":{k:life.evidence(root,n) for k,n in report.get("client_witnesses",{}).items()}}
    if f.exists():
        if json.loads(f.read_text())!=value:raise ValueError("reviewed role receipt already frozen")
    else:life.atomic(f,value)
    return str(f.relative_to(root))


def aggregate(groups):
    outcomes=[g["result"] for g in groups]
    if any(v in {"FAIL","FAIL_PRECONDITION"} for v in outcomes):return "FAIL"
    if any(v in cli.BLOCKED for v in outcomes):
        return "PARTIAL" if "PASS" in outcomes else next(v for v in outcomes if v in cli.BLOCKED)
    if any(v in {"MEASURED_NOT_QUALIFIED","FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED"} for v in outcomes):return "MEASURED_NOT_QUALIFIED"
    return "PASS" if "PASS" in outcomes else "NOT_APPLICABLE"

def direct_manifest(root,sid,meta,expected,rows,plan,book):
    row=rows[sid]
    if row["RESULT"] not in life.TERMINAL:
        raise ValueError("finish the Direct role through cli inventory record first")
    if row["RESULT"]=="NOT_APPLICABLE":raise ValueError("record an explicit canonical applicability disposition separately")
    head=row["INSTALLED_HEAD"]
    if row["RESULT"] in cli.POSITIVE:bound_installed_head(ROOT,meta["source_head"],head)
    if any(f["criterion"].startswith(sid+".") for f in plan.get("late_failures",[])):
        raise ValueError("late Direct failure disqualifies this run")
    forms={fid:book["results"][fid] for fid,v in book["plan"]["commands"].items() if v["primary"]==sid}
    if row["RESULT"] in cli.POSITIVE:
        for fid,cells in forms.items():
            if set(cells)!=set(book["plan"]["commands"][fid]["cells"]) or any(x["result"]!="PASS" for x in cells.values()):
                raise ValueError("Direct form failure/gap: "+fid)
    groups=[];detail={}
    for cid in expected:
        if cid.endswith(".AI"):
            groups.append({"id":cid,"result":"NOT_APPLICABLE","reason":"Separate actual AI role, not a Direct assertion",
                           "evidence":"ledger/full-campaign.json","targets":[]})
            continue
        v=plan["results"][cid]
        if v["result"] in {"NOT_RUN","IN_PROGRESS","PARTIAL"}:raise ValueError("Direct criterion remains open: "+cid)
        receipts=list((v.get("cells") or {"server":v}).values())
        targets=sorted({t for item in receipts for t in item.get("target","").split(";") if t})
        detail[cid]=v
        groups.append({"id":cid,"result":v["result"],"reason":v.get("reason","") or row["SKIP_REASON"],
                       "targets":targets,"evidence":f"ledger/full-roles/{sid}-direct-proof.json"})
    directory=root/"ledger/full-roles";directory.mkdir(mode=0o700,exist_ok=True)
    proofpath=directory/f"{sid}-direct-proof.json"
    payload={"run_id":meta["run_id"],"source_head":meta["source_head"],"direct_row":row,"criteria":detail,"forms":forms}
    # Rebuild only while not closed, never rewrite an accepted history receipt.
    if proofpath.exists():
        if json.loads(proofpath.read_text())!=payload:raise ValueError("Direct role proof already sealed with different content")
    else:life.atomic(proofpath,payload)
    rolepath=directory/f"{sid}-direct.json"
    role={"run_id":meta["run_id"],"source_head":meta["source_head"],"scenario_id":sid,"role":"direct","criteria":groups}
    if rolepath.exists():
        if json.loads(rolepath.read_text())!=role:raise ValueError("Direct role receipt changed")
    else:life.atomic(rolepath,role)
    return str(rolepath.relative_to(root)),row["RESULT"]

def no_ai_receipt(root,sid,meta,expected):
    directory=root/"ledger/full-roles";directory.mkdir(mode=0o700,exist_ok=True)
    f=directory/f"{sid}-ai-not-applicable.json"
    value={"run_id":meta["run_id"],"source_head":meta["source_head"],"scenario_id":sid,"role":"ai",
           "criteria":[{"id":k,"result":"NOT_APPLICABLE","reason":scope_reason(sid),"evidence":"ledger/full-campaign.json","targets":[]} for k in expected]}
    if f.exists():
        if json.loads(f.read_text())!=value:raise ValueError("AI N/A receipt changed")
    else:life.atomic(f,value)
    return str(f.relative_to(root))

@cli.serialized
def finish(root,sid,use_case,cleanup,cleanup_evidence,reason="",ai_receipt="",direct_receipt=""):
    """One Full close, no copying an older run or repeating Direct solely for another ledger."""
    meta=read_campaign(root);rowplan=meta["plan"][sid]
    if not use_case.strip():raise ValueError("actual use-case ID required")
    with life.transaction(root) as (state,_):
        expected=state["plan"][sid]["criteria"]
        if sid not in state["sessions"]:raise ValueError("Full scenario needs active lease")
        if state["sessions"][sid].get("observe_only"):raise ValueError("observation-only scenario cannot finish a Full user role")
        leased={a for e in [state["sessions"][sid],*state["history"]] if e["scenario_id"]==sid and not e.get("observe_only") for a in e.get("lanes",{})}
    rows={r["SCENARIO_ID"]:r for r in cli.read_ledger(root)};plan=cli.read_criteria(root);book=companion.read(root)
    if rowplan["cli_criteria"]:
        if direct_receipt:raise ValueError("Direct role must derive from this run's recorded CLI criteria")
        direct_receipt,direct_result=direct_manifest(root,sid,meta,expected,rows,plan,book)
    else:
        if not direct_receipt:raise ValueError("actual Direct setup/use-case receipt needed for Full-only scenario")
        direct_data,_=read_role(root,direct_receipt,sid,"direct",expected,meta,False)
        for g in direct_data["criteria"]:
            if g["result"]=="PASS" and (not g.get("targets") or not set(g["targets"])<=leased):
                raise ValueError("Direct MCP setup target outside own scenario lease")
        direct_result=aggregate(direct_data["criteria"])
        direct_receipt=seal_role(root,sid,"direct",direct_data,direct_receipt)
        if direct_result=="NOT_APPLICABLE":raise ValueError("applicable Full-only scenario needs actual Direct setup")
    if rowplan["ai_required"]:
        if not ai_receipt:raise ValueError("required actual AI role receipt is missing")
        ai_data,_=read_role(root,ai_receipt,sid,"ai",expected,meta,True)
        for g in ai_data["criteria"]:
            if g["result"]=="PASS" and not set(g.get("targets",[]))<=leased:
                raise ValueError("actual AI target outside own scenario lease")
        ai_result=aggregate(ai_data["criteria"])
        if ai_result=="NOT_APPLICABLE":raise ValueError("required AI role cannot be waived")
        direct_data=json.loads((root/direct_receipt).read_text())
        direct_evidence={g["evidence"] for g in direct_data["criteria"] if g["result"]=="PASS"}
        ai_evidence={g["evidence"] for g in ai_data["criteria"] if g["result"]=="PASS"}
        direct_digests={life.evidence(root,n)["sha256"] for n in direct_evidence}
        ai_digests={life.evidence(root,n)["sha256"] for n in ai_evidence}
        if direct_evidence & ai_evidence or direct_digests & ai_digests:
            raise ValueError("Direct evidence cannot substitute for actual AI evidence")
        ai_receipt=seal_role(root,sid,"ai",ai_data,ai_receipt)
    else:
        if ai_receipt:raise ValueError("ordinary CLI-only role has no mandatory AI mirror")
        ai_receipt=no_ai_receipt(root,sid,meta,expected);ai_result="NOT_APPLICABLE"
    values={direct_result,ai_result}
    if cleanup not in life.CLEAN or values & {"FAIL","FAIL_PRECONDITION"}:result="FAIL"
    elif values & {"PARTIAL"} or (values & cli.BLOCKED and "PASS" in values):result="PARTIAL"
    elif values & cli.BLOCKED:result=next(x for x in sorted(values) if x in cli.BLOCKED)
    elif values & {"MEASURED_NOT_QUALIFIED","FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED"}:result="MEASURED_NOT_QUALIFIED"
    elif direct_result=="PASS" and ai_result in {"PASS","NOT_APPLICABLE"}:result="PASS"
    else:raise ValueError("Full role results cannot be combined")
    if result!="PASS" and not reason:raise ValueError("non-PASS Full result needs reason")
    # Canonical row is derived from real role disposition; not a release summary.
    allrows=read_tsv(root)
    newrow=next(r for r in allrows if r["SCENARIO_ID"]==sid)
    newrow.update(USE_CASE_ID=use_case,DIRECT_RESULT=direct_result,RETAINED_AI_MCP_RESULT=ai_result,
                  FINAL_RESULT=result,BLOCK_REASON=reason,
                  EVIDENCE=direct_receipt+";"+ai_receipt+";"+cleanup_evidence)
    out=life.close(root,sid,result,cleanup,cleanup_evidence,reason,{"direct":direct_receipt,"ai":ai_receipt},
                   commit_parent=lambda:write_tsv(canonical(root),allrows))
    return {"scenario":sid,"direct":direct_result,"ai":ai_result,"result":out["result"],"release_pass":False}

def read_tsv(root):
    with canonical(root).open(newline="") as f:
        reader=csv.DictReader(f,delimiter="\t")
        if tuple(reader.fieldnames or ())!=FIELDS:raise ValueError("canonical Full TSV schema changed")
        rows=list(reader)
    if len(rows)!=116 or len({r["SCENARIO_ID"] for r in rows})!=116:raise ValueError("Full ledger coverage changed")
    return rows

@cli.serialized
def checkpoint(root):
    """Incremental projection. A Direct disposition is not a Full verdict."""
    meta=read_campaign(root)
    side={r["SCENARIO_ID"]:r for r in cli.read_ledger(root)}
    plan=cli.read_criteria(root)
    with life.transaction(root,audit=True) as (state,_):
        active=set(state["sessions"]);suspended=set(state.get("suspended",{}))
        ended={x["scenario_id"]:x for x in state["history"] if x["result"]!="SUSPENDED"}
    if canonical(root).exists():rows=read_tsv(root)
    else:
        rows=[]
        for sid,v in meta["plan"].items():
            optional=sid=="P-019" and not meta["extended_soak"]
            rows.append(dict(SCENARIO_ID=sid,USE_CASE_ID="OPTIONAL-P019" if optional else "PENDING",APPLICABLE="NO" if optional else "YES",
              MANDATORY="NO" if optional or "CONDITIONAL" in v["heading"] else "YES",
              DIRECT_RESULT="NOT_APPLICABLE" if optional else "NOT_RUN",
              RETAINED_AI_MCP_REQUIRED="YES" if v["ai_required"] else "NO",
              RETAINED_AI_MCP_RESULT="NOT_APPLICABLE" if optional or not v["ai_required"] else "NOT_RUN",
              FINAL_RESULT="NOT_APPLICABLE" if optional else "NOT_RUN",
              BLOCK_REASON="Optional extended endurance not selected" if optional else "",EVIDENCE=""))
    for row in rows:
        sid=row["SCENARIO_ID"]
        if sid in ended:
            # A crash after writing the projection but before lifecycle closure leaves
            # no false close: final readiness also requires all actual history entries.
            continue
        if row["APPLICABLE"]=="NO":continue
        if meta["plan"][sid]["cli_criteria"]:
            status=side[sid]["RESULT"]
            if status=="NOT_RUN" and any(v["result"]!="NOT_RUN" or v.get("attempts") for k,v in plan["results"].items() if k.startswith(sid+".")):
                status="IN_PROGRESS"
            row["DIRECT_RESULT"]=status
            if side[sid]["EVIDENCE"]:row["EVIDENCE"]=side[sid]["EVIDENCE"]
        if row["DIRECT_RESULT"]!="NOT_RUN" or sid in active|suspended:
            row["FINAL_RESULT"]="IN_PROGRESS"
    write_tsv(canonical(root),rows)
    return {"run_id":root.name,"source_head":meta["source_head"],"canonical_rows":len(rows),
            "pending":[r["SCENARIO_ID"] for r in rows if r["FINAL_RESULT"] in {"NOT_RUN","IN_PROGRESS"}],
            "full_verdict_not_generated":True}

@cli.serialized
def scope_out(root,sid,use_case,notice,cleanup_evidence=""):
    """Explicit conditional nonapplicability only; never a substitute for absent lab/credentials."""
    meta=read_campaign(root)
    if sid!="P-020" and not sid.startswith("X-"):
        raise ValueError("only the original conditional Plugin or impairment scenario may be scoped out here")
    if sid not in meta["plan"] or "CONDITIONAL" not in meta["plan"][sid]["heading"] and sid!="P-020":
        raise ValueError("not an original conditional scenario")
    if not use_case.strip():raise ValueError("use-case ID required")
    ref=life.evidence(root,notice);v=json.loads((root/notice).read_text())
    if any(v.get(k)!=x for k,x in {"run_id":meta["run_id"],"source_head":meta["source_head"],"scenario_id":sid}.items()):
        raise ValueError("scope decision belongs to another run")
    if not all(str(v.get(k,"")).strip() for k in ("owner_decision_reference","reason","product_scope_evidence")):
        raise ValueError("explicit owner-reviewed product scope decision and evidence needed")
    life.evidence(root,v["product_scope_evidence"])
    with life.transaction(root) as (state,_):
        all_history=[h for h in state["history"] if h["scenario_id"]==sid]
        history=[h for h in all_history if h["result"]!="SUSPENDED"]
        active=sid in state["sessions"]
        expected=state["plan"][sid]["criteria"]
    if history:raise ValueError("cannot waive an observed completed scenario")
    if sid=="P-020":
        direct=next(r for r in cli.read_ledger(root) if r["SCENARIO_ID"]==sid)
        if direct["RESULT"]!="NOT_APPLICABLE" or not direct["SKIP_REASON"].startswith("INFRASTRUCTURE_UNSUPPORTED:") or not active:
            raise ValueError("impairment requires the original actual unsupported-infrastructure disposition and lease")
    elif active or all_history:
        raise ValueError("review and clean an already-started Plugin scenario, do not silently waive it")
    directory=root/"ledger/full-roles";directory.mkdir(mode=0o700,exist_ok=True)
    scope=directory/f"{sid}-scope.json"
    if scope.exists():raise ValueError("scope decision frozen")
    life.atomic(scope,{"notice":ref,"reason":v["reason"],"run_id":meta["run_id"],"source_head":meta["source_head"]})
    rows=read_tsv(root)
    row=next(r for r in rows if r["SCENARIO_ID"]==sid)
    row.update(USE_CASE_ID=use_case,APPLICABLE="NO",MANDATORY="NO",DIRECT_RESULT="NOT_APPLICABLE",
               RETAINED_AI_MCP_REQUIRED="NO",RETAINED_AI_MCP_RESULT="NOT_APPLICABLE",
               FINAL_RESULT="NOT_APPLICABLE",BLOCK_REASON=v["reason"],EVIDENCE=notice)
    if sid=="P-020":
        files=[]
        for role in ("direct","ai"):
            f=directory/f"{sid}-{role}-scope.json"
            life.atomic(f,{"scenario_id":sid,"role":role,"criteria":[
                {"id":k,"result":"NOT_APPLICABLE","reason":v["reason"],"evidence":notice,"targets":[]} for k in expected]})
            files.append(str(f.relative_to(root)))
        life.close(root,sid,"NOT_APPLICABLE","DONE",cleanup_evidence,v["reason"],dict(zip(("direct","ai"),files)),
                   commit_parent=lambda:write_tsv(canonical(root),rows))
    else:write_tsv(canonical(root),rows)
    return {"scenario":sid,"scope":"NOT_APPLICABLE","release_pass":False}


def status(root):
    meta=read_campaign(root);rows=read_tsv(root);cli_result=companion.summary(root)
    with life.transaction(root,audit=True) as (state,_):
        done={h["scenario_id"]:h["result"] for h in state["history"] if h["result"]!="SUSPENDED"}
        for h in state["history"]:
            for rec in h.get("role_receipts",{}).values():
                rr=json.loads((root/rec["path"]).read_text())
                if "input_receipt" in rr and life.evidence(root,rr["input_receipt"]["path"])!=rr["input_receipt"]:
                    raise ValueError("actual persona receipt changed")
                for g in rr.get("criteria",[]):
                    if "evidence_sha256" in g and life.evidence(root,g["evidence"])["sha256"]!=g["evidence_sha256"]:
                        raise ValueError("actual persona effect evidence changed")
                for e in rr.get("client_evidence_hashes",{}).values():
                    if life.evidence(root,e["path"])!=e:raise ValueError("actual client witness changed")
    # Exact contract must belong to candidate for a final submission.
    import subprocess
    git=subprocess.run(["git","-C",str(ROOT),"show",meta["source_head"]+":docs/FULL_USER_E2E_SCENARIOS.md"],capture_output=True)
    contract_bound=git.returncode==0 and hashlib.sha256(git.stdout).hexdigest()==meta["contract_sha256"]
    scoped=set()
    for row in rows:
        sid=row["SCENARIO_ID"]
        if row["APPLICABLE"]=="NO" and sid!="P-019":
            f=root/"ledger/full-roles"/(sid+"-scope.json")
            if not f.is_file():raise ValueError("unverified conditional scope decision")
            v=json.loads(f.read_text())
            if v["source_head"]!=meta["source_head"] or v["run_id"]!=root.name or life.evidence(root,v["notice"]["path"])!=v["notice"]:
                raise ValueError("conditional scope proof changed")
            scoped.add(sid)
    expected={s for s in meta["plan"] if (s!="P-019" or meta["extended_soak"]) and s not in scoped}
    required=expected|set(DA_OWNER)
    open_cases=sorted(required-set(done))
    row_gaps=[r["SCENARIO_ID"] for r in rows if r["APPLICABLE"]=="YES" and
              (r["FINAL_RESULT"]!="PASS" or r["DIRECT_RESULT"]!="PASS" or
               r["RETAINED_AI_MCP_REQUIRED"]=="YES" and r["RETAINED_AI_MCP_RESULT"]!="PASS")]
    # No release summary is generated; canonical validator and A-016 findings/trace are still mandatory.
    return {"run_id":root.name,"pass_name":meta["pass_name"],"source_head":meta["source_head"],
            "canonical_rows":len(rows),"unfinished_leases":open_cases,"full_role_gaps":row_gaps,
            "direct_projection":cli_result,"contract_in_candidate":contract_bound,
            "full_ready_for_existing_audit":contract_bound and not open_cases and not row_gaps and
                 cli_result["ALL_CLI_USER_JOURNEYS_PASS"] and all(done.get(s)=="PASS" for s in required),
            "FULL_USER_E2E_PASS":False,"release_pass":False}

def trace_draft(root):
    """Actual Direct receipt projection for A-016 review; no fabricated AI trace."""
    meta=read_campaign(root); book=companion.read(root); rows={r["SCENARIO_ID"]:r for r in read_tsv(root)}
    out=[]
    for fid,form in book["plan"]["commands"].items():
        owner=form["primary"]; sid=DA_OWNER.get(owner,owner)
        row=rows[sid]
        for cell in form["cells"]:
            proof=book["results"][fid].get(cell,{"result":"UNASSIGNED"})
            out.append({"form_id":fid,"form":form["form"],"platform_or_role":cell,
                "recorded_primary":owner,"canonical_scenario_candidate":sid,
                "use_case_candidate":row["USE_CASE_ID"],"direct_result":proof["result"],
                "direct_evidence":proof.get("evidence"),"direct_receipt_sha256":proof.get("receipt_sha256"),
                "actual_command":proof.get("command"),"observed_target":proof.get("target"),
                "discovery_source":"REVIEW_REQUIRED","retained_ai_mcp_result":"REVIEW_REQUIRED",
                "notice":"Auditor must verify actual discovery, same state and applicable actual AI proof; not canonical PASS trace"})
    return {"run_id":root.name,"source_head":meta["source_head"],"forms":out,"review_required":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["init","checkpoint","finish","scope-out","trace-draft","status"])
    p.add_argument("--run-root",required=True,type=Path);p.add_argument("--source-head",default="")
    p.add_argument("--pass-name",choices=["PASS1","PASS2"]);p.add_argument("--extended-soak",action="store_true")
    for n in ("scenario-id","use-case-id","cleanup","cleanup-evidence","reason","ai-receipt","direct-receipt","scope-receipt"):p.add_argument("--"+n,default="")
    a=p.parse_args();root=life.safe_root(a.run_root)
    try:
        if a.action=="init":out=init(root,a.source_head,a.pass_name,hosts.load(),a.extended_soak)
        elif a.action=="checkpoint":out=checkpoint(root)
        elif a.action=="finish":out=finish(root,a.scenario_id,a.use_case_id,a.cleanup,a.cleanup_evidence,a.reason,a.ai_receipt,a.direct_receipt)
        elif a.action=="scope-out":out=scope_out(root,a.scenario_id,a.use_case_id,a.scope_receipt,a.cleanup_evidence)
        elif a.action=="trace-draft":out=trace_draft(root)
        else:out=status(root)
        print(json.dumps(out,ensure_ascii=False))
    except (ValueError,OSError,KeyError,TypeError) as exc:p.exit(2,"FULL_E2E_CAMPAIGN_ERROR: "+str(exc)+"\n")
if __name__=="__main__":main()
