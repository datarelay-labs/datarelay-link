#!/usr/bin/env python3
"""Ledger of command variants and AI administration cells for one CLI run.

The criterion ledger answers "did the user journeys work". This ledger answers
"was every public command, option and refusal used", and it holds DA-01..DA-10.
It never runs a product command and never turns a missing receipt into a PASS.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
from pathlib import Path
import re

import cli_only_e2e_inventory as cli
import e2e_execution_plan as execution
import e2e_host_inventory as registry
import e2e_scenario_lifecycle as life
import generate_cli_e2e_execution_matrix as matrix
from e2e_candidate_identity import bound_installed_head

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "lib/frp_cli_final_commands.json"
REFERENCE = ROOT / "docs/CLI_REFERENCE.md"
RUNBOOK = ROOT / "docs/CLI_E2E_FINISH_FIRST_RUNBOOK.md"
VERBS = ("show", "set", "unset", "test", "system", "menu", "help", "exit")
# These ask only in a terminal; '--yes' must not answer them.
TERMINAL_ONLY = {"system restore", "system update rollback", "system uninstall"}
JSON_PATHS = {"system version", "system revisions", "system certificate status",
              "system certificate remote-service status"}


def documented(paths):
    """Command lines of the public reference, by catalog path."""
    found = {}
    text = REFERENCE.read_text(encoding="utf-8").split("## 18.")[0]
    for block in re.findall(r"```(?:text|bash)\n(.*?)```", text, re.S):
        for line in block.splitlines():
            words = re.sub(r"^(?:drlink>|drlink)\s+", "", line.strip()).split()
            if len(words) < 2 or words[0] not in VERBS:
                continue
            path = next((" ".join(words[:n]) for n in range(len(words), 0, -1) if " ".join(words[:n]) in paths), None)
            if path:
                found.setdefault(path, []).append(" ".join(words))
    return found


def variants():
    """Every public path with its forms, options, output and refusals."""
    public = [r for r in json.loads(CATALOG.read_text(encoding="utf-8")) if not r.get("hidden")]
    reference = documented({" ".join(r["path"]) for r in public})
    out = {}
    for row in public:
        path = " ".join(row["path"])
        forms = {}

        def add(kind, text):
            forms.setdefault((kind, text), None)
        for text in [path, *row.get("examples", []), *reference.get(path, [])]:
            add("use", re.sub(r"\s+", " ", text.strip()))
        for arg in row.get("args", []):
            for value in arg["complete"] if isinstance(arg.get("complete"), list) else []:
                add("value", f"{path} … {value}")
        for field, values in (row.get("tail_fields") or {}).items():
            for value in values if isinstance(values, list) else [""]:
                add("field", f"{path} … {field} {value}".rstrip())
        for flag in row.get("flags", []):
            if not flag.get("hidden"):
                add("flag", f"{path} {flag['name']}")
        if path.startswith("show ") or path in JSON_PATHS:
            add("json", f"{path} --json: answer, and refusal with the same form")
        if row.get("confirmation", "none") != "none":
            add("confirm", f"{path}: default No and end of input change nothing")
            add("confirm", f"{path}: " + ("--yes is refused, a terminal is required" if path in TERMINAL_ONLY
                                          else "--yes answers, an inherited variable does not"))
        add("help", f"{path} ?, help and Tab show the form and change nothing")
        if row["roles"] in {"server", "client"}:
            add("refuse", f"{path} on the wrong role: exit code 1 and where to run it")
        if path.split()[0] not in {"menu", "exit", "help"}:
            add("refuse", f"{path} with an unknown word: exit code 2 and the right form")
        cells = {"server": ["server"], "client": ["linux", "windows", "macos"],
                 "any": ["server", "linux", "windows", "macos"]}[row["roles"]]
        for number, (kind, text) in enumerate(forms, 1):
            form_id = f"{path.replace(' ', '.')}#{number:02d}"
            # Wrong-context proof must be observed on the *opposite* role.
            # Keeping the allowed-role cells for this negative was impossible
            # to satisfy truthfully and risked 118 mislabeled form outcomes.
            actual_cells = cells
            if kind == "refuse" and text.endswith("on the wrong role: exit code 1 and where to run it"):
                actual_cells = ["linux","windows","macos"] if row["roles"]=="server" else ["server"]
            out[form_id] = {"path": path, "kind": kind, "form": text, "cells": actual_cells,
                            "owner": matrix.command_owner(path, row["category"])}
    return out


def ai_cells():
    rows = re.findall(r"(?m)^\| (DA-\d{2}) \| (.+?) \| (.+?) \|$", RUNBOOK.read_text(encoding="utf-8"))
    if [r[0] for r in rows] != [f"DA-{n:02d}" for n in range(1, 11)]:
        raise ValueError("runbook must define DA-01..DA-10 once each")
    return {sid: {"goal": goal, "oracle": oracle} for sid, goal, oracle in rows}


def ledger(root):
    return cli.safe_root(root) / "ledger/companion.json"


def _digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def initialize(root, source_head, *, extended_soak=False, host_inventory=None):
    """Start one run: criteria, command variants and AI administration cells."""
    if host_inventory is None:
        raise ValueError("an all-CLI run needs the owner-private host inventory")
    known = set().union(*[execution.host_cells(h) for h in
                          registry.assigned(host_inventory, {"agent", "native-agent"})]) | {"server"}
    commands = variants()
    cells = ai_cells()
    cli.initialize(root, cli.CANONICAL.read_text(encoding="utf-8"), source_head, extended_soak=extended_soak,
                   host_inventory=host_inventory, extra_ids=sorted(cells))
    plan = {"commands": commands, "ai": cells}
    results = {k: {c: {"result": "NOT_RUN"} for c in v["cells"] if c in known} for k, v in commands.items()}
    results.update({k: {"server": {"result": "NOT_RUN"}} for k in cells})
    cli.write_json_atomic(ledger(root), {"source_head": source_head, "plan": plan, "plan_sha256": _digest(plan),
                          "results": results, "attempts": []})
    return ledger(root)


def read(root):
    data = json.loads(ledger(root).read_text(encoding="utf-8"))
    if _digest(data["plan"]) != data["plan_sha256"]:
        raise ValueError("frozen companion plan changed")
    receipts = {(i["evidence"], i["receipt_sha256"]) for cells in data["results"].values()
                for i in cells.values() if i["result"] == "PASS"}
    if any(life.evidence(root, name)["sha256"] != digest for name, digest in receipts):
        raise ValueError("companion evidence changed")
    return data


def _cells_of(root, target):
    hosts = {h["ssh_alias"]: h for h in registry.load(cli.safe_root(root) / "ledger/host-inventory.json")["hosts"]}
    out = set()
    for alias in target.split(";"):
        row = hosts.get(alias)
        if row is None:
            raise ValueError("target is not in the frozen inventory: " + alias)
        out |= {"server"} if row["role"] == "server" else execution.host_cells(row)
    return out


def _stage_record(root, data, chosen, scenario, *, result, target, installed_head, command, evidence, reason="", receipts, lease_state=None):
    """Stage an actual reviewed form disposition; never writes the ledger."""

    if not chosen:
        raise ValueError("no planned form matches")
    if any(k.startswith("DA-") for k in chosen) and chosen != [scenario]:
        raise ValueError("record one DA cell under its own lease")
    if result not in {"PASS", "FAIL"} | cli.BLOCKED:
        raise ValueError("result must be PASS, FAIL or a proven blocker")
    if result in cli.BLOCKED:
        cli.blocker(reason)
    elif result == "FAIL" and not reason:
        raise ValueError("a failure needs what was expected and what happened")
    if not command:
        raise ValueError("record the command that was typed")
    lease=(life.require_active_snapshot(lease_state,scenario,target.split(";"))
           if lease_state is not None else life.require_active(root,scenario,target.split(";")))
    if result == "PASS":
        if lease and lease.get("observe_only"):
            raise ValueError("observation-only lease cannot qualify command form")
        bound_installed_head(ROOT, data["source_head"], installed_head)
    if evidence not in receipts:
        receipts[evidence] = life.evidence(root,evidence)
    receipt = receipts[evidence]
    proven = _cells_of(root, target)
    entry = {"result": result, "target": target, "installed_head": installed_head, "command": command,
             "evidence": evidence, "receipt_sha256": receipt["sha256"], "reason": reason,
             "scenario": scenario, "recorded_utc": cli.utc_now()}
    changed = []
    for form in chosen:
        for name, old in data["results"][form].items():
            if name not in proven or old["result"] == "PASS":
                continue
            if result == "PASS" and old["result"] == "FAIL" and not reason.startswith(cli.RETEST):
                raise ValueError("a later PASS does not remove an observed failure: " + form)
            data["results"][form][name] = entry
            changed.append(f"{form}@{name}")
    if not changed:
        raise ValueError("target proves no open platform of these forms")
    data["attempts"].append(dict(entry, forms=changed))
    return changed


@cli.serialized
def record(root, selector, scenario, *, result, target, installed_head, command, evidence, reason=""):
    """Legacy single-action interface; existing semantics preserved."""
    data=read(root)
    chosen=[k for part in selector.split(",") for k in data["results"] if fnmatch.fnmatchcase(k,part)]
    changed=_stage_record(root,data,chosen,scenario,result=result,target=target,installed_head=installed_head,
                          command=command,evidence=evidence,reason=reason,receipts={})
    cli.write_json_atomic(ledger(root),data)
    return changed


@cli.serialized
def record_forms_batch(root, records):
    """Atomic explicit form/target records. No wildcard or multi-host claims."""
    if not isinstance(records,list) or not 1<=len(records)<=256:
        raise ValueError("form batch must have 1..256 explicit records")
    data=read(root); receipts={}; seen=set(); changed=[]
    required={"form_id","scenario","result","target","installed_head","command","evidence","reason"}
    with life.transaction(root) as (lease_state,_):
        for rec in records:
            if not isinstance(rec,dict) or set(rec)!=required or not all(isinstance(v,str) for v in rec.values()):
                raise ValueError("form record requires exact named string fields")
            fid=rec["form_id"]; target=rec["target"]
            if fid not in data["results"] or ";" in target or not target:
                raise ValueError("exact form ID and one actual target required (no wildcard)")
            key=(fid,target)
            if key in seen: raise ValueError("duplicate form/target in batch")
            seen.add(key)
            changed.extend(_stage_record(root,data,[fid],**{k:v for k,v in rec.items() if k!="form_id"},receipts=receipts,lease_state=lease_state))
        for name,receipt in receipts.items():
            if life.evidence(root,name)!=receipt: raise ValueError("receipt changed during batch")
        cli.write_json_atomic(ledger(root),data)
    return changed


@cli.serialized
def close(root, sid, cleanup, cleanup_evidence):
    """End the lease of one DA cell after its result is recorded."""
    data = read(root)
    if sid not in data["plan"]["ai"]:
        raise ValueError("only DA cells are closed here")
    item = data["results"][sid]["server"]
    if item["result"] == "NOT_RUN":
        raise ValueError("record the result first, or suspend the cell")
    return life.close(root, sid, item["result"], cleanup, cleanup_evidence, item["reason"])


def summary(root):
    data = read(root)

    def count(names):
        states = [c["result"] for k in names for c in data["results"][k].values()]
        return {"required": len(states), "PASS": states.count("PASS"), "FAIL": states.count("FAIL"),
                "BLOCKED": sum(s in cli.BLOCKED for s in states), "NOT_RUN": states.count("NOT_RUN")}
    commands, cells = count(data["plan"]["commands"]), count(data["plan"]["ai"])
    rows, plan = cli.read_ledger(root), cli.read_criteria(root)
    base = cli.summary(rows, plan)
    with life.transaction(root, audit=True) as (state, _):
        open_leases = sorted(state["sessions"]) + sorted(state.get("suspended", {})) + sorted(state["quarantine"])
    unassigned = sorted(plan.get("platforms_not_assigned", {}))
    cli_only = base["ALL_APPLICABLE_CLI_E2E_PASS"] and not open_leases and not unassigned
    missing_forms={fid:sorted(set(row["cells"])-set(data["results"][fid]))
                   for fid,row in data["plan"]["commands"].items()
                   if set(row["cells"])-set(data["results"][fid])}
    clean = all(c["PASS"] == c["required"] for c in (commands, cells)) and not missing_forms
    return {"CLI_ONLY_E2E_PASS": cli_only, "ALL_CLI_USER_JOURNEYS_PASS": cli_only and clean,
            "FULL_USER_E2E_PASS": False, "commands": commands, "ai_administration": cells,
            "open_leases": open_leases, "platforms_not_assigned": unassigned,
            "form_platforms_not_assigned": missing_forms}


def remaining(root, path=""):
    data = read(root)
    out = []
    for form, cells in data["results"].items():
        left = [n for n, c in cells.items() if c["result"] != "PASS"]
        row = data["plan"]["commands"].get(form) or data["plan"]["ai"][form]
        if left and (not path or row.get("path", form).startswith(path)):
            out.append({"id": form, "form": row.get("form") or row["goal"], "owner": row.get("owner", form), "open": left})
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["init", "record", "close", "remaining", "summary", "catalog"])
    p.add_argument("--run-root", type=Path)
    p.add_argument("--source-head", default="")
    p.add_argument("--extended-soak", action="store_true")
    p.add_argument("--id", default="", help="form id, comma list or pattern such as 'show.status#*'")
    p.add_argument("--path", default="", help="filter for remaining")
    for name in ("scenario-id", "result", "target", "installed-head", "actual-command", "evidence",
                 "reason", "cleanup", "cleanup-evidence"):
        p.add_argument("--" + name, default="")
    a = p.parse_args()
    if a.action != "catalog" and not a.run_root:
        p.error(a.action + " needs --run-root")
    try:
        if a.action == "catalog":
            rows = variants()
            out = {"paths": len({v["path"] for v in rows.values()}), "forms": len(rows),
                   "form_platform_cells": sum(len(v["cells"]) for v in rows.values()), "ai_cells": len(ai_cells())}
        elif a.action == "init":
            out = str(initialize(a.run_root, a.source_head, extended_soak=a.extended_soak, host_inventory=registry.load()))
        elif a.action == "record":
            out = record(a.run_root, a.id, a.scenario_id, result=a.result, target=a.target, installed_head=a.installed_head,
                         command=a.actual_command, evidence=a.evidence, reason=a.reason)
        elif a.action == "close":
            out = close(a.run_root, a.id, a.cleanup, a.cleanup_evidence)
        elif a.action == "remaining":
            out = remaining(a.run_root, a.path)
        else:
            out = summary(a.run_root)
        print(json.dumps(out, indent=1, ensure_ascii=False))
    except (ValueError, OSError, KeyError) as exc:
        p.exit(2, "CLI_E2E_COMPANION_ERROR: %s\n" % exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
