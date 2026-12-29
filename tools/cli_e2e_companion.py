#!/usr/bin/env python3
"""Ledger of command variants and AI administration cells for one CLI run.

The criterion ledger answers "did the user journeys work". This ledger answers
"was every public command, option and refusal used", and it holds DA-01..DA-10.
It never runs a product command and never turns a missing receipt into a PASS.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
from pathlib import Path
import re

import cli_only_e2e_inventory as cli
import e2e_execution_plan as execution
import e2e_host_inventory as registry
import e2e_proof as proofs
import e2e_scenario_lifecycle as life
import generate_cli_e2e_execution_matrix as matrix
from e2e_candidate_identity import bound_installed_head

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "lib/frp_cli_final_commands.json"
REFERENCE = ROOT / "docs/CLI_REFERENCE.md"
RUNBOOK = ROOT / "docs/FULL_USER_E2E_RUNBOOK.md"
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
            add("refuse", f"{path} with an unknown word or option: exit code 2 and the right form")
        cells = {"server": ["server"], "client": ["linux", "windows", "macos"],
                 "any": ["server", "linux", "windows", "macos"]}[row["roles"]]
        for number, (kind, text) in enumerate(forms, 1):
            form_id = f"{path.replace(' ', '.')}#{number:02d}"
            # A wrong-role refusal is seen on the other role only.
            wrong_role = kind == "refuse" and "on the wrong role" in text
            if wrong_role:
                shown_on = ["linux", "windows", "macos"] if row["roles"] == "server" else ["server"]
            else:
                shown_on = cells
            out[form_id] = {"path": path, "kind": kind, "form": text, "cells": shown_on,
                            "owner": matrix.command_owner(path, row["category"]),
                            "primary": "O-012" if wrong_role else "U-013" if kind in {"help", "refuse", "json"}
                            else matrix.form_owner(path, text)}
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


def initialize(root, source_head, *, extended_soak=False, host_inventory=None, proof=False, ai_criteria=None, more_ids=()):
    """Start one run: criteria, command variants and AI administration cells."""
    if host_inventory is None:
        raise ValueError("an all-CLI run needs the owner-private host inventory")
    known = set().union(*[execution.host_cells(h) for h in
                          registry.assigned(host_inventory, {"agent", "native-agent"})]) | {"server"}
    commands = variants()
    cells = ai_cells()
    cli.initialize(root, cli.CANONICAL.read_text(encoding="utf-8"), source_head, extended_soak=extended_soak,
                   host_inventory=host_inventory, extra_ids=sorted(cells) + sorted(more_ids), proof=proof, ai_criteria=ai_criteria)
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
        out |= {"server"} if row["role"] in proofs.SERVERS else execution.host_cells(row)
    return out


def _stage(root, data, fid, entry, cells):
    """Put one result on the open cells of one form. Never writes the ledger."""
    changed = []
    for name in cells:
        old = data["results"][fid].get(name)
        if old is None or (old["result"] == "PASS" and entry["result"] not in {"FAIL"}):
            continue
        if entry["result"] == "PASS" and old["result"] == "FAIL" and not entry["reason"].startswith(cli.RETEST):
            raise ValueError("a later PASS does not remove an observed failure: " + fid)
        data["results"][fid][name] = entry
        changed.append(f"{fid}@{name}")
    return changed


def _stage_record(root, data, chosen, scenario, *, result, target, installed_head, command, evidence, reason="",
                  receipts, lease_state=None):
    """Check and stage one reviewed result; never writes the ledger."""
    if not chosen:
        raise ValueError("no planned form matches")
    if any(k.startswith("DA-") for k in chosen) and chosen != [scenario]:
        raise ValueError("record one DA cell under its own lease")
    if result not in {"PASS", "FAIL"} | cli.BLOCKED:
        raise ValueError("result must be PASS, FAIL or a proven blocker")
    if result == "PASS" and (len(chosen) != 1 or ";" in target):
        raise ValueError("a PASS names one exact form and one host; a pattern proves nothing")
    if result in cli.BLOCKED:
        cli.blocker(reason)
    elif result == "FAIL" and not reason:
        raise ValueError("a failure needs what was expected and what happened")
    if not command:
        raise ValueError("record the command that was typed")
    lease = (life.require_active_snapshot(lease_state, scenario, target.split(";"))
             if lease_state is not None else life.require_active(root, scenario, target.split(";")))
    if result == "PASS":
        if lease and lease.get("observe_only"):
            raise ValueError("observation-only lease cannot qualify command form")
        if proofs.required(root):
            proof = proofs.load_proof(root, evidence, lease_state)
            if proof["installed_head"] != installed_head:
                raise ValueError("the proof was made on another installed Source HEAD")
            if chosen[0].startswith("DA-"):
                if proof["scenario"] != scenario:
                    raise ValueError("a DA cell needs a proof of its own lease")
                steps = {n: proofs.load_proof(root, n, lease_state) for n in data.get("steps", {}).get(scenario, {})}
                if any(p["digest"] != data["steps"][scenario][n] for n, p in steps.items()):
                    raise ValueError("a proof of an earlier step changed")
                short = proofs.shortfall(scenario, list({**steps, evidence: proof}.values()))
                if short:
                    raise ValueError("required repetitions are missing: " + "; ".join(short))
            elif not any(f == chosen[0] and a == target for f, _, a in proofs.forms_shown(root, proof, {chosen[0]: data["plan"]["commands"][chosen[0]]})):
                raise ValueError("the typed commands of this proof do not show the form: " + chosen[0])
        if ("head", installed_head) not in receipts:
            bound_installed_head(ROOT, data["source_head"], installed_head)
            receipts["head", installed_head] = True
    if evidence not in receipts:
        receipts[evidence] = life.evidence(root, evidence)
    entry = {"result": result, "target": target, "installed_head": installed_head, "command": command,
             "evidence": evidence, "receipt_sha256": receipts[evidence]["sha256"], "reason": reason,
             "scenario": scenario, "recorded_utc": cli.utc_now()}
    proven = _cells_of(root, target)
    changed = [c for form in chosen for c in _stage(root, data, form, entry, [n for n in data["results"][form] if n in proven])]
    if not changed:
        raise ValueError("target proves no open platform of these forms")
    data["attempts"].append(dict(entry, forms=changed))
    return changed


@cli.serialized
def record(root, selector, scenario, *, result, target, installed_head, command, evidence, reason=""):
    """One result. A pattern is allowed for a failure or a proven blocker, never for a PASS."""
    data = read(root)
    chosen = [k for part in selector.split(",") for k in data["results"] if fnmatch.fnmatchcase(k, part)]
    changed = _stage_record(root, data, chosen, scenario, result=result, target=target, installed_head=installed_head,
                            command=command, evidence=evidence, reason=reason, receipts={})
    cli.write_json_atomic(ledger(root), data)
    return changed


@cli.serialized
def record_forms_batch(root, records):
    """Atomic explicit form/target records. No wildcard or multi-host claims."""
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ValueError("form batch must have 1..256 explicit records")
    data, receipts, seen, changed = read(root), {}, set(), []
    required = {"form_id", "scenario", "result", "target", "installed_head", "command", "evidence", "reason"}
    with life.transaction(root) as (lease_state, _):
        for rec in records:
            if not isinstance(rec, dict) or set(rec) != required or not all(isinstance(v, str) for v in rec.values()):
                raise ValueError("form record requires exact named string fields")
            fid, target = rec["form_id"], rec["target"]
            if fid not in data["results"] or ";" in target or not target:
                raise ValueError("exact form ID and one actual target required (no wildcard)")
            if (fid, target) in seen:
                raise ValueError("duplicate form/target in batch")
            seen.add((fid, target))
            changed.extend(_stage_record(root, data, [fid], **{k: v for k, v in rec.items() if k != "form_id"},
                                         receipts=receipts, lease_state=lease_state))
        _unchanged(root, receipts)
        cli.write_json_atomic(ledger(root), data)
    return changed


def _unchanged(root, receipts):
    for name, receipt in receipts.items():
        if isinstance(name, str) and life.evidence(root, name)["sha256"] != (receipt if isinstance(receipt, str) else receipt["sha256"]):
            raise ValueError("receipt changed during batch")


@cli.serialized
def apply(root, name, criteria, *, result="PASS", reason="", failed_forms=()):
    """Use one proof for all criteria it names and for every command form that its steps show.

    Safe to repeat: after a stop between the two ledgers the same call adds only
    what is missing. A failure is recorded for the named criteria and forms only.
    """
    data, plan, rows = read(root), cli.read_criteria(root), cli.read_ledger(root)
    if not proofs.required(root):
        raise ValueError("this run was started without proof receipts; use its own record commands")
    if result not in {"PASS", "FAIL"}:
        raise ValueError("a proof shows a PASS or a FAIL; record a blocker with its reason instead")
    if result == "FAIL" and not reason:
        raise ValueError("a failure needs what was expected and what happened")
    unknown = [f for f in failed_forms if f not in data["results"]]
    if unknown:
        raise ValueError("unknown form: " + ", ".join(unknown))
    receipts, done = {}, {"criteria": [], "forms": [], "already": [], "steps": ""}
    with life.transaction(root) as (state, _):
        proof = proofs.load_proof(root, name, state)
        bound_installed_head(ROOT, data["source_head"], proof["installed_head"])
        receipts["head", proof["installed_head"]] = True
        hosts = ";".join(sorted(proof["observed"]))
        typed = "; ".join(dict.fromkeys(s["typed"] for s in proof["steps"]))[:400]
        for cid in criteria:
            if cid.startswith("DA-"):
                # One step of an AI cell. The cell passes with its own record after its last step.
                if cid != proof["scenario"]:
                    raise ValueError("a DA cell needs a proof of its own lease")
                data.setdefault("steps", {}).setdefault(cid, {})[name] = proof["digest"]
                done["steps"] = cid
                continue
            if cid not in plan["results"]:
                raise ValueError("unknown criterion: " + cid)
            item, targets = plan["results"][cid], hosts
            if item.get("cells"):
                agents = [a for a in sorted(proof["observed"]) if _cells_of(root, a) & set(item["cells"])]
                if not agents:
                    raise ValueError("no host of this proof has a platform of " + cid)
                targets = ";".join(agents)
            if any(a["evidence"] == name and a["receipt_sha256"] == proof["digest"] and a["result"] == result for a in item.get("attempts", [])):
                done["already"].append(cid)
                continue
            if result == "PASS" and item["result"] == "PASS":
                # A further repetition of a criterion that already has all platforms.
                proofs.usable_for(proof, cid, targets)
                item["attempts"].append({"result": "PASS", "evidence": name, "receipt_sha256": proof["digest"], "target": targets,
                                         "installed_head": proof["installed_head"], "command": typed, "reason": reason,
                                         "recorded_utc": cli.utc_now(), "cells": []})
            else:
                cli._stage_criterion(root, plan, rows, cid, result=result, installed_head=proof["installed_head"], target=targets,
                                     command=typed, evidence=name, reason=reason, receipts=receipts, lease_state=state)
            done["criteria"].append(cid)
        entry = {"installed_head": proof["installed_head"], "command": typed, "evidence": name, "receipt_sha256": proof["digest"],
                 "scenario": proof["scenario"], "recorded_utc": cli.utc_now()}
        for fid, cell, alias in proofs.forms_shown(root, proof, data["plan"]["commands"]):
            if fid in failed_forms or cell not in data["results"][fid] or data["results"][fid][cell]["result"] == "FAIL":
                continue
            done["forms"] += _stage(root, data, fid, dict(entry, result="PASS", target=alias, reason=reason if result == "PASS" else ""), [cell])
        for fid in failed_forms:
            for alias in sorted({s["on"] for s in proof["steps"]}):
                done["forms"] += _stage(root, data, fid, dict(entry, result="FAIL", target=alias, reason=reason or "form did not behave as planned"),
                                        [c for c in _cells_of(root, alias) if c in data["results"][fid]])
        if done["forms"]:
            data["attempts"].append(dict(entry, result=result, target=hosts, reason=reason, forms=done["forms"]))
        if life.evidence(root, name)["sha256"] != proof["digest"]:
            raise ValueError("receipt changed during batch")
        cli.write_json_atomic(cli.criterion_path(root), plan)
        cli.write_json_atomic(ledger(root), data)
    return done


def probe(root, scenario, alias, name, installed_head, limit=40, again=False):
    """Type the open mechanical forms of one leased host and record those that behave as planned.

    Help, Tab, refusals and JSON output only: these read or must be refused. A
    form that did not behave is listed for review and stays open; it is typed
    again only on request, so that it does not slow down every later part.
    """
    seen_path = life.safe_root(root) / ("ledger/probe-review-%s.json" % alias)
    seen = set(json.loads(seen_path.read_text(encoding="utf-8"))) if seen_path.exists() else set()
    data = read(root)
    kind = _cells_of(root, alias)
    commands, folder = data["plan"]["commands"], str(Path(name).with_suffix(""))
    open_rows = [(fid, row, cell) for fid, row in commands.items() for cell in row["cells"]
                 if cell in kind and data["results"][fid].get(cell, {}).get("result") == "NOT_RUN" and proofs.probe_lines(row, commands)]
    waiting = sorted({"%s@%s" % (fid, cell) for fid, _, cell in open_rows} & seen)
    if not again:
        open_rows = [r for r in open_rows if "%s@%s" % (r[0], r[2]) not in seen]
    open_rows = open_rows[:limit]
    if not open_rows:
        return {"open": 0, "review": waiting}
    with life.transaction(root) as (state, _):
        busy = len(state["sessions"]) > 1
    proofs.require_lease(root, scenario, [alias])
    start, number, tabs = life.now(), 1, []
    steps = [proofs.run_step(root, alias, "system version", folder, number)]
    if not installed_head or installed_head not in (life.safe_root(root) / steps[0]["output"]).read_text(encoding="utf-8"):
        raise ValueError("the host runs another Source HEAD; read its 'system version'")
    lines = [line for _, row, _ in open_rows for line in proofs.probe_lines(row, commands)]
    with concurrent.futures.ThreadPoolExecutor(execution.PROBE_SESSIONS) as pool:
        def typed(job):
            proofs.require_lease(root, scenario, [alias])
            return proofs.run_step(root, alias, job[1], folder, job[0])
        steps += pool.map(typed, enumerate(lines, number + 1))
    number += len(lines)
    tabs += [row["path"] for _, row, _ in open_rows if row["kind"] == "help"]
    if tabs:
        steps += proofs.tab_steps(root, alias, tabs, folder, number + 1)
    proofs.save(root, name, {"scenario": scenario, "installed_head": installed_head, "persona": "operator",
                             "start_state": "installed candidate, no change made", "variant": "shell commands and Tab", "found_by": "DOC-RECONCILIATION",
                             "context": "contention" if busy else "idle", "repeat": {"kind": "read", "index": 1}, "steps": steps,
                             "observed": {alias: "%d commands answered or refused" % len(steps)},
                             "final_state": "read or refused, nothing applied", "started_utc": start, "ended_utc": life.now()})
    got = apply(root, name, [])
    asked = {"%s@%s" % (fid, cell) for fid, _, cell in open_rows}
    life.atomic(seen_path, sorted((seen | asked) - set(got["forms"])))
    seconds = sum(s.get("seconds", 0) for s in steps)
    return {"recorded": len(got["forms"]), "review": sorted(asked - set(got["forms"])), "commands": len(steps), "seconds": round(seconds, 1)}


@cli.serialized
def close(root, sid, cleanup, cleanup_evidence):
    """End the lease of one DA cell after its result is recorded."""
    data = read(root)
    if sid not in data["plan"]["ai"]:
        raise ValueError("only DA cells are closed here")
    item = data["results"][sid]["server"]
    if item["result"] == "NOT_RUN":
        raise ValueError("record the result first, or suspend the cell")
    if cli.campaign(root):
        forms = {f: v for f, v in data["plan"]["commands"].items() if v["primary"] == sid}
        cells = {"%s@%s" % (f, c): data["results"][f].get(c, {}).get("result", "NOT_RUN") for f, v in forms.items() for c in v["cells"]}
        left = sorted(c for c, r in cells.items() if r == "NOT_RUN" or item["result"] == "PASS" and r != "PASS")
        if left:
            raise ValueError("%d command forms of this cell are open or did not pass, first: %s" % (len(left), left[0]))
    return life.close(root, sid, item["result"], cleanup, cleanup_evidence, item["reason"], owner="da")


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
            out = str(initialize(a.run_root, a.source_head, extended_soak=a.extended_soak, host_inventory=registry.load(), proof=True))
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
