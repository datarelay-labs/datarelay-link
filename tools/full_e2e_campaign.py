#!/usr/bin/env python3
"""One Full User E2E campaign: Direct CLI work and AI client work in one run.

Direct work uses the criterion and command ledgers unchanged. This tool adds the
ledger of the AI roles and derives the canonical 116 rows, the command trace and
the counts from the ledgers. Nobody types a scenario verdict. It never contacts
a host and never declares a product or release PASS: the release gate does.
"""
from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess

import cli_e2e_companion as companion
import cli_e2e_mission_plan as missions
import cli_only_e2e_inventory as cli
import e2e_execution_plan as execution
import e2e_host_inventory as registry
import e2e_proof as proofs
import e2e_scenario_lifecycle as life
import generate_full_user_e2e_inventory as full
from e2e_candidate_identity import bound_installed_head

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "docs/FULL_E2E_AI_CRITERIA.md"
GATE = ROOT / "scripts/check-pre-release-exhaustive-gates.py"
FIELDS = ("SCENARIO_ID", "USE_CASE_ID", "APPLICABLE", "MANDATORY", "DIRECT_RESULT", "RETAINED_AI_MCP_REQUIRED",
          "RETAINED_AI_MCP_RESULT", "FINAL_RESULT", "BLOCK_REASON", "EVIDENCE")
FINDING_FIELDS = ("FINDING_ID", "SEVERITY", "USER_BLOCKING", "STATUS", "CLASSIFICATION", "SURFACE", "EVIDENCE")
TRACE_FIELDS = ("PUBLIC_CLI_COMMAND_OR_VARIANT", "DISCOVERY_SOURCE", "USE_CASE_ID", "SCENARIO_ID", "HOST_ROLE", "DIRECT_RESULT",
                "DIRECT_EVIDENCE", "RETAINED_AI_MCP_RESULT", "RETAINED_AI_MCP_EVIDENCE", "NOT_APPLICABLE_REASON")
SHOWN = {"cli", "allow", "deny", "both", "two", "refused", "seen"}
PLATFORMS = {"linux", "windows", "macos", "server"}
# The AI administration cells are the Direct part of these two scenarios.
DA_OF = {"A-009": ["DA-09"], "A-006": ["DA-%02d" % n for n in (1, 2, 3, 4, 5, 6, 7, 8, 10)]}
FAILED = {"FAIL", "FAIL_PRECONDITION"}
NUMERIC = "PERFORMANCE_NUMERIC_QUALIFICATION=MEASURED_NOT_QUALIFIED"


# --- catalog and files ---------------------------------------------------------
def catalog():
    """Criteria of the AI roles, checked against the scenario lists."""
    out = {}
    for cid, cells, shown, sources, text in re.findall(
            r"(?m)^\| ([UOASCPX]-\d{3}\.[AD]\d{2}) \| ([^|]+) \| ([^|]+) \| ([^|]+) \| (.+) \|$", CATALOG.read_text(encoding="utf-8")):
        if cid in out:
            raise ValueError("duplicate AI criterion: " + cid)
        cells = [] if cells == "-" else list(proofs.CLIENTS) if cells == "clients" else cells.split()
        shown, sources = shown.split(), [] if sources == "-" else sources.split()
        if not set(shown) <= SHOWN or not set(cells) <= PLATFORMS | set(proofs.CLIENTS):
            raise ValueError("unknown cell or kind of proof: " + cid)
        out[cid] = {"cells": cells, "shown": shown, "from": sources, "text": text}
    scenarios = {c.split(".")[0] for c in out}
    if scenarios != set(life.MIXED) | set(cli.EXCLUDED):
        raise ValueError("AI criteria and AI scenarios differ: %s" % sorted(scenarios ^ (set(life.MIXED) | set(cli.EXCLUDED))))
    for sid in cli.EXCLUDED:
        if sid not in DA_OF and sid + ".D01" not in out or sid + ".A01" not in out:
            raise ValueError("a Full-only scenario needs Direct and AI criteria: " + sid)
    if any(s != "*" and s not in scenarios for row in out.values() for s in row["from"]):
        raise ValueError("a proof source is no AI scenario")
    return out


def entry_of(cid):
    """Ledger entry whose lease covers this criterion."""
    sid = cid.split(".")[0]
    return "AI-" + sid if sid in life.MIXED else sid


def sources(row):
    """Entries whose proof this criterion takes besides its own; the DA cells are the Direct work of their scenario."""
    names = sorted(set(life.MIXED) | set(cli.EXCLUDED)) if row["from"] == ["*"] else row["from"]
    return {entry_of(s + ".x") for s in names} | {da for s in names for da in DA_OF.get(s, ())}


def campaign_path(root):
    return cli.safe_root(root) / "ledger/full-campaign.json"


def ai_path(root):
    return cli.safe_root(root) / "ledger/ai-roles.json"


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def read_campaign(root):
    meta = json.loads(campaign_path(root).read_text(encoding="utf-8"))
    source = json.loads((cli.safe_root(root) / "ledger/contract-source.json").read_text(encoding="utf-8"))
    if meta["schema"] != 2 or meta["run_id"] != cli.safe_root(root).name or source["repository_head"] != meta["source_head"] \
            or source["canonical_sha256"] != meta["contract_sha256"]:
        raise ValueError("run identity, candidate or contract changed")
    return meta


def read_ai(root):
    book = json.loads(ai_path(root).read_text(encoding="utf-8"))
    if digest(book["catalog"]) != read_campaign(root)["ai_catalog_sha256"]:
        raise ValueError("frozen AI criteria changed")
    seen = set()
    for item in book["results"].values():
        for cell in item.values():
            key = (cell.get("evidence"), cell.get("receipt_sha256"))
            if cell["result"] == "PASS" and key not in seen:
                if life.evidence(root, key[0])["sha256"] != key[1]:
                    raise ValueError("AI evidence changed: " + key[0])
                seen.add(key)
    return book


def write_table(path, fields, rows):
    text = io.StringIO()
    writer = csv.DictWriter(text, fields, delimiter="\t", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    fresh = path.with_name("." + path.name + ".new")
    fresh.write_text(text.getvalue(), encoding="utf-8")
    fresh.chmod(0o600)
    fresh.replace(path)


def read_table(path, fields):
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        if tuple(reader.fieldnames or ()) != fields:
            raise ValueError("columns changed: " + path.name)
        return list(reader)


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=False)


def mcp_tools(head):
    """Tools that the MCP server of the candidate offers, read from its source."""
    got = git("show", head + ":lib/drlink_mcp_bridge.py")
    for node in ast.parse(got.stdout).body if not got.returncode else ():
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "TOOL_DEFS":
            names = [row.elts[0].value for row in node.value.elts]
            if len(names) == len(set(names)) and names:
                return names
    raise ValueError("the MCP tools of the candidate cannot be read")


# --- start -----------------------------------------------------------------------
def init(root, source_head, pass_name, inventory, extended_soak=False):
    root = cli.safe_root(root)
    if any(root.iterdir()):
        raise ValueError("use a new empty private directory; a run is never converted")
    if pass_name not in ("PASS1", "PASS2") or inventory is None or not cli.HEAD_RE.fullmatch(source_head):
        raise ValueError("exact candidate, PASS1 or PASS2 and the private host inventory are required")
    if git("cat-file", "-e", source_head + "^{commit}").returncode:
        raise ValueError("the candidate commit is not in this repository")
    text = cli.CANONICAL.read_text(encoding="utf-8")
    criteria = catalog()
    scenarios = {r["SCENARIO_ID"]: r["HEADING"] for r in full.parse_scenarios(text)}
    meta = {"schema": 2, "run_id": root.name, "source_head": source_head, "pass_name": pass_name, "started_utc": life.now(),
            "contract_sha256": hashlib.sha256(text.encode()).hexdigest(), "extended_soak": bool(extended_soak),
            "scenarios": scenarios, "use_cases": missions.build()["scenario_owner"], "ai_catalog_sha256": digest(criteria), "scoped_out": {}}
    (root / "ledger").mkdir(mode=0o700)
    life.atomic(campaign_path(root), meta)
    companion.initialize(root, source_head, extended_soak=extended_soak, host_inventory=inventory, proof=True,
                         ai_criteria={c: v["text"] for c, v in criteria.items()}, more_ids=life.AI_PARTS)
    life.atomic(ai_path(root), {"catalog": criteria, "attempts": [], "clients": {}, "rows": {},
                                "tools": {t: "" for t in mcp_tools(source_head)}, "late_failures": [],
                                "results": {c: {n: {"result": "NOT_RUN"} for n in v["cells"] or ["any"]} for c, v in criteria.items()}})
    write_table(root / "ledger/findings.tsv", FINDING_FIELDS, [])
    checkpoint(root)
    return {k: meta[k] for k in ("run_id", "source_head", "pass_name", "contract_sha256")}


# --- AI roles ----------------------------------------------------------------------
def shows(kinds, calls):
    """What the claimed calls lack for this kind of proof, or an empty text."""
    results = {c["result"] for c in calls}
    allowed = [c for c in calls if c["result"] == "ALLOW"]
    for kind in kinds:
        if kind in {"allow", "both"} and not allowed:
            return "an allowed call in the access log"
        if kind in {"deny", "both"} and "DENY" not in results:
            return "a refused call in the access log"
        if kind == "refused" and "REFUSED" not in results:
            return "a request that was refused at login"
        if kind == "two" and len({c["identity"] for c in calls if c["result"] != "REFUSED"}) < 2:
            return "calls of two identities"
    return ""


def cells_shown(root, row, proof, calls):
    """Cells of one criterion that this proof covers."""
    if not row["cells"]:
        return ["any"]
    if row["cells"][0] in proofs.CLIENTS:
        return [proof["client"]["name"]] if proof["client"]["name"] in row["cells"] else []
    hosts = {h["ssh_alias"]: h for h in registry.load(cli.safe_root(root) / "ledger/host-inventory.json")["hosts"]}
    kinds = {}
    for alias in {c.get("on") for c in calls} | (set(proof["observed"]) if row["shown"] == ["seen"] else set()):
        if alias in hosts and alias in proof["observed"]:
            for cell in {"server"} if hosts[alias]["role"] in proofs.SERVERS else execution.host_cells(hosts[alias]):
                kinds.setdefault(cell, set()).add(alias)
    return [c for c in row["cells"] if c in kinds and
            (row["shown"] == ["seen"] or not shows(row["shown"], [x for x in calls if x.get("on") in kinds[c]]))]


def stage(book, cid, cells, entry):
    changed = []
    for cell in cells:
        old = book["results"][cid][cell]
        failed = entry["result"] in FAILED
        if old["result"] == "PASS" and not failed or old == entry:
            continue
        if old["result"] in FAILED and entry["result"] == "PASS" and not entry["reason"].startswith(cli.RETEST):
            raise ValueError("a later PASS does not remove an observed failure: " + cid)
        book["results"][cid][cell] = entry
        changed.append("%s@%s" % (cid, cell))
    return changed


@cli.serialized
def apply(root, name, criteria, result="PASS", reason=""):
    """Use one proof of an AI entry for the criteria it names."""
    meta, book = read_campaign(root), read_ai(root)
    if result not in {"PASS", "FAIL"} or result == "FAIL" and not reason:
        raise ValueError("a proof shows a PASS, or a FAIL with what was expected and what happened")
    unknown = [c for c in criteria if c not in book["catalog"]]
    if unknown or not criteria:
        raise ValueError("name criteria of the AI roles: " + ", ".join(unknown))
    with life.transaction(root) as (state, frozen):
        proof = proofs.load_proof(root, name, state)
        bound_installed_head(ROOT, meta["source_head"], proof["installed_head"])
        servers = {h["ssh_alias"] for h in frozen["hosts"] if h["role"] in proofs.SERVERS}
        calls, acting = proof.get("calls", []), bool(proof.get("client"))
        rows = proofs.check_calls(root, proof, servers) if acting else []
        if acting:
            client = proof["client"]["name"]
            strange = sorted({c["tool"] for c in calls if c["result"] != "REFUSED"} - set(book["tools"]))
            if strange:
                raise ValueError("the candidate has no such MCP tool: " + ", ".join(strange))
            for identity in sorted({c["identity"] for c in calls if c.get("identity")}):
                if book["clients"].setdefault(identity, client) != client:
                    raise ValueError("identity %s belongs to %s; each client has its own" % (identity, book["clients"][identity]))
            for row in rows:
                if book["rows"].setdefault(row, client) != client:
                    raise ValueError("this row of the access log was already used for another client: " + row)
        entry = {"result": result, "evidence": name, "receipt_sha256": proof["digest"], "reason": reason, "recorded_utc": life.now(),
                 "client": proof.get("client", {}).get("name", ""), "installed_head": proof["installed_head"],
                 "target": ";".join(sorted(proof["observed"])), "command": "; ".join(dict.fromkeys(s["typed"] for s in proof["steps"]))[:300]}
        if result == "PASS":
            for c in calls:  # a started job is logged as dispatched; polling it shows the rest
                if c["result"] == "ALLOW" or c.get("tool") == "job_start" and c["result"] == "DISPATCHING":
                    book["tools"][c["tool"]] = book["tools"][c["tool"]] or name
        closed = {h["scenario_id"] for h in state["history"] if h["result"] != "SUSPENDED"}
        changed = []
        for cid in criteria:
            row, owner = book["catalog"][cid], entry_of(cid)
            if proof["scenario"] != owner and proof["scenario"] not in sources(row):
                raise ValueError("%s takes no proof from %s" % (cid, proof["scenario"]))
            if result == "PASS":
                if owner in closed:
                    raise ValueError("this entry is closed; use a new run to test it again: " + owner)
                if row["shown"] == ["cli"]:
                    if not any(s["on"] in servers for s in proof["steps"]):
                        raise ValueError(cid + " needs commands typed on the Server")
                elif not acting:
                    raise ValueError(cid + " needs a real AI client; Server commands do not replace it")
                lacks = shows(row["shown"], calls)
                if lacks:
                    raise ValueError("%s lacks %s" % (cid, lacks))
            cells = cells_shown(root, row, proof, calls) if acting or not row["cells"] else []
            if not cells:
                raise ValueError("no client or platform of %s is shown by this proof" % cid)
            if owner in closed:
                book["late_failures"].append(dict(entry, criterion=cid, cells=cells))
                changed.append(cid + " after close")
            else:
                changed += stage(book, cid, cells, entry)
        book["attempts"].append(dict(entry, scenario=proof["scenario"], cells=changed, criteria=list(criteria)))
        life.atomic(ai_path(root), book)
    return {"recorded": changed, "log_rows": len(rows)}


@cli.serialized
def block(root, criteria, cells, result, evidence, reason):
    """Record a proven external limit for named criteria. It is never a PASS and never 'not applicable'."""
    book = read_ai(root)
    if result not in cli.BLOCKED:
        raise ValueError("a blocker is one of: " + ", ".join(sorted(cli.BLOCKED)))
    cli.blocker(reason)
    receipt = life.evidence(root, evidence)
    changed = []
    for cid in criteria:
        life.require_active(root, entry_of(cid))
        wanted = [c for c in book["results"][cid] if not cells or c in cells]
        changed += stage(book, cid, [c for c in wanted if book["results"][cid][c]["result"] not in FAILED],
                         {"result": result, "evidence": evidence, "receipt_sha256": receipt["sha256"], "reason": reason, "recorded_utc": life.now()})
    if not changed:
        raise ValueError("no open cell was named")
    life.atomic(ai_path(root), book)
    return {"recorded": changed}


def combine(results):
    """One result from parts; a failure first, then open work, then blockers."""
    results = list(results)
    if any(r in FAILED for r in results):
        return "FAIL"
    if any(r in {"NOT_RUN", "IN_PROGRESS"} for r in results):
        return "NOT_RUN" if set(results) <= {"NOT_RUN", "NOT_APPLICABLE"} else "IN_PROGRESS"
    odd = [r for r in results if r not in {"PASS", "NOT_APPLICABLE"}]
    if odd:
        return "PARTIAL" if "PASS" in results or len(set(odd)) > 1 else odd[0]
    return "PASS" if "PASS" in results else "NOT_APPLICABLE"


def own_criteria(book, sid):
    return [c for c in book["catalog"] if entry_of(c) == sid]


@cli.serialized
def close(root, sid, cleanup, cleanup_evidence, reason="", failed_targets=None):
    """End one AI entry. Its result follows from its criteria."""
    book = read_ai(root)
    mine = own_criteria(book, sid)
    if not mine:
        raise ValueError("not an AI entry: " + sid)
    result = combine(c["result"] for cid in mine for c in book["results"][cid].values())
    if result in {"NOT_RUN", "IN_PROGRESS"}:
        left = ["%s@%s" % (cid, n) for cid in mine for n, c in book["results"][cid].items() if c["result"] == "NOT_RUN"]
        raise ValueError("%d cells have no result yet, first: %s. Suspend the entry to free its hosts" % (len(left), left[0]))
    if result == "PASS":
        names = {a["evidence"] for a in book["attempts"] if a["result"] == "PASS" and set(a["criteria"]) & set(mine)}
        short = proofs.shortfall(sid, [proofs.load_proof(root, n) for n in sorted(names)])
        if sid == "AI-A-016":
            short += ["an allowed call of the MCP tool " + t for t, used in book["tools"].items() if not used]
        if short:
            raise ValueError("still missing: " + "; ".join(short))
        if cleanup not in life.CLEAN:
            result = "FAIL"
    if result != "PASS" and not reason:
        reason = next(c["reason"] for cid in mine for c in book["results"][cid].values() if c["result"] != "PASS" and c.get("reason"))
    life.close(root, sid, result, cleanup, cleanup_evidence, reason, failed_targets=failed_targets, owner="ai")
    return {"entry": sid, "result": result}


# --- derived rows --------------------------------------------------------------------
def derive(root):
    """The canonical rows, computed from the ledgers. Repeatable at any time."""
    meta, book = read_campaign(root), read_ai(root)
    rows = {r["SCENARIO_ID"]: r for r in cli.read_ledger(root)}
    plan, forms = cli.read_criteria(root), companion.read(root)
    with life.transaction(root) as (state, _):
        closed = {h["scenario_id"]: h["result"] for h in state["history"] if h["result"] != "SUSPENDED"}
        open_ = set(state["sessions"]) | set(state.get("suspended", {}))
    late = {f["criterion"].split(".")[0] for f in plan.get("late_failures", [])}
    late_ai = {entry_of(f["criterion"]) for f in book["late_failures"]}

    def ended(sid, result):
        """A result counts only when the lease ended with verified cleanup."""
        if closed.get(sid) in FAILED:
            return "FAIL"
        return result if sid in closed and sid not in open_ or result == "FAIL" else "NOT_RUN" if result == "NOT_RUN" and sid not in open_ else "IN_PROGRESS"

    def ai_part(sid, letter):
        got = [c["result"] for cid in book["catalog"] if cid.startswith(sid + "." + letter) for c in book["results"][cid].values()]
        entry = entry_of(sid + ".x")
        return ["FAIL"] if entry in late_ai else [ended(entry, combine(got))] if got else []
    out = []
    for sid, heading in meta["scenarios"].items():
        needs_ai = sid in life.MIXED or sid in cli.EXCLUDED
        note, evidence = "", []
        if sid in cli.EXCLUDED:
            direct = ai_part(sid, "D")
        else:
            row = rows[sid]
            result = "FAIL" if sid in late else row["RESULT"]
            started = any(v["result"] != "NOT_RUN" or v.get("attempts") for c, v in plan["results"].items() if c.startswith(sid + "."))
            result = ("IN_PROGRESS" if started or sid in open_ else "NOT_RUN") if result in {"NOT_RUN", "IN_PROGRESS"} else ended(sid, result)
            if result == "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED":
                # Contract sections 12 and 16: the function under load passes or fails; without an
                # approved limit only the number stays unqualified, and that is reported apart.
                result, note = "PASS", NUMERIC
            direct, evidence = [result], [row["EVIDENCE"]] if row["EVIDENCE"] else []
            note = note or row["SKIP_REASON"]
        for da in DA_OF.get(sid, ()):
            item = forms["results"][da]["server"]
            direct.append(ended(da, item["result"]))
            evidence += [item["evidence"]] if item.get("evidence") else []
        direct = combine(direct)
        ai = combine(ai_part(sid, "A")) if needs_ai else "NOT_APPLICABLE"
        names = sorted({c["evidence"] for cid in book["catalog"] if cid.startswith(sid + ".") for c in book["results"][cid].values() if c.get("evidence")})
        optional = sid == "P-019" and not meta["extended_soak"]
        scoped = meta["scoped_out"].get(sid)
        final = combine([direct, ai])
        if final != "PASS" and not note:
            note = "; ".join(dict.fromkeys(c["reason"] for cid in book["catalog"] if cid.startswith(sid + ".")
                                           for c in book["results"][cid].values() if c.get("reason") and c["result"] != "PASS"))[:400]
        out.append(dict(zip(FIELDS, (
            sid, meta["use_cases"][sid], "YES", "NO" if "CONDITIONAL" in heading else "YES", direct,
            "YES" if needs_ai else "NO", ai, final, note, ";".join(dict.fromkeys(evidence + names))))))
        if optional or scoped or direct == "NOT_APPLICABLE":
            why = scoped["reason"] if scoped else "optional extended endurance not selected" if optional else rows[sid]["SKIP_REASON"]
            out[-1].update(APPLICABLE="NO", MANDATORY="NO", DIRECT_RESULT="NOT_APPLICABLE", RETAINED_AI_MCP_REQUIRED="NO",
                           RETAINED_AI_MCP_RESULT="NOT_APPLICABLE", FINAL_RESULT="NOT_APPLICABLE", BLOCK_REASON=why)
    return out


@cli.serialized
def checkpoint(root):
    rows = derive(root)
    write_table(cli.safe_root(root) / "ledger/scenario-results.tsv", FIELDS, rows)
    count = {}
    for r in rows:
        count[r["FINAL_RESULT"]] = count.get(r["FINAL_RESULT"], 0) + 1
    return {"rows": len(rows), "final": count}


@cli.serialized
def scope_out(root, sid, decision, evidence):
    """Leave out one conditional Plugin scenario by a written owner decision. A missing client, host or token is not one."""
    meta = read_campaign(root)
    if "CONDITIONAL" not in meta["scenarios"].get(sid, "") or not sid.startswith("X-"):
        raise ValueError("only a conditional Plugin scenario of the contract can be left out")
    if not re.search(r"https?://\S+|OWNER-\S+", decision) or len(decision) < 30:
        raise ValueError("name the owner decision with its link and the product scope that it states")
    with life.transaction(root) as (state, _):
        if sid in state["sessions"] or any(h["scenario_id"] == sid for h in state["history"]):
            raise ValueError("the scenario was started; finish it")
    meta["scoped_out"][sid] = {"reason": decision, "receipt": life.evidence(root, evidence), "utc": life.now()}
    life.atomic(campaign_path(root), meta)
    return {"scoped_out": sorted(meta["scoped_out"])}


# --- trace, checks and the second pass ----------------------------------------------------
@cli.serialized
def trace(root):
    """Write the command trace of A-016."""
    out, gaps = trace_rows(root)
    write_table(cli.safe_root(root) / "ledger/cli-command-traceability.tsv", TRACE_FIELDS, out)
    return {"rows": len(out), "incomplete": len(gaps), "first": gaps[:10]}


def trace_rows(root):
    """The command trace that the proofs show: one row for each form, and for each AI scenario its own Server commands."""
    rows = {r["SCENARIO_ID"]: r for r in derive(root)}
    forms, book = companion.read(root), read_ai(root)
    cache, merged = {}, {}

    def proof(name):
        if name not in cache:
            cache[name] = json.loads((cli.safe_root(root) / name).read_text(encoding="utf-8"))
        return cache[name]

    def found(names, path):
        for name in names:
            for step in proof(name).get("steps", []):
                if not path or proofs.words(step["typed"])[:len(path)] == path or path == proofs.words(step["typed"])[1:1 + len(path)]:
                    return step.get("found_by", proof(name).get("found_by", ""))
        return ""

    def add(text, sid, role, names, path):
        """The gate wants one row for each command and scenario; equal texts of two forms are joined."""
        if rows[sid]["APPLICABLE"] == "NO":
            return
        item = merged.setdefault((text, sid), {"roles": [], "names": [], "passed": True, "found": ""})
        item["roles"] += [r for r in role if r not in item["roles"]]
        item["names"] += [n for n in names if n not in item["names"]]
        item["passed"] &= bool(names)
        item["found"] = item["found"] or found(names, path)
    owner = {da: sid for sid, das in DA_OF.items() for da in das}
    for fid, form in forms["plan"]["commands"].items():
        got = forms["results"][fid]
        passed = all(got.get(c, {}).get("result") == "PASS" for c in form["cells"])
        add(form["form"], owner.get(form["primary"], form["primary"]), form["cells"],
            sorted({got[c]["evidence"] for c in form["cells"]}) if passed else [], form["path"].split())
    have = {sid for _, sid in merged}
    plan = cli.read_criteria(root)
    for sid, row in rows.items():
        if sid in have or row["RETAINED_AI_MCP_REQUIRED"] != "YES" and sid not in {"O-013", "O-014"}:
            continue
        names = sorted({c["evidence"] for cid in book["catalog"] if cid.startswith(sid + ".D") for c in book["results"][cid].values() if c["result"] == "PASS"}
                       | {a["evidence"] for c, v in plan["results"].items() if c.startswith(sid + ".") for a in v.get("attempts", []) if a["result"] == "PASS"})
        typed = list(dict.fromkeys(" ".join(proofs.words(s["typed"])) for n in names for s in proof(n)["steps"]))
        for text in typed[:12] or ["(no Server command recorded)"]:
            add(text, sid, ["server"], names, proofs.words(text) if typed else [])
    out, gaps = [], []
    for (text, sid), item in merged.items():
        needs_ai = rows[sid]["RETAINED_AI_MCP_REQUIRED"] == "YES"
        ai = sorted({c["evidence"] for cid in book["catalog"] if cid.startswith(sid + ".A") for c in book["results"][cid].values() if c["result"] == "PASS"})
        direct, retained = "PASS" if item["passed"] else "NOT_RUN", ("PASS" if ai else "NOT_RUN") if needs_ai else "NOT_APPLICABLE_WITH_REASON"
        out.append(dict(zip(TRACE_FIELDS, (
            text, item["found"], rows[sid]["USE_CASE_ID"], sid, "+".join(item["roles"]), direct, ";".join(item["names"][:6]), retained,
            ";".join(ai[:6]) if needs_ai else "", "" if needs_ai else "Direct CLI scenario without AI Identity, AI Access, OAuth or MCP"))))
        if direct != "PASS" or not item["found"] or retained == "NOT_RUN":
            gaps.append("%s [%s]" % (text, sid))
    return out, gaps


def gate():
    spec = importlib.util.spec_from_file_location("_drlink_release_gate", GATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify(root):
    """Everything that would stop the release gate, before anybody writes the final record."""
    meta, rows = read_campaign(root), derive(root)
    folder = cli.safe_root(root) / "ledger"
    problems = []
    if read_table(folder / "scenario-results.tsv", FIELDS) != rows:
        problems.append("scenario-results.tsv is not current; run checkpoint")
    shown = git("show", meta["source_head"] + ":docs/FULL_USER_E2E_SCENARIOS.md")
    if shown.returncode or hashlib.sha256(shown.stdout).hexdigest() != meta["contract_sha256"]:
        problems.append("the candidate does not contain the contract of this run")
    trace_path = folder / "cli-command-traceability.tsv"
    written, shown_rows = read_table(trace_path, TRACE_FIELDS) if trace_path.is_file() else None, trace_rows(root)[0]
    # A person may add how a command was found where no proof says it. Everything else is what the proofs show.
    if written is not None and len(written) == len(shown_rows):
        written = [dict(row, DISCOVERY_SOURCE=row["DISCOVERY_SOURCE"] if own["DISCOVERY_SOURCE"] else "")
                   for row, own in zip(written, shown_rows)]
    if written != shown_rows:
        problems.append("cli-command-traceability.tsv is not what the proofs show; run trace")
    problems += broken_receipts(root)
    with life.transaction(root, audit=True) as (state, _):
        problems += ["open lease or suspended work: " + s for s in sorted(set(state["sessions"]) | set(state.get("suspended", {})))]
        problems += ["cleanup not proven: " + a for a in sorted(state["quarantine"])]
    findings = read_table(folder / "findings.tsv", FINDING_FIELDS)
    plan, forms, book = cli.read_criteria(root), companion.read(root), read_ai(root)
    failures = [a["evidence"] for v in plan["results"].values() for a in v.get("attempts", []) if a["result"] in FAILED]
    failures += [a["evidence"] for a in [*plan.get("late_failures", []), *forms["attempts"], *book["attempts"], *book["late_failures"]] if a["result"] in FAILED]
    known = " ".join(f["EVIDENCE"] for f in findings)
    problems += ["failure without a row in findings.tsv: " + n for n in sorted(set(failures)) if n not in known]
    check, finals = gate(), [r["FINAL_RESULT"] for r in rows]
    counts = {"total": len(rows), "pass": finals.count("PASS"), "fail": sum(f in {"FAIL", "PARTIAL", "FAIL_PRECONDITION"} for f in finals),
              "blocked": sum(f.startswith("BLOCKED") for f in finals)}
    record = {"evidence_root": str(cli.safe_root(root)), "scenario_counts": counts, "finding_counts": check._finding_counts(findings)}
    problems += check._validate_full_ledgers(record, ROOT, meta["pass_name"])
    return {"run_id": meta["run_id"], "pass_name": meta["pass_name"], "source_head": meta["source_head"], "ledgers_ready_for_release_gate": not problems,
            "problems": len(problems), "first": problems[:25], **record,
            "numeric_not_qualified": [r["SCENARIO_ID"] for r in rows if r["BLOCK_REASON"] == NUMERIC],
            "not_decided_here": "Reviewer reads the evidence; scripts/check-pre-release-exhaustive-gates.py decides"}


def used_proofs(root):
    """Name -> recorded digest of every proof that a PASS of this run rests on."""
    book, plan, forms = read_ai(root), cli.read_criteria(root), companion.read(root)
    used = [*book["attempts"], *forms["attempts"], *[a for v in plan["results"].values() for a in v.get("attempts", [])],
            *[c for cells in forms["results"].values() for c in cells.values() if isinstance(c, dict)]]
    return {a["evidence"]: a["receipt_sha256"] for a in used if a.get("result") == "PASS" and a.get("evidence")}


def broken_receipts(root):
    """Proofs, or outputs that they name, that are missing or no longer what was recorded."""
    problems = []
    for name, digest in sorted(used_proofs(root).items()):
        try:
            if life.evidence(root, name)["sha256"] != digest:
                raise ValueError("it changed after it was used")
            proof = json.loads((cli.safe_root(root) / name).read_text(encoding="utf-8"))
            for part in [*proof.get("steps", []), *proof.get("calls", [])]:
                if life.evidence(root, part["output"])["sha256"] != part["sha256"]:
                    raise ValueError("the output %s changed" % part["output"])
        except (ValueError, OSError, KeyError) as exc:
            problems.append("proof %s: %s" % (name, exc))
    return problems


def actions(root):
    """Every command of a run with the host and the moment at which it was typed. Two runs cannot have one in common."""
    found = set()
    for name in used_proofs(root):
        proof = json.loads((cli.safe_root(root) / name).read_text(encoding="utf-8"))
        found |= {(s["on"], s["typed"], s["utc"], s.get("key", "")) for s in proof.get("steps", []) if s.get("utc")}
    return found


def receipts(root):
    """Digest of every proof that a run used."""
    book, plan, forms = read_ai(root), cli.read_criteria(root), companion.read(root)
    used = [*book["attempts"], *forms["attempts"], *[a for v in plan["results"].values() for a in v.get("attempts", [])]]
    return {a["receipt_sha256"] for a in used if a["result"] == "PASS"} | {"row " + r for r in book["rows"]}


def pair(first, second):
    """PASS1 and PASS2 must be complete runs of one candidate that share nothing."""
    one, two = read_campaign(first), read_campaign(second)
    problems = []
    if (one["pass_name"], two["pass_name"]) != ("PASS1", "PASS2") or cli.safe_root(first) == cli.safe_root(second):
        problems.append("name the PASS1 directory first and a different PASS2 directory second")
    for key in ("source_head", "contract_sha256", "ai_catalog_sha256"):
        if one[key] != two[key]:
            problems.append("the runs differ in " + key)
    same = receipts(first) & receipts(second)
    if same:
        problems.append("%d proofs or log rows are used in both runs" % len(same))
    copied = actions(first) & actions(second)
    if copied:
        problems.append("%d actions of the first run are shown again as the second run, first: %s" % (len(copied), " ".join(sorted(copied)[0][:3])))
    for root in (first, second):
        report = verify(root)
        if not report["ledgers_ready_for_release_gate"]:
            problems.append("%s has %d open problems, first: %s" % (report["pass_name"], report["problems"], report["first"][0]))
    return {"independent_and_complete": not problems, "problems": problems}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["init", "apply", "block", "close", "checkpoint", "scope-out", "trace", "verify", "pair"])
    p.add_argument("--run-root", required=True, type=Path)
    p.add_argument("--source-head", default="")
    p.add_argument("--pass-name", choices=["PASS1", "PASS2"])
    p.add_argument("--extended-soak", action="store_true")
    p.add_argument("--second-run", type=Path, help="PASS2 directory for pair")
    p.add_argument("--result", default="PASS")
    for name in ("scenario-id", "proof", "criteria", "cells", "evidence", "reason", "cleanup", "cleanup-evidence", "failed-targets"):
        p.add_argument("--" + name, default="")
    a = p.parse_args()
    listed = [c for c in a.criteria.split(",") if c]
    try:
        out = {"init": lambda: init(a.run_root, a.source_head, a.pass_name, registry.load(), a.extended_soak),
               "apply": lambda: apply(a.run_root, a.proof, listed, a.result, a.reason),
               "block": lambda: block(a.run_root, listed, [c for c in a.cells.split(",") if c], a.result, a.evidence, a.reason),
               "close": lambda: close(a.run_root, a.scenario_id, a.cleanup, a.cleanup_evidence, a.reason, [x for x in a.failed_targets.split(";") if x]),
               "checkpoint": lambda: checkpoint(a.run_root),
               "scope-out": lambda: scope_out(a.run_root, a.scenario_id, a.reason, a.evidence),
               "trace": lambda: trace(a.run_root), "verify": lambda: verify(a.run_root),
               "pair": lambda: pair(a.run_root, a.second_run)}[a.action]()
        print(json.dumps(out, ensure_ascii=False, indent=1))
    except (ValueError, OSError, KeyError, TypeError) as exc:
        p.exit(2, "FULL_E2E_CAMPAIGN_ERROR: %s\n" % exc)
    if a.action == "verify" and not out["ledgers_ready_for_release_gate"] or a.action == "pair" and not out["independent_and_complete"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
