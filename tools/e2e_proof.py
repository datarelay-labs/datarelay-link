#!/usr/bin/env python3
"""Proof receipts: one real action, saved once, used by every assertion it proves.

A proof names the run, candidate, lease, hosts, starting state, background,
repeat number, typed commands with exit codes and the observed effect. The tool
derives from it which command forms were used and whether another scenario may
use it. It never decides that a product result is correct: the person or agent
who saw the effect does.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import subprocess
import time

import e2e_execution_plan as execution
import e2e_host_inventory as registry
import e2e_scenario_lifecycle as life

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "lib/frp_cli_final_commands.json"
SCHEMA = "drlink-e2e-proof/1"
SERVERS = {"server", "mcp-server"}
CLIENTS = ("ChatGPT Web", "Claude Web", "Claude Code", "Codex")
FOUND_BY = {"MENU", "?", "HELP", "TAB", "ERROR", "DOC-RECONCILIATION"}
CONTEXTS = {"idle", "load", "contention", "outage"}
REPEATS = {"cycle", "fresh", "refused", "recovery", "fault", "round", "state", "read"}
TEXT = ("persona", "start_state", "variant", "final_state")
WRONG_PLACE = re.compile(r"(?:DRLink Server|Agent Host)", re.I)
# A successful change here is visible to every lane of the Server.
GLOBAL_CHANGE = re.compile(
    r"^(?:set|unset) (?:server|mcp-server)\b|^(?:set|unset) (?:remote|internet|ai)-access(?: (?:enabled|disabled|policy))?$|"
    r"^set (?:remote|internet|ai)-access .*\bmode\b|"
    r"^system (?:restore|rollback|uninstall|clear|update (?:product|engine|rollback)|certificate \S+(?<!status)(?<!preflight)(?: |$))")
READ_ONLY = re.compile(r"\b(?:status|check|preflight)$")
SECRET = re.compile(
    r"(?im)(\b(?:token|secret|password|passphrase|credential|ticket|authorization|bearer|private key)\b[^\n:=]{0,24}[:=]\s*)(\S+)"
    r"|(https?://[^\s/]+/)([A-Za-z0-9]{8})(?=[\s'\"]|$)")


def when(text):
    value = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("times need a UTC offset")
    return value


def required(root):
    """New runs need a proof for each PASS; older runs keep their own rules."""
    meta = life.safe_root(root) / "ledger/contract-source.json"
    return meta.is_file() and json.loads(meta.read_text(encoding="utf-8")).get("proof_schema") == SCHEMA


def words(typed):
    line = re.sub(r"^\s*(?:sudo\s+(?:-n\s+)?)?(?:drlink>\s*|drlink\s+)?", "", typed.strip())
    try:
        return shlex.split(line)
    except ValueError:
        return line.split()


def redact(text):
    return SECRET.sub(lambda m: (m.group(1) or m.group(3)) + "[REDACTED]", text)


# --- one proof ---------------------------------------------------------------
def lease_of(state, proof):
    """The lease that covered this action, open or ended."""
    start, end = when(proof["started_utc"]), when(proof["ended_utc"])
    entries = [e for e in [*state["sessions"].values(), *state["history"]]
               if e["scenario_id"] == proof["scenario"] and e["namespace"] == proof["namespace"]
               and when(e["started_utc"]) <= start and (not e.get("ended_utc") or end <= when(e["ended_utc"]))]
    if not entries:
        raise ValueError("no lease of %s covers the time of this action" % proof["scenario"])
    entry = entries[-1]
    if entry.get("observe_only"):
        raise ValueError("an observation-only lease proves nothing")
    for alias in set(proof["observed"]) | {s["on"] for s in proof["steps"]}:
        if not any(when(a) <= start and (b is None or end <= when(b)) for a, b in life.held(entry, alias)):
            raise ValueError("host was not leased during this action: " + alias)
    return entry


def typed_only(step):
    """A question to the CLI: '?', Tab or help. It exits 0 and changes nothing."""
    w = words(step["typed"])
    return step.get("key") == "tab" or "?" in w or w[:1] == ["help"]


def global_change(step):
    text = " ".join(words(step["typed"]))
    return step["exit"] == 0 and not typed_only(step) and bool(GLOBAL_CHANGE.search(text)) and not READ_ONLY.search(text)


def check_locks(state, proof, entry, servers):
    start, end = when(proof["started_utc"]), when(proof["ended_utc"])
    alone = any(when(a) <= start and (b is None or end <= when(b)) for a, b in life.alone(entry))
    rule = state["plan"][proof["scenario"]]
    if rule["server_access"] == "exclusive" and not alone:
        raise ValueError("this scenario needs the Server alone during the action; use 'lock' first")
    if alone:
        return
    if execution.PLAN[proof["scenario"]]["class"] == "read":
        changed = [s["typed"] for s in proof["steps"] if s["on"] in servers and s["exit"] == 0 and not typed_only(s)
                   and (words(s["typed"])[:1] in (["set"], ["unset"]) or global_change(s))]
        if changed:
            raise ValueError("a read-only scenario changed the Server: " + changed[0])
    for step in proof["steps"]:
        if step["on"] in servers and global_change(step):
            plane = "internet-access" in step["typed"] and entry["resources"].get(step["on"] + "#ia") == "exclusive"
            if not plane:
                raise ValueError("a change for the whole Server was made on a shared lease: " + step["typed"])


def check_load(load, start, end):
    warm, steady = float(load["warmup_seconds"]), float(load["steady_seconds"])
    if warm < execution.WARMUP_MIN * 60 or steady < execution.STEADY_MIN * 60:
        raise ValueError("a load case needs 60 s of warm-up and 300 s of steady load")
    if (end - start).total_seconds() + 1 < warm + steady:
        raise ValueError("the proof is shorter than its load case")
    first = start + dt.timedelta(seconds=warm)
    times = sorted(when(s["utc"]) for s in load["samples"] if s.get("metrics"))
    third = steady / 3
    parts = {min(2, int((t - first).total_seconds() // third)) for t in times
             if first <= t <= first + dt.timedelta(seconds=steady + 1)}
    if len(set(times)) < execution.SAMPLES or parts != {0, 1, 2}:
        raise ValueError("a load case needs measured samples in each third of the steady window")


def load_proof(root, name, state=None):
    """Read and check one proof. Raises ValueError when it cannot support a PASS."""
    root = life.safe_root(root)
    digest = life.evidence(root, name)["sha256"]
    try:
        proof = json.loads((root / name).read_text(encoding="utf-8"))
    except ValueError:
        raise ValueError("a PASS needs a proof receipt written by tools/e2e_proof.py: " + name)
    if not isinstance(proof, dict) or proof.get("schema") != SCHEMA:
        raise ValueError("a PASS needs a proof receipt written by tools/e2e_proof.py: " + name)
    meta = json.loads((root / "ledger/contract-source.json").read_text(encoding="utf-8"))
    if proof["run_id"] != root.name or proof["source_head"] != meta["repository_head"]:
        raise ValueError("the proof belongs to another run or candidate")
    if not proof["steps"] or not proof["observed"]:
        raise ValueError("a proof needs a typed command and an observed effect")
    if any(len(str(proof.get(k, "")).strip()) < 3 for k in TEXT) or any(len(v.strip()) < 8 for v in proof["observed"].values()):
        raise ValueError("state persona, starting state, variant, final state and what each host showed")
    if proof["context"] not in CONTEXTS or proof["repeat"]["kind"] not in REPEATS or int(proof["repeat"]["index"]) < 1:
        raise ValueError("unknown context or repeat")
    start, end = when(proof["started_utc"]), when(proof["ended_utc"])
    if end < start:
        raise ValueError("the action ends before it starts")
    for step in proof["steps"]:
        if not step["typed"].strip() or not isinstance(step["exit"], int):
            raise ValueError("each step needs the typed command and its exit code")
        if life.evidence(root, step["output"])["sha256"] != step["sha256"]:
            raise ValueError("the output of a step changed: " + step["output"])
    if proof.get("load"):
        check_load(proof["load"], start, end)
    if state is None:
        with life.transaction(root) as (state, _):
            pass
    inventory = registry.load(root / "ledger/host-inventory.json")["hosts"]
    servers = {h["ssh_alias"] for h in inventory if h["role"] in SERVERS}
    if meta.get("host_identity_required"):
        check_identity(root, proof, inventory)
    check_locks(state, proof, lease_of(state, proof), servers)
    return dict(proof, name=name, digest=digest)


# --- which candidate a host really runs --------------------------------------
def shown_head(text):
    """Source HEAD in the output of 'system version', or 'none'."""
    found = re.search(r"(?i)source[ _]head\"?\s*:\s*\"?([0-9a-f]{40})\b", text)
    return found.group(1) if found else "none"


def shown_role(text):
    """'server' or 'agent' as the product itself states it, or ''."""
    found = re.search(r"(?i)\brole\"?\s*:\s*\"?(drlink server|server|agent)", text)
    return "" if not found else "server" if "server" in found.group(1).lower() else "agent"


def readings(root):
    path = life.safe_root(root) / "ledger/host-identity.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []


def add_readings(root, new):
    root = life.safe_root(root)
    fd = os.open(root / ".identity.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        known = readings(root)
        life.atomic(root / "ledger/host-identity.json", known + [r for r in new if r not in known])
    finally:
        os.close(fd)


def reading(root, step):
    text = (life.safe_root(root) / step["output"]).read_text(encoding="utf-8", errors="replace")
    return {"on": step["on"], "head": shown_head(text) if step["exit"] == 0 else "none", "role": shown_role(text), "utc": step["utc"],
            "output": step["output"], "sha256": life.evidence(root, step["output"])["sha256"]}


CHANGES_PRODUCT = re.compile(r"system (update (product|engine|rollback)|restore|uninstall)\b(?!.*(--check|-check))", re.I)


def is_version(step):
    return step["exit"] == 0 and step.get("key") != "tab" and words(step["typed"])[:2] == ["system", "version"] and "?" not in step["typed"]


def role_conflict(row, got):
    """The product role of a host against its role in the inventory, or ''."""
    planned = "server" if row["role"] in SERVERS else "agent"
    return "" if got["role"] in {"", planned} else "%s is registered as %s but runs as %s" % (row["ssh_alias"], planned, got["role"])


def check_identity(root, proof, inventory):
    """The last version output of each host before the end of the action must name the claimed candidate and its role."""
    hosts = {h["ssh_alias"]: h for h in inventory}
    end, last = when(proof["ended_utc"]), {}
    for r in readings(root):
        if when(r["utc"]) <= end and (r["on"] not in last or when(r["utc"]) >= when(last[r["on"]]["utc"])):
            last[r["on"]] = r
    typed_on = {s["on"] for s in proof["steps"]}
    for alias in sorted(set(proof["observed"]) | typed_on):
        got = last.get(alias)
        if got is None:
            raise ValueError("no 'system version' of this host in this run yet, use 'identity': " + alias)
        if life.evidence(root, got["output"])["sha256"] != got["sha256"]:
            raise ValueError("the version output of a host changed: " + alias)
        changed = [s["utc"] for s in proof["steps"] if s["on"] == alias and s.get("utc") and s["exit"] == 0 and not typed_only(s)
                   and CHANGES_PRODUCT.match(" ".join(words(s["typed"])))]
        if changed and when(got["utc"]) < max(when(u) for u in changed):
            raise ValueError("the action changed the installed product of %s; read its 'system version' again after that" % alias)
        if role_conflict(hosts[alias], got):
            raise ValueError(role_conflict(hosts[alias], got))
        if got["head"] != proof["installed_head"] and not (got["head"] == "none" and alias not in typed_on):
            raise ValueError("%s runs %s, the proof claims %s" % (alias, got["head"][:12], proof["installed_head"][:12]))


def identity(root, aliases):
    """Read the installed version of several hosts at once. A host without the product is a plain client or target."""
    hosts = {h["ssh_alias"]: h for h in registry.load(life.safe_root(root) / "ledger/host-inventory.json")["hosts"]}
    bad = [a for a in aliases if a not in hosts or hosts[a]["role"] in registry.PROTECTED]
    if bad or not aliases:
        raise ValueError("name assigned test hosts: " + ", ".join(bad))
    folder = "receipts/identity/" + re.sub(r"\D", "", life.now())[:14]

    def one(item):
        try:
            return reading(root, run_step(root, item[1], "system version", folder, item[0])), None
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            return None, "%s: %s" % (item[1], exc)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        got = list(pool.map(one, enumerate(aliases, 1)))
    add_readings(root, [r for r, _ in got if r])
    return {"installed": {r["on"]: r["head"] for r, _ in got if r}, "role_conflicts": [c for r, _ in got if r for c in [role_conflict(hosts[r["on"]], r)] if c],
            "no_answer": [e for _, e in got if e]}


# --- calls of an AI client ---------------------------------------------------
def log_rows(root, proof, servers):
    """Rows of 'show ai-access-log --json' that this proof captured on a Server, each one once."""
    rows = {}
    for step in proof["steps"]:
        w = words(step["typed"])
        if step["on"] in servers and step["exit"] == 0 and w[:2] == ["show", "ai-access-log"] and "--json" in w:
            text = (life.safe_root(root) / step["output"]).read_text(encoding="utf-8", errors="replace")
            try:
                data = json.loads(text[text.index("{"):text.rindex("}") + 1])["data"]
            except (ValueError, KeyError, TypeError):
                raise ValueError("this output is not the JSON of the access log: " + step["output"])
            count = {}
            for r in data:
                key = "|".join(str(r.get(k)) for k in ("time", "identity", "destination", "operation", "result"))
                count[key] = count.get(key, 0) + 1
                rows[(key, count[key])] = r
    return rows


def logged_as(tool):
    """Word that the access log shows for a call of this MCP tool: the job tools of a Managed Host are commands."""
    return "exec" if tool.startswith("job_") else tool


def check_calls(root, proof, servers):
    """Match every claimed call with its own row of the Server's access log. Returns the rows used."""
    client = proof.get("client") or {}
    if any(len(str(client.get(k, "")).strip()) < 2 for k in ("name", "version", "surface")):
        raise ValueError("name the AI client, its version and its surface")
    calls = proof.get("calls") or []
    start, end = when(proof["started_utc"]) - dt.timedelta(seconds=5), when(proof["ended_utc"]) + dt.timedelta(seconds=5)
    rows = {k: r for k, r in log_rows(root, proof, servers).items() if start <= when(r["time"]) <= end}
    used = []
    for call in sorted(calls, key=lambda c: when(c["utc"])):
        if len(str(call.get("asked", "")).strip()) < 8:
            raise ValueError("state what the user asked the client for")
        if life.evidence(root, call["output"])["sha256"] != call["sha256"]:
            raise ValueError("the client output of a call changed: " + call["output"])
        if call["result"] == "REFUSED":  # refused before the Server knew who asked; the log has no row
            continue
        if call["operation"] != logged_as(str(call.get("tool", ""))):
            raise ValueError("name the MCP tool of each call; the log shows %s, the call says %s" % (call["operation"], call.get("tool", "nothing")))
        fits = [k for k, r in rows.items() if k not in used and all(str(r.get(f)) == str(call[f]) for f in ("identity", "destination", "operation", "result"))
                and abs((when(r["time"]) - when(call["utc"])).total_seconds()) <= 120]
        if not fits:
            raise ValueError("the access log of the Server has no row for this call: %(identity)s %(operation)s %(destination)s %(result)s" % call)
        used.append(min(fits, key=lambda k: abs((when(rows[k]["time"]) - when(call["utc"])).total_seconds())))
    return ["%s#%d" % k for k in used]


def usable_for(proof, cid, target):
    """Refuse a proof whose scenario, host or background does not fit the criterion."""
    sid = cid.split(".")[0]
    if proof["scenario"] != sid and proof["scenario"] not in execution.sources(cid):
        raise ValueError("%s has no shared proof from %s; run its own action" % (cid, proof["scenario"]))
    missing = set(target.split(";")) - set(proof["observed"])
    if missing:
        raise ValueError("the proof shows no effect on: " + ", ".join(sorted(missing)))
    if execution.needs_load(cid) and proof["context"] != "load":
        raise ValueError(cid + " needs an action under load")
    if proof["scenario"] != sid and proof["installed_head"] == "":
        raise ValueError("a shared proof needs the installed Source HEAD")


# --- repetitions -------------------------------------------------------------
def shortfall(sid, proofs):
    """What contract section 1.3.2 still asks for before this scenario can pass."""
    out = []
    seen = {(p["repeat"]["kind"], p["scenario"], p["namespace"], int(p["repeat"]["index"])) for p in proofs}
    for kind, least in execution.repeats(sid).items():
        if kind == "contexts":
            have = {"idle" if p["context"] == "idle" else "busy" for p in proofs}
            if len(have) < least:
                out.append("one idle and one busy context")
            continue
        have = sum(1 for k, *_ in seen if k == kind)
        if have < least:
            out.append("%s %d of %d" % (kind, have, least))
    cases = {p["load"]["case"] for p in proofs if p.get("load")}
    out += ["load case " + c for c in execution.CASES.get(sid, ()) if c not in cases]
    if sid in execution.SOAK_MIN and not any(
            p.get("load") and float(p["load"]["steady_seconds"]) >= execution.SOAK_MIN[sid] * 60 for p in proofs):
        out.append("one unbroken window of %d minutes" % execution.SOAK_MIN[sid])
    return out


# --- command forms -----------------------------------------------------------
def keywords():
    """Words of the public grammar; everything else in an example is a sample name."""
    out = {"encrypted", "withdraw-execution", "host-default", "inherit", "hostname", "auto", "move", "start", "finish",
           "cancel", "members", "add", "remove", "purge", "policy", "identity", "destination", "permission", "references"}
    for row in json.loads(CATALOG.read_text(encoding="utf-8")):
        out |= set(row["path"]) | {f["name"] for f in row.get("flags", [])}
        for name, values in (row.get("tail_fields") or {}).items():
            out |= {name, *(values if isinstance(values, list) else [])}
        for arg in row.get("args", []):
            out |= set(arg["complete"]) if isinstance(arg.get("complete"), list) else set()
    return out


KEYWORDS = keywords()


def in_order(wanted, have):
    rest = iter(have)
    return all(w in rest for w in wanted)


def is_answer(text, code):
    """The saved output of a --json command is one object of the form in CLI_REFERENCE.md, and it says what the exit code says."""
    body = "\n".join(line for line in text.splitlines() if not line.startswith("$ drlink ") and not re.fullmatch(r"\[exit \d+\]", line))
    try:
        data = json.loads(body[body.index("{"):body.rindex("}") + 1])
    except ValueError:
        return False
    if not isinstance(data, dict) or data.get("schema") != "drlink.cli/v1" or data.get("exit_code") != code:
        return False
    if code == 0:
        return data.get("ok") is True and data.get("error") is None and data.get("data") is not None
    return data.get("ok") is False and data.get("data") is None and bool((data.get("error") or {}).get("code"))


def form_shown(row, steps):
    """True when these steps of one host really show the planned form."""
    path, kind, text = row["path"].split(), row["kind"], row["form"]
    mine = [(s.get("words") or words(s["typed"]), s) for s in steps]
    used = [(w, s) for w, s in mine if w[:len(path)] == path and "?" not in w and s.get("key") != "tab"]
    done = [(w, s) for w, s in used if s["exit"] == 0]
    if kind == "use" and text == row["path"]:
        return any(w == path for w, _ in used)  # what the product does without an argument
    if kind in {"use", "value", "field", "flag"}:
        body = text.split("…", 1)[1] if "…" in text else text[len(row["path"]):]
        need = [t for t in re.sub(r"[\[\]|]", " ", re.sub(r"<[^>]*>", " ", body)).replace(",", " ").split() if t in KEYWORDS]
        return any(in_order(need, " ".join(w[len(path):]).replace(",", " ").split()) for w, s in done)
    if kind == "json":
        # Both answers have to be JSON of the documented shape, not just any output of a command that got --json.
        shown = [s for w, s in used if "--json" in w]
        return any(s["exit"] == 0 and is_answer(s.get("text", ""), 0) for s in shown) and any(
            s["exit"] != 0 and is_answer(s.get("text", ""), s["exit"]) for s in shown)
    if kind == "confirm":
        answers = {s.get("answer") for _, s in used}
        if "default No" in text:
            return {"no", "end"} <= answers
        yes = [s for w, s in used if "--yes" in w]
        if "is refused" in text:
            return any(s["exit"] != 0 for s in yes)
        return any(s["exit"] == 0 for s in yes) and "environment" in answers
    if kind == "help":
        # Help that says nothing about this command is no help for it.
        def about(text):
            body = "\n".join(line for line in text.splitlines() if not line.startswith("$ drlink "))
            return path[-1].lower() in body.lower()

        answered = [w for w, s in mine if s["exit"] == 0 and s.get("key") != "tab" and about(s.get("text", ""))]
        return (["help", *path] in answered and [*path, "?"] in answered
                and any(w[:len(path)] == path and s.get("key") == "tab" and s.get("text", "").strip() not in {"", "[no output]"}
                        for w, s in mine))
    if "on the wrong role" in text:
        # A host without a role refuses everything; it must accept a command of its own first.
        return any(s["exit"] == 0 and s.get("key") != "tab" for _, s in mine) and any(s["exit"] == 1 and WRONG_PLACE.search(s.get("text", "")) for _, s in used)
    return any(s["exit"] == 2 and len(w) > len(path) for w, s in used)


def forms_shown(root, proof, commands):
    """Every form and platform that the steps of this proof show."""
    hosts = {h["ssh_alias"]: h for h in registry.load(life.safe_root(root) / "ledger/host-inventory.json")["hosts"]}
    out = []
    for alias in sorted({s["on"] for s in proof["steps"]}):
        cells = {"server"} if hosts[alias]["role"] in SERVERS else execution.host_cells(hosts[alias])
        steps = [dict(s, words=words(s["typed"]), text=(life.safe_root(root) / s["output"]).read_text(encoding="utf-8", errors="replace"))
                 for s in proof["steps"] if s["on"] == alias]
        for fid, row in commands.items():
            here = set(row["cells"]) & cells
            if here and form_shown(row, steps):
                out += [(fid, cell, alias) for cell in sorted(here)]
    return out


# --- write and run -----------------------------------------------------------
def save(root, name, draft, state_entry=None):
    """Complete a draft with run identity and digests; keep it private and unchanged."""
    root = life.safe_root(root)
    target = root / name
    if Path(name).is_absolute() or ".." in Path(name).parts or target.exists():
        raise ValueError("choose a new relative proof path inside the run")
    meta = json.loads((root / "ledger/contract-source.json").read_text(encoding="utf-8"))
    entry = state_entry or life.active(root, draft["scenario"])
    if entry is None:
        raise ValueError("begin the scenario before its first action")
    proof = {"schema": SCHEMA, "run_id": root.name, "source_head": meta["repository_head"],
             "namespace": entry["namespace"], **draft}
    proof["steps"] = [dict(s, sha256=life.evidence(root, s["output"])["sha256"]) for s in draft["steps"]]
    if draft.get("calls"):
        proof["calls"] = [dict(c, sha256=life.evidence(root, c["output"])["sha256"]) for c in draft["calls"]]
    if meta.get("host_identity_required"):
        # The command trace of the release gate needs it, and nobody remembers it at the end of a run.
        if any(s.get("found_by", draft.get("found_by")) not in FOUND_BY for s in proof["steps"]):
            raise ValueError("state with found_by how the user found each command: " + ", ".join(sorted(FOUND_BY)))
        add_readings(root, [reading(root, dict(s, utc=s.get("utc", draft["ended_utc"]))) for s in proof["steps"] if is_version(s)])
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    life.atomic(target, proof)
    return name


def transport(row, typed):
    """The installed public CLI of one leased host, through its existing SSH alias."""
    if row.get("platform_kind") == "windows":
        line = "drlink " + " ".join(words(typed))
    else:
        line = "PATH=$PATH:/usr/local/bin; sudo -n drlink " + " ".join(shlex.quote(w) for w in words(typed))
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "LogLevel=ERROR", row["ssh_alias"], line]


def require_lease(root, scenario, aliases):
    """Before anything is typed: the scenario is open and holds every host that the action touches."""
    entry = life.active(root, scenario)
    if entry is None:
        raise ValueError("begin the scenario before its first action; nothing was typed")
    if entry.get("observe_only"):
        raise ValueError("an observation-only lease types nothing")
    missing = [a for a in dict.fromkeys(aliases) if not any(b is None for _, b in life.held(entry, a))]
    if missing:
        raise ValueError("not leased to %s now, nothing was typed: %s" % (scenario, ", ".join(missing)))
    return entry


def run_action(root, draft, folder):
    """Type the steps of a draft. The lease is checked before each one, for it can end in the middle."""
    hosts = [s["on"] for s in draft["steps"]] + list(draft.get("observed", {}))
    require_lease(root, draft["scenario"], hosts)
    steps = []
    for number, step in enumerate(draft["steps"], 1):
        if "output" not in step:
            require_lease(root, draft["scenario"], [step["on"]])
            step = dict({k: v for k, v in step.items() if k not in ("on", "typed")}, **run_step(root, step["on"], step["typed"], folder, number))
        steps.append(step)
    return steps


def run_step(root, alias, typed, folder, number, *, timeout=120):
    """Type one non-interactive command on a leased host and save its output."""
    root = life.safe_root(root)
    row = next(h for h in registry.load(root / "ledger/host-inventory.json")["hosts"] if h["ssh_alias"] == alias)
    began = dt.datetime.now(dt.timezone.utc)
    got = subprocess.run(transport(row, typed), stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False)
    if got.returncode == 255:
        raise ValueError("no SSH answer from " + alias + ": " + got.stderr.decode(errors="replace").strip()[-160:])
    out = root / folder / ("%03d.txt" % number)
    out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    out.write_text("$ drlink %s\n%s\n[exit %d]\n" % (redact(typed), redact((got.stdout + got.stderr).decode(errors="replace")), got.returncode),
                   encoding="utf-8")
    return {"on": alias, "typed": redact(typed), "exit": got.returncode, "utc": began.isoformat(timespec="seconds"),
            "seconds": round((dt.datetime.now(dt.timezone.utc) - began).total_seconds(), 2),
            "output": str(out.relative_to(root))}


# An unknown word can be a valid new name: 'set managed-host-group zz' creates a
# group. An unknown option is never a name, so every command must refuse it.
UNKNOWN = " --zz-e2e-unknown"


def sample(form):
    """A command for a refusal: the example with plain values, never a real object."""
    return re.sub(r"<[^>]*>", "zz-e2e-none", re.sub(r"\[[^\]]*\]", "", form)).strip()


def probe_lines(row, forms):
    """Commands that show one mechanical form. They read, or must be refused."""
    path = row["path"]
    if row["kind"] == "refuse":
        if "on the wrong role" in row["form"]:
            # Another command can be listed with this path; the refusal must come from the path itself.
            uses = [v["form"] for v in forms.values() if v["path"] == path and v["kind"] == "use" and words(v["form"])[:len(path.split())] == path.split()]
            return [sample(next((u for u in uses if u != path), path))]
        return [path + UNKNOWN]
    if row["kind"] == "json":
        return [path + " --json", path + UNKNOWN + " --json"]
    return ["help " + path, path + " ?"] if row["kind"] == "help" else []


def tab_steps(root, alias, paths, folder, number, *, wait=20.0):
    """Press Tab after each path in one interactive session. Nothing is submitted."""
    root = life.safe_root(root)
    row = next(h for h in registry.load(root / "ledger/host-inventory.json")["hosts"] if h["ssh_alias"] == alias)
    command = transport(row, "")
    command[1:1] = ["-tt"]
    master, slave = pty.openpty()
    session = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)

    def read(limit, stop=None):
        data, end = b"", time.monotonic() + limit
        while time.monotonic() < end:
            ready, _, _ = select.select([master], [], [], 0.4)
            if ready:
                try:
                    data += os.read(master, 65536)
                except OSError:
                    break
            elif data and stop is None:
                break
            if stop and stop in data:
                break
        return data
    steps = []
    try:
        if b"drlink>" not in read(wait, b"drlink>"):
            raise ValueError("no drlink prompt from " + alias)
        for path in paths:
            began = life.now()
            os.write(master, path.encode() + b"\t\t")
            shown = read(3.0)
            os.write(master, b"\x15")
            read(1.0)
            out = root / folder / ("%03d.txt" % number)
            out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            out.write_bytes(shown or b"[no output]")
            steps.append({"on": alias, "typed": path, "key": "tab", "exit": 0, "utc": began, "output": str(out.relative_to(root))})
            number += 1
    finally:
        os.write(master, b"\x15exit\n")
        try:
            session.wait(timeout=10)
        except subprocess.TimeoutExpired:
            session.kill()
        os.close(master)
    return steps


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["save", "run", "apply", "probe", "check", "identity"])
    p.add_argument("--run-root", type=Path, required=True)
    p.add_argument("--proof", default="", help="relative proof path inside the run")
    p.add_argument("--draft", type=Path, help="JSON draft: scenario, persona, states, context, repeat, steps, observed")
    p.add_argument("--criteria", default="", help="comma list, also of other scenarios that may share the proof")
    p.add_argument("--result", default="PASS")
    p.add_argument("--reason", default="")
    p.add_argument("--failed-forms", default="", help="exact form ids that did not behave as planned")
    p.add_argument("--scenario-id", default="")
    p.add_argument("--on", default="", help="one host for probe, several with ; for identity")
    p.add_argument("--installed-head", default="")
    p.add_argument("--limit", type=int, default=40)
    p.add_argument("--again", action="store_true", help="probe also types the forms that an earlier part listed for review")
    a = p.parse_args()
    try:
        import cli_e2e_companion as companion
        if a.action != "identity" and not a.proof:
            p.error("this action needs --proof")
        if a.action == "identity":
            out = identity(a.run_root, [x for x in a.on.split(";") if x])
        elif a.action in {"save", "run"}:
            draft = json.loads(a.draft.read_text(encoding="utf-8"))
            if a.action == "run":
                folder = str(Path(a.proof).with_suffix(""))
                draft["steps"] = run_action(a.run_root, draft, folder)
                draft["started_utc"] = draft["steps"][0]["utc"]
                draft["ended_utc"] = life.now()
            out = save(a.run_root, a.proof, draft)
        elif a.action == "check":
            proof = load_proof(a.run_root, a.proof)
            shown = forms_shown(a.run_root, proof, companion.read(a.run_root)["plan"]["commands"])
            out = {"scenario": proof["scenario"], "forms": ["%s@%s" % f[:2] for f in shown]}
        elif a.action == "probe":
            out = companion.probe(a.run_root, a.scenario_id, a.on, a.proof, a.installed_head, a.limit, a.again)
        else:
            out = companion.apply(a.run_root, a.proof, [c for c in a.criteria.split(",") if c], result=a.result,
                                  reason=a.reason, failed_forms=[f for f in a.failed_forms.split(",") if f])
        print(json.dumps(out, indent=1, ensure_ascii=False))
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        p.exit(2, "E2E_PROOF_ERROR: %s\n" % exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
