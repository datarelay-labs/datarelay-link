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
import datetime as dt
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


def global_change(step):
    text = " ".join(words(step["typed"]))
    return step["exit"] == 0 and bool(GLOBAL_CHANGE.search(text)) and not READ_ONLY.search(text)


def check_locks(state, proof, entry, servers):
    start, end = when(proof["started_utc"]), when(proof["ended_utc"])
    alone = any(when(a) <= start and (b is None or end <= when(b)) for a, b in life.alone(entry))
    rule = state["plan"][proof["scenario"]]
    if rule["server_access"] == "exclusive" and not alone:
        raise ValueError("this scenario needs the Server alone during the action; use 'lock' first")
    if alone:
        return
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
    servers = {h["ssh_alias"] for h in inventory if h["role"] in {"server","mcp-server"}}
    check_locks(state, proof, lease_of(state, proof), servers)
    return dict(proof, name=name, digest=digest)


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
        return any("--json" in w for w, s in done) and any("--json" in w for w, s in used if s["exit"] != 0)
    if kind == "confirm":
        answers = {s.get("answer") for _, s in used}
        if "default No" in text:
            return {"no", "end"} <= answers
        yes = [s for w, s in used if "--yes" in w]
        if "is refused" in text:
            return any(s["exit"] != 0 for s in yes)
        return any(s["exit"] == 0 for s in yes) and "environment" in answers
    if kind == "help":
        answered = [w for w, s in mine if s["exit"] == 0 and s.get("key") != "tab"]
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
        cells = {"server"} if hosts[alias]["role"] in {"server","mcp-server"} else execution.host_cells(hosts[alias])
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
            example = next(v["form"] for v in forms.values() if v["path"] == path and v["kind"] == "use" and
                           (v["form"] != path or not any(o["path"] == path and o["kind"] == "use" and o["form"] != path
                                                         for o in forms.values())))
            return [sample(example)]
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
    p.add_argument("action", choices=["save", "run", "apply", "probe", "check"])
    p.add_argument("--run-root", type=Path, required=True)
    p.add_argument("--proof", required=True, help="relative proof path inside the run")
    p.add_argument("--draft", type=Path, help="JSON draft: scenario, persona, states, context, repeat, steps, observed")
    p.add_argument("--criteria", default="", help="comma list, also of other scenarios that may share the proof")
    p.add_argument("--result", default="PASS")
    p.add_argument("--reason", default="")
    p.add_argument("--failed-forms", default="", help="exact form ids that did not behave as planned")
    p.add_argument("--scenario-id", default="")
    p.add_argument("--on", default="")
    p.add_argument("--installed-head", default="")
    p.add_argument("--limit", type=int, default=40)
    a = p.parse_args()
    try:
        import cli_e2e_companion as companion
        if a.action in {"save", "run"}:
            draft = json.loads(a.draft.read_text(encoding="utf-8"))
            if a.action == "run":
                folder = str(Path(a.proof).with_suffix(""))
                draft["steps"] = [run_step(a.run_root, s["on"], s["typed"], folder, n) if "output" not in s else s
                                  for n, s in enumerate(draft["steps"], 1)]
                draft["started_utc"] = draft["steps"][0]["utc"]
                draft["ended_utc"] = life.now()
            out = save(a.run_root, a.proof, draft)
        elif a.action == "check":
            proof = load_proof(a.run_root, a.proof)
            shown = forms_shown(a.run_root, proof, companion.read(a.run_root)["plan"]["commands"])
            out = {"scenario": proof["scenario"], "forms": ["%s@%s" % f[:2] for f in shown]}
        elif a.action == "probe":
            out = companion.probe(a.run_root, a.scenario_id, a.on, a.proof, a.installed_head, a.limit)
        else:
            out = companion.apply(a.run_root, a.proof, [c for c in a.criteria.split(",") if c], result=a.result,
                                  reason=a.reason, failed_forms=[f for f in a.failed_forms.split(",") if f])
        print(json.dumps(out, indent=1, ensure_ascii=False))
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        p.exit(2, "E2E_PROOF_ERROR: %s\n" % exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
