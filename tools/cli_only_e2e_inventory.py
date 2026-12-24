#!/usr/bin/env python3
"""CLI-only E2E auditor inventory/ledger; never executes a product command."""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import io
import fcntl
import functools
import stat
import json
import os
from pathlib import Path

from e2e_candidate_identity import bound_installed_head
import e2e_execution_plan as execution
import e2e_host_inventory as host_registry
import e2e_proof as proofs
import e2e_scenario_lifecycle as lifecycle
import re
import tempfile

CANONICAL = Path(__file__).resolve().parents[1] / "docs/FULL_USER_E2E_SCENARIOS.md"
HEAD_RE = re.compile(r"^[0-9a-f]{40}$")
SCENARIO_RE = re.compile(
    r"^## ((?:U|O|A|S|C|P|X)-[0-9]{3})\s+[—:-]\s+(.+)$", re.MULTILINE
)
EXPECTED_GROUPS = {"U": 13, "O": 15, "A": 20, "S": 20, "C": 15, "P": 24, "X": 9}
# Explicit scope exclusions ONLY. All other parts stay mandatory as in the
# original canonical contract; no "not applicable" for an inaccessible host.
EXCLUDED = frozenset({
    "U-007", "U-011", "A-006", "C-006", "P-011",
    "X-001", "X-002", "X-003", "X-004", "X-005",
    "X-007", "X-008", "X-009", "X-010",
})
# Scenario remains in scope: omit ONLY its AI-support/MCP/Plugin substeps.
MIXED = {
    "U-003": "Remote/Internet Access direct expiry coverage stays; exclude AI Access policy",
    "U-009": "Public CLI hostname/bootstrap/DNS stays; exclude MCP-specific public endpoint",
    "U-013": "Direct CLI terminology/discovery stays; exclude AI-generated recommendations",
    "A-004": "Remote Access CLI policy stays; exclude AI-specific workflows",
    "A-007": "Network/Service/Managed Host references stay; exclude AI Identity/Permission references",
    "A-009": "Server CLI backup/restore stays; exclude AI-identity-specific state",
    "A-011": "Server CLI system actions stay; exclude MCP endpoint/TLS/OAuth acceptance",
    "A-012": "Zero-Touch credential lifecycle stays; exclude AI identity references",
    "A-016": "Command-to-use-case/ID/Direct evidence traceability stays; exclude AI mirrors",
    "S-017": "CLI-driven DNS/TLS/hostname failure/recovery stays; exclude MCP-specific OAuth/TLS",
    "S-024": "All non-AI operator/admin mistakes stay; exclude AI-assisted variants",
    "C-015": "Direct roles and non-AI mistakes under load stay; exclude AI-assisted role",
    "P-023": "All non-AI/MCP topology mixed stress stays; exclude AI/MCP-only traffic",
    "P-024": "All non-AI CLI/function-under-load collisions stay; exclude AI/MCP lanes",
}
assert not EXCLUDED.intersection(MIXED)
FIELDS = (
    "RUN_ID", "SCENARIO_ID", "ORIGINAL_HEADING", "MANDATORY_OR_CONDITIONAL",
    "SCOPE", "REMOVED_SUBSTEPS", "TARGET_HOSTS", "SOURCE_HEAD",
    "INSTALLED_HEAD", "ACTUAL_COMMAND", "RESULT", "EVIDENCE",
    "CLEANUP", "SKIP_REASON", "START_UTC", "END_UTC",
    "PERFORMANCE_PROFILE", "NOTES",
)
OUTCOMES = frozenset({
    "NOT_RUN", "IN_PROGRESS", "PASS", "FAIL", "PARTIAL",
    "BLOCKED_ENVIRONMENT", "BLOCKED_TOOLING", "BLOCKED_PLATFORM_DENIAL",
    "BLOCKED_MANAGEMENT_PATH", "FAIL_PRECONDITION", "MEASURED_NOT_QUALIFIED",
    "EXCLUDED_AI_MCP", "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED", "NOT_APPLICABLE",
})
BLOCKED = {x for x in OUTCOMES if x.startswith("BLOCKED_")}
FINAL_FAILURE = {"FAIL", "PARTIAL", "FAIL_PRECONDITION", "MEASURED_NOT_QUALIFIED"} | BLOCKED
POSITIVE = {"PASS", "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED"}
CRITERIA = CANONICAL.with_name("CLI_ONLY_E2E_CRITERIA.md")
OPTIONAL_SELECTED = "8h/24h SELECTED"
OPTIONAL_UNSELECTED = "8h/24h OPTIONAL; base 3600s REQUIRED"

def serialized(fn):
    """Lock the entire read-modify-write transaction; never lock the replaced TSV inode."""
    @functools.wraps(fn)
    def wrapper(root, *args, **kwargs):
        root = safe_root(root)
        fd = os.open(root / ".ledger.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("unsafe ledger lock file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            return fn(root, *args, **kwargs)
        finally:
            os.close(fd)
    return wrapper

def criteria_catalog(canonical_text=None):
    pairs = re.findall(r"(?m)^\| ([UOASCP]-\d{3}\.\d{2}) \| (.+?) \|$", CRITERIA.read_text(encoding="utf-8"))
    result = dict(pairs)
    expected = {r["SCENARIO_ID"] for r in scopes(canonical_text if canonical_text is not None else CANONICAL.read_text(encoding="utf-8")) if r["SCOPE"] != "EXCLUDED_AI_MCP"}
    if len(result) != len(pairs) or {key.split(".")[0] for key in result} != expected:
        raise ValueError("criterion catalog coverage drift")
    return result

def criterion_path(root):
    return safe_root(root) / "ledger/criteria.json"

def write_json_atomic(path, data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".criteria-", delete=False) as fh:
        tmp = Path(fh.name)
        try:
            os.chmod(tmp, 0o600)
            # Written after every receipt: the compact form is many times faster.
            fh.write(json.dumps(data, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    os.replace(tmp, path)

def read_criteria(root):
    path = criterion_path(root)
    meta = json.loads((safe_root(root) / "ledger/contract-source.json").read_text(encoding="utf-8"))
    if not path.exists():
        if "criteria_sha256" in meta:
            raise ValueError("frozen criterion plan is missing")
        return None  # old runs: never rewrite historical evidence
    if path.is_symlink():
        raise ValueError("unsafe criterion plan path")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["source_head"] != meta["repository_head"] or data["canonical_sha256"] != meta["canonical_sha256"]:
        raise ValueError("criterion plan identity mismatch")
    frozen = data["catalog"]
    if set(frozen) != set(data["results"]) or hashlib.sha256(json.dumps(frozen,sort_keys=True).encode()).hexdigest() != meta["criteria_sha256"]:
        raise ValueError("frozen criterion catalog changed")
    verified = set()  # one receipt often proves many platforms and criteria
    for cid, item in data["results"].items():
        for proof in item.get("cells", {}).values() if item.get("cells") else [item]:
            receipt = proof.get("evidence", "")
            if proof["result"] != "PASS" or (receipt, proof.get("receipt_sha256")) in verified:
                continue
            if (not evidence_file(root, receipt)
                    or hashlib.sha256((root / receipt).read_bytes()).hexdigest() != proof.get("receipt_sha256")):
                raise ValueError("frozen criterion evidence changed or missing: %s" % cid)
            verified.add((receipt, proof["receipt_sha256"]))
    return data

# A blocker is an external limit that was met in an attempt. Unfinished work is
# not a blocker: it stays open and the scenario is suspended or continued.
BLOCKER_FIELDS = ("cause", "attempted", "error", "alternative")
UNFINISHED = re.compile(
    r"\b(?:out of time|no time|time limit|session (?:end|limit|clos)\w*|context limit|"
    r"token limit|not (?:yet )?(?:run|started|executed|tested|attempted)|remain(?:s|ing)?|later|deferred|busy|"
    r"in use by (?:another|other)|occupied by (?:another|other))\b|시간\s*부족|미실행|세션\s*종료|사용\s*중", re.IGNORECASE)
RETEST = "RETEST_AFTER_TEST_ERROR:"


def blocker(reason):
    """Require 'cause=..; attempted=..; error=..; alternative=..' and refuse unfinished work."""
    fields = dict(part.split("=", 1) for part in re.split(r";\s*", reason) if "=" in part)
    fields = {k.strip(): v.strip() for k, v in fields.items()}
    missing = [k for k in BLOCKER_FIELDS if len(fields.get(k, "")) < 4]
    if missing:
        raise ValueError("a blocker needs cause=, attempted=, error= and alternative=; missing: " + ", ".join(missing))
    if UNFINISHED.search(fields["cause"]):
        raise ValueError("unfinished work or a host in use is not a blocker; suspend the scenario and continue it")


def combine(cells):
    """One result for a criterion from its platform cells; failures first."""
    states = [c["result"] for c in cells.values()]
    for state in ("FAIL", "FAIL_PRECONDITION", "NOT_RUN", "MEASURED_NOT_QUALIFIED"):
        if state in states:
            return state
    return next((s for s in states if s in BLOCKED), "PASS")


def open_cells(item):
    return [name for name, cell in item.get("cells", {}).items() if cell["result"] == "NOT_RUN"]


def covered_cells(root, item, target):
    """Cells of this criterion that the named hosts can prove."""
    hosts = {h["ssh_alias"]: h for h in host_registry.load(safe_root(root) / "ledger/host-inventory.json")["hosts"]}
    proven = set().union(*[execution.host_cells(hosts[a]) for a in target.split(";") if a in hosts])
    covered = [name for name in item["cells"] if name in proven]
    if not covered:
        raise ValueError("target does not prove a required platform of this criterion: " + ", ".join(item["cells"]))
    return covered


def _stage_criterion(root, plan, rows, cid, *, result, installed_head, target, command, evidence, reason, receipts, lease_state=None):
    """Validate/stage one actual disposition without publishing any file."""
    if plan is None or cid not in plan["results"]:
        raise ValueError("unknown criterion or legacy run; initialize a new run")
    if result not in {"PASS", "FAIL", "PARTIAL", "FAIL_PRECONDITION", "MEASURED_NOT_QUALIFIED"} | BLOCKED:
        raise ValueError("invalid criterion disposition; unsupported subcases must be documented in the group")
    if proofs.required(root) and result == "PASS":
        # The proof carries its own lease, so a finished lease or another
        # scenario's action can be used without reserving the hosts again.
        cache = receipts.setdefault(("proof", evidence), {})
        if not cache:
            cache.update(proofs.load_proof(root, evidence, lease_state))
        proofs.usable_for(cache, cid, target)
        if installed_head != cache["installed_head"]:
            raise ValueError("the proof was made on another installed Source HEAD")
    elif lifecycle_enabled(root):
        lease=(lifecycle.require_active_snapshot(lease_state,cid.split(".")[0],target.split(";"))
               if lease_state is not None else lifecycle.require_active(root,cid.split(".")[0],target.split(";")))
        if lease.get("observe_only") and result=="PASS":
            raise ValueError("observation-only lease cannot qualify product criterion")
        if result == "PARTIAL":
            raise ValueError("record concrete blocked criterion, not unfinished PARTIAL")
        if result in BLOCKED:
            blocker(reason)
    item = plan["results"][cid]
    failed = result in {"FAIL", "FAIL_PRECONDITION"}
    if item["result"] == "PASS" and not failed:
        raise ValueError("freeze passed criterion evidence; use a new RUN_ID to retest")
    parent = next(r for r in rows if r["SCENARIO_ID"] == cid.split(".")[0])
    if parent["RESULT"] in POSITIVE | {"NOT_APPLICABLE"} and not failed:
        raise ValueError("parent verdict frozen; use new RUN_ID")
    if result == "PASS" and not item.get("cells") and any(cid in c for c in plan.get("platforms_not_assigned", {}).values()):
        raise ValueError("no assigned host can prove the platforms of this criterion")
    if not target or not command or not evidence or not evidence_file(root, evidence):
        raise ValueError("criterion needs actual action, target and in-run evidence")
    if installed_head and not HEAD_RE.fullmatch(installed_head):
        raise ValueError("installed Source HEAD must be an exact SHA or unknown")
    if result == "PASS":
        if ("head", installed_head) not in receipts:
            bound_installed_head(CANONICAL.parents[1], plan["source_head"], installed_head)
            receipts["head", installed_head] = True
    elif not reason:
        raise ValueError("incomplete criterion needs concrete reason")
    entry = {"result": result, "installed_head": installed_head,
        "target": target, "command": command, "evidence": evidence,
        "reason": reason, "receipt_sha256": _receipt_digest(root, evidence, receipts), "recorded_utc": utc_now()}
    cells = item.get("cells", {})
    covered = covered_cells(root, item, target) if cells else []
    earlier = [cells[name] for name in covered] if cells else [item]
    if result == "PASS" and any(e["result"] in {"FAIL", "FAIL_PRECONDITION"} for e in earlier) and not reason.startswith(RETEST):
        raise ValueError("a later PASS does not remove an observed failure of the same candidate; "
                         "use a new RUN_ID with the fix, or state the proven test error as " + RETEST)
    # Every attempt stays readable, also when a later one decides the cell.
    attempts = item.get("attempts", []) + [dict(entry, cells=covered)]
    if parent["RESULT"] in POSITIVE | {"NOT_APPLICABLE"}:
        # The closed row stays as it was; the run can no longer qualify.
        plan.setdefault("late_failures", []).append(dict(entry, criterion=cid, cells=covered))
        return
    if cells:
        for name in covered:
            if cells[name]["result"] != "PASS" or failed:
                cells[name] = entry
        entry = dict(entry, cells=cells, result=combine(cells))
    plan["results"][cid] = dict(entry, attempts=attempts)


def _receipt_digest(root, name, cache):
    if name not in cache:
        cache[name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
    return cache[name]


@serialized
def record_criterion(root, cid, *, result, installed_head, target, command, evidence, reason):
    plan = read_criteria(root)
    _stage_criterion(root, plan, read_ledger(root), cid, result=result, installed_head=installed_head,
                     target=target, command=command, evidence=evidence, reason=reason, receipts={})
    write_json_atomic(criterion_path(root), plan)


@serialized
def record_criteria_batch(root, records):
    """Atomic bounded batch: same existing authority and validation per row.
    Read/verify the historical ledger once, hash each current receipt once, write once.
    Actual reviewed criterion outcomes only; no automatic inference from a mission.
    """
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ValueError("criterion batch must have 1..256 explicit records")
    if not lifecycle_enabled(root): raise ValueError("new batch requires frozen scenario leases")
    plan, rows = read_criteria(root), read_ledger(root)
    seen, receipts = set(), {}
    required = {"cid","result","installed_head","target","command","evidence","reason"}
    with lifecycle.transaction(root) as (lease_state,_):
        for rec in records:
            if not isinstance(rec,dict) or set(rec)!=required or not all(isinstance(v,str) for v in rec.values()):
                raise ValueError("criterion record requires exact named string fields")
            key=(rec["cid"],rec["target"])
            if key in seen: raise ValueError("duplicate criterion/target in batch")
            seen.add(key)
            _stage_criterion(root,plan,rows,**rec,receipts=receipts,lease_state=lease_state)
        # A receipt changed during validation must never be published as PASS.
        for name,digest in [(n,d) for n,d in receipts.items() if isinstance(n,str)]:
            if not evidence_file(root,name) or hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest:
                raise ValueError("receipt changed during batch")
        write_json_atomic(criterion_path(root),plan)
    return len(records)


def pending_criteria(root, rows):
    plan = read_criteria(root)
    if plan is None:
        return None
    parents = {r["SCENARIO_ID"]: r for r in rows}
    return [{"id": cid, "group": plan["catalog"][cid], **item}
            for cid,item in plan["results"].items()
            if item["result"] != "PASS"
            and parents[cid.split(".")[0]]["RESULT"] != "NOT_APPLICABLE"
            and (not cid.startswith("P-019.") or parents["P-019"]["PERFORMANCE_PROFILE"] == OPTIONAL_SELECTED)]



def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def default_targets(group: str) -> str:
    return host_registry.targets(None, group)


def scopes(content: str, host_inventory=None) -> list[dict[str, str]]:
    result = []
    for match in SCENARIO_RE.finditer(content):
        sid, heading = match.groups()
        group = sid.split("-", 1)[0]
        condition = heading.rsplit(" — ", 1)[-1] if " — " in heading else ""
        state = "EXCLUDED_AI_MCP" if sid in EXCLUDED else (
            "CLI_PART_ONLY" if sid in MIXED else "CLI_ALL"
        )
        result.append({
            "SCENARIO_ID": sid,
            "ORIGINAL_HEADING": heading,
            "MANDATORY_OR_CONDITIONAL": condition,
            "SCOPE": state,
            "REMOVED_SUBSTEPS": (
                "Owner-explicit AI-support/MCP/Plugin exclusion" if sid in EXCLUDED
                else MIXED.get(sid, "")
            ),
            "TARGET_HOSTS": "excluded" if sid in EXCLUDED else host_registry.targets(host_inventory, "C" if host_inventory and group=="A" else group),
        })
    identifiers = [x["SCENARIO_ID"] for x in result]
    actual_groups = collections.Counter(x["SCENARIO_ID"][0] for x in result)
    if len(result) != 116 or len(set(identifiers)) != 116 or actual_groups != EXPECTED_GROUPS:
        raise ValueError("canonical Full User E2E 116-ID inventory drift")
    if any(not x["MANDATORY_OR_CONDITIONAL"] for x in result):
        raise ValueError("canonical scenario requirement label missing")
    if not EXCLUDED.issubset(identifiers) or not set(MIXED).issubset(identifiers):
        raise ValueError("explicit CLI-only scope mapping contains invalid ID")
    return result


def safe_root(root: Path):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("private run root must be an existing real directory")
    if root.stat().st_mode & 0o077:
        raise ValueError("run root must be owner-private (0700)")
    return root.resolve()


def campaign(root: Path) -> bool:
    path = safe_root(root) / "ledger/full-campaign.json"
    if path.is_symlink():
        raise ValueError("unsafe campaign file")
    return path.is_file()


def ledger_path(root: Path) -> Path:
    # A Full campaign keeps scenario-results.tsv for the canonical 116 rows of the release gate.
    return safe_root(root) / ("ledger/direct-results.tsv" if campaign(root) else "ledger/scenario-results.tsv")


def write_atomic(path: Path, rows: list[dict]):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", newline="", encoding="utf-8", dir=path.parent,
        prefix=".cli-only-ledger-", delete=False,
    ) as fh:
        temp = Path(fh.name)
        os.chmod(temp, 0o600)
        try:
            writer = csv.DictWriter(fh, fieldnames=FIELDS, delimiter="\t",
                                    extrasaction="raise")
            writer.writeheader()
            writer.writerows(rows)
            fh.flush()
            os.fsync(fh.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    os.replace(temp, path)


@serialized
def initialize(root: Path, canonical_text: str, source_head: str, *, extended_soak=False, host_inventory=None, extra_ids=(), proof=False, ai_criteria=None):
    if not HEAD_RE.fullmatch(source_head):
        raise ValueError("source_head must be exact 40-hex Git SHA")
    root = safe_root(root)
    if campaign(root) != (ai_criteria is not None):
        raise ValueError("a Full campaign is started by tools/full_e2e_campaign.py init")
    dst = ledger_path(root)
    meta = root / "ledger/contract-source.json"
    if dst.exists() or meta.exists() or criterion_path(root).exists():
        raise FileExistsError("current-run CLI-only inventory already initialized")
    inventory = scopes(canonical_text, host_inventory)
    catalog = criteria_catalog(canonical_text)
    run_id = root.name
    rows = []
    for scenario in inventory:
        excluded = scenario["SCOPE"] == "EXCLUDED_AI_MCP"
        rows.append({
            **scenario, "RUN_ID": run_id, "SOURCE_HEAD": source_head,
            "INSTALLED_HEAD": "", "ACTUAL_COMMAND": "",
            "RESULT": "EXCLUDED_AI_MCP" if excluded else "NOT_RUN",
            "EVIDENCE": "", "CLEANUP": "", "SKIP_REASON":
                "Excluded solely by owner: AI support/MCP/Plugin" if excluded else "",
            "START_UTC": "", "END_UTC": "",
            "PERFORMANCE_PROFILE": (OPTIONAL_SELECTED if extended_soak else OPTIONAL_UNSELECTED)
                if scenario["SCENARIO_ID"] == "P-019" else "",
            "NOTES": "",
        })
    frozen_hosts = host_registry.freeze(root, host_inventory)
    write_atomic(dst, rows)
    receipt = {
        "canonical_path": "docs/FULL_USER_E2E_SCENARIOS.md",
        "canonical_sha256": hashlib.sha256(canonical_text.encode()).hexdigest(),
        "repository_head": source_head,
        "frozen_utc": utc_now(),
        "row_count": len(rows),
        "criteria_sha256": hashlib.sha256(json.dumps(catalog,sort_keys=True).encode()).hexdigest(),
        "extended_soak_selected": bool(extended_soak),
        "excluded_ai_mcp": sum(x["SCOPE"] == "EXCLUDED_AI_MCP" for x in inventory),
        "in_scope": sum(x["SCOPE"] != "EXCLUDED_AI_MCP" for x in inventory),
        "execution_count": 0,
        "not_a_full_user_e2e": ai_criteria is None,
        "not_product_pass": True,
    }
    if frozen_hosts is not None:
        receipt["scenario_lifecycle_required"] = True
        if proof:
            receipt["proof_schema"] = proofs.SCHEMA
        if ai_criteria is not None:
            receipt["host_identity_required"] = True
        receipt["host_inventory_sha256"] = hashlib.sha256(frozen_hosts.read_bytes()).hexdigest()
    meta.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with meta.open("x", encoding="utf-8") as fh:
        os.chmod(meta, 0o600)
        json.dump(receipt, fh, indent=2)
        fh.write("\n")
    results, unassigned = {}, {}
    agents = host_registry.assigned(host_inventory, {"agent", "native-agent"})
    for cid in catalog:
        wanted, missing = execution.required_cells(cid, agents) if host_inventory else ([], [])
        results[cid] = {"result": "NOT_RUN"}
        if wanted:
            results[cid]["cells"] = {name: {"result": "NOT_RUN"} for name in wanted}
        for name in missing:
            unassigned.setdefault(name, []).append(cid)
    write_json_atomic(criterion_path(root), {"source_head": source_head, "canonical_sha256": receipt["canonical_sha256"], "catalog": catalog, "platforms_not_assigned": unassigned, "results": results})
    lifecycle.initialize(root, [r["SCENARIO_ID"] for r in rows] + list(extra_ids), host_inventory,
                         "cli" if ai_criteria is None else "campaign", {**catalog, **(ai_criteria or {})})
    return dst


def lifecycle_enabled(root):
    meta = safe_root(root) / "ledger/contract-source.json"
    required = meta.is_file() and json.loads(meta.read_text(encoding="utf-8")).get("scenario_lifecycle_required",False)
    if required and not lifecycle.path(root).is_file():
        raise ValueError("required scenario lifecycle ledger missing")
    return bool(required or lifecycle.path(root).is_file())


def read_ledger(root: Path):
    meta = safe_root(root) / "ledger/contract-source.json"
    if meta.is_file():
        host_registry.verify_frozen(root, json.loads(meta.read_text(encoding="utf-8")))
    with ledger_path(root).open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise ValueError("result ledger schema changed unexpectedly")
        rows = list(reader)
    if len(rows) != 116 or len({x["SCENARIO_ID"] for x in rows}) != 116:
        raise ValueError("scenario ledger coverage drift")
    return rows


@serialized
def suspend(root, sid, *, continuation, cleanup, cleanup_evidence, failed_targets=None):
    """Free the hosts of an unfinished scenario; its row stays IN_PROGRESS."""
    rows = read_ledger(root)
    row = next((r for r in rows if r["SCENARIO_ID"] == sid), None)
    entry = lifecycle.suspend(root, sid, continuation, cleanup, cleanup_evidence, failed_targets)
    if row is not None:
        row.update(RESULT="IN_PROGRESS", NOTES=continuation, START_UTC=row["START_UTC"] or entry["started_utc"], END_UTC="")
        write_atomic(ledger_path(root), rows)
    return entry


@serialized
def record(
    root: Path, sid: str, *, result: str, target: str,
    installed_head: str, command: str, cleanup: str,
    evidence: str, skip_reason: str, notes: str, cleanup_evidence: str = "", failed_targets=None,
):
    if result not in OUTCOMES - {"NOT_RUN", "EXCLUDED_AI_MCP"}:
        raise ValueError("cannot invent or erase a scenario disposition")
    if installed_head and not HEAD_RE.fullmatch(installed_head):
        raise ValueError("installed Source HEAD must be an exact SHA or unknown")
    if result in BLOCKED | {"FAIL_PRECONDITION", "PARTIAL", "FAIL"} and not skip_reason:
        raise ValueError("blocked/failed/partial criterion needs actual reason")
    if result in POSITIVE and not (target and command and evidence and
                                cleanup in {"DONE", "NO_OWNED_RESOURCES"}):
        raise ValueError("PASS requires actual command, evidence and verified cleanup")
    safe_root(root)
    rows = read_ledger(root)
    matching = [x for x in rows if x["SCENARIO_ID"] == sid]
    if not matching:
        raise ValueError("not a canonical scenario ID")
    current = matching[0]
    if current["SCOPE"] == "EXCLUDED_AI_MCP":
        raise ValueError("excluded AI/MCP scenario cannot be promoted into CLI-only E2E")
    # The row is written before the lease ends. When the process stopped in
    # between, the same command finishes the close instead of being refused.
    lease = lifecycle.active(root, sid) if lifecycle_enabled(root) else None
    if lease and current["RESULT"] == result and current["END_UTC"] >= lease["started_utc"] and current["EVIDENCE"] == evidence:
        lifecycle.close(root, sid, result, cleanup, cleanup_evidence or evidence, skip_reason, failed_targets=failed_targets)
        return current
    if current["RESULT"] in POSITIVE | {"NOT_APPLICABLE"}:
        raise ValueError("freeze passed evidence; use a new RUN_ID to retest")
    plan = read_criteria(root)
    groups = [item for key,item in plan["results"].items() if key.startswith(sid+".")] if plan else []
    strict = lifecycle_enabled(root)
    if strict:
        lifecycle.require_active(root,sid,target.split(";") if target else None)
        if result != "IN_PROGRESS":
            if result != "NOT_APPLICABLE" and any(g["result"] in {"NOT_RUN","PARTIAL"} for g in groups):
                raise ValueError("finish every runnable criterion; record concrete dependency blockers before leaving scenario")
            failures=any(g["result"] in {"FAIL","FAIL_PRECONDITION"} for g in groups)
            blocked=any(g["result"] in BLOCKED for g in groups)
            passed=any(g["result"]=="PASS" or any(c["result"]=="PASS" for c in g.get("cells",{}).values()) for g in groups)
            if failures and result not in {"FAIL","FAIL_PRECONDITION"}:
                raise ValueError("observed product failure cannot be hidden by PARTIAL or BLOCKED")
            if result == "PARTIAL" and not (blocked and passed and not failures):
                raise ValueError("PARTIAL requires passed criteria and concrete blocked criteria; incomplete work stays IN_PROGRESS")
            if result in BLOCKED and (not blocked or passed):
                raise ValueError("mixed PASS/blocked criteria require PARTIAL; pure BLOCKED requires concrete evidence")
            if result in {"FAIL","FAIL_PRECONDITION"} and not failures and cleanup in lifecycle.CLEAN:
                raise ValueError("failed scenario requires observed failed criterion or cleanup failure")
            if result != "NOT_APPLICABLE" and not (target and command and evidence):
                raise ValueError("terminal scenario requires actual evidence")
            cleanup_evidence = cleanup_evidence or evidence
            lifecycle.evidence(root,cleanup_evidence)
            left = open_forms(root, sid)
            if left and result != "NOT_APPLICABLE":
                raise ValueError("%d command forms of this scenario have no result yet, first: %s" % (len(left), left[0]))
            if result in POSITIVE and campaign(root):
                gaps = positive_gaps(root, sid, plan)
                if gaps:
                    raise ValueError("a PASS of this scenario still lacks: " + "; ".join(gaps[:4]))
            if result in POSITIVE and proofs.required(root):
                short = proofs.shortfall(sid, scenario_proofs(root, groups))
                if short:
                    raise ValueError("required repetitions are missing: " + "; ".join(short))
    if result == "NOT_APPLICABLE":
        if sid != "P-020" or not (skip_reason and target and command and evidence and evidence_file(root, evidence)):
            raise ValueError("N/A only for documented unsupported P-020 impairment, with actual evidence")
        if current["RESULT"] in {"FAIL", "FAIL_PRECONDITION"} or any(item["result"] in {"FAIL", "FAIL_PRECONDITION"} for item in groups):
            raise ValueError("cannot waive an observed failure")
        if not skip_reason.startswith("INFRASTRUCTURE_UNSUPPORTED:"):
            raise ValueError("missing access, denial or unfinished setup is not N/A")
    if result == "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED":
        if not sid.startswith("P-") or not skip_reason.startswith("NO_APPROVED_NUMERIC_SLO:"):
            raise ValueError("only completed performance functionality with absent numeric SLO")
    if result in POSITIVE:
        if plan is not None:
            if not groups or any(item["result"] != "PASS" for item in groups):
                raise ValueError("all criterion groups need exact-candidate PASS evidence first")
            for item in [c for g in groups for c in (g.get("cells") or {"": g}).values()]:
                if not evidence_file(root, item["evidence"]) or hashlib.sha256((root / item["evidence"]).read_bytes()).hexdigest() != item["receipt_sha256"]:
                    raise ValueError("criterion evidence changed or missing")
        elif result != "PASS":
            raise ValueError("new functional-only qualification requires a frozen criterion plan")
        # Bundles correctly report the content parent for a generated-only
        # provenance candidate. Preserve exact-Git binding rather than
        # misclassifying a legitimate build as stale (or accepting an ancestor).
        bound_installed_head(CANONICAL.parents[1], current["SOURCE_HEAD"], installed_head)
        if not evidence_file(root, evidence):
            raise ValueError("PASS evidence path must be safe and contain actual output")
    if evidence and not evidence_file(root, evidence):
        raise ValueError("evidence file absent, empty or outside private RUN_ID")
    current.update({
        "INSTALLED_HEAD": installed_head,
        "TARGET_HOSTS": target,
        "ACTUAL_COMMAND": command,
        "RESULT": result,
        "EVIDENCE": evidence,
        "CLEANUP": cleanup,
        "SKIP_REASON": skip_reason,
        "START_UTC": current["START_UTC"] or utc_now(),
        "END_UTC": utc_now() if result != "IN_PROGRESS" else "",
        "NOTES": notes,
    })
    if strict and result != "IN_PROGRESS":
        lifecycle.close(root,sid,result,cleanup,cleanup_evidence,skip_reason,commit_parent=lambda:write_atomic(ledger_path(root), rows),failed_targets=failed_targets)
    else:
        write_atomic(ledger_path(root), rows)
    return current


def positive_gaps(root, sid, plan):
    """Platforms without a host and command forms that did not pass. The release gate accepts neither."""
    gaps = ["no host for %s of %s" % (name, c) for name, cids in plan.get("platforms_not_assigned", {}).items()
            for c in cids if c.startswith(sid + ".")]
    data = json.loads((safe_root(root) / "ledger/companion.json").read_text(encoding="utf-8"))
    for fid, row in data["plan"]["commands"].items():
        if row["primary"] == sid:
            gaps += ["form %s@%s" % (fid, c) for c in row["cells"] if data["results"][fid].get(c, {}).get("result") != "PASS"]
    return gaps


def open_forms(root, sid):
    """Command forms owned by this scenario without a result, when the run has a command ledger."""
    path = safe_root(root) / "ledger/companion.json"
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return sorted("%s@%s" % (fid, cell) for fid, row in data["plan"]["commands"].items() if row.get("primary") == sid
                  for cell, item in data["results"][fid].items() if item["result"] == "NOT_RUN")


def scenario_proofs(root, groups):
    """Every distinct proof behind the PASS records of one scenario."""
    names = {a["evidence"] for g in groups for a in g.get("attempts", []) if a["result"] == "PASS"}
    return [proofs.load_proof(root, n) for n in sorted(names)]


def evidence_file(root: Path, relative: str):
    if not relative or Path(relative).is_absolute():
        return False
    base = safe_root(root)
    rel = Path(relative)
    if ".." in rel.parts:
        return False
    path = base
    for part in rel.parts:
        path /= part
        if path.is_symlink():
            return False
    return path.is_relative_to(base) and path.is_file() and path.stat().st_size > 0


def summary(rows: list[dict], plan=None):
    included = [r for r in rows if r["SCOPE"] != "EXCLUDED_AI_MCP"]
    counts = collections.Counter(r["RESULT"] for r in included)
    selected = any(r["SCENARIO_ID"] == "P-019" and r.get("PERFORMANCE_PROFILE") == OPTIONAL_SELECTED for r in included)
    mandatory = [r for r in included if r["SCENARIO_ID"] != "P-019" or selected]
    def accepted_na(r):
        return r["SCENARIO_ID"] == "P-020" and r["RESULT"] == "NOT_APPLICABLE" and r.get("SKIP_REASON", "").startswith("INFRASTRUCTURE_UNSUPPORTED:") and bool(r.get("EVIDENCE"))
    pending = any(r["RESULT"] in {"NOT_RUN", "IN_PROGRESS"} or (r["RESULT"]=="PARTIAL" and not r.get("END_UTC")) for r in mandatory)
    all_dispositioned = not pending
    observed_failure = any(r["RESULT"] in {"FAIL", "FAIL_PRECONDITION"} for r in included)
    if plan is not None:
        by_id = {r["SCENARIO_ID"]: r for r in included}
        observed_failure |= any(item["result"] in {"FAIL", "FAIL_PRECONDITION"} for item in plan["results"].values())
        observed_failure |= bool(plan.get("late_failures"))
        all_dispositioned &= not any(item["result"] in {"NOT_RUN", "PARTIAL"} for cid,item in plan["results"].items()
            if by_id[cid.split(".")[0]]["RESULT"] != "NOT_APPLICABLE"
            and (not cid.startswith("P-019.") or selected))
    performance = [r for r in mandatory if r["SCENARIO_ID"].startswith("P-")]
    numeric_qualified = bool(performance) and all(r["RESULT"] == "PASS" or accepted_na(r) for r in performance)
    functional = bool(mandatory) and not observed_failure and all(r["RESULT"] in POSITIVE or accepted_na(r) for r in mandatory)
    qualified = functional and all(r["RESULT"] == "PASS" or accepted_na(r) for r in mandatory)
    return {
        "SCENARIOS_CANONICAL": len(rows),
        "SCENARIOS_CLI_SCOPE": len(included),
        "EXCLUDED_AI_MCP": len(rows) - len(included),
        "PASS": counts["PASS"],
        "NOT_RUN": counts["NOT_RUN"],
        "IN_PROGRESS": counts["IN_PROGRESS"],
        "FAIL": counts["FAIL"],
        "FAIL_PRECONDITION": counts["FAIL_PRECONDITION"],
        "PARTIAL": counts["PARTIAL"],
        "BLOCKED": sum(counts[key] for key in BLOCKED),
        "MEASURED_NOT_QUALIFIED": counts["MEASURED_NOT_QUALIFIED"],
        "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED": counts["FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED"],
        "NOT_APPLICABLE": counts["NOT_APPLICABLE"],
        "EXTENDED_SOAK_SELECTED": selected,
        "CLI_FUNCTIONAL_E2E_PASS": functional,
        "PERFORMANCE_NUMERIC_QUALIFIED": numeric_qualified,
        "EXECUTABLE_SCOPE_COMPLETE": all_dispositioned,
        "ALL_APPLICABLE_CLI_E2E_PASS": qualified,
        "FULL_USER_E2E_PASS": False,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["init", "record", "suspend", "summary", "record-criterion", "remaining"])
    p.add_argument("--run-root", type=Path, required=True)
    p.add_argument("--source-head")
    p.add_argument("--scenario-id")
    p.add_argument("--criterion-id")
    p.add_argument("--extended-soak", action="store_true")
    p.add_argument("--continuation", default="", help="next user goal of a suspended scenario")
    p.add_argument("--failed-targets", default="", help="hosts whose cleanup failed; default is the whole lease")
    p.add_argument("--result")
    p.add_argument("--target", default="")
    p.add_argument("--installed-head", default="")
    p.add_argument("--actual-command", default="")
    p.add_argument("--evidence", default="")
    p.add_argument("--cleanup", default="")
    p.add_argument("--cleanup-evidence", default="")
    p.add_argument("--skip-reason", default="")
    p.add_argument("--notes", default="")
    args = p.parse_args()
    failed = [x for x in args.failed_targets.split(";") if x]
    if args.action == "init":
        if not args.source_head:
            p.error("init needs --source-head")
        initialize(args.run_root, CANONICAL.read_text(encoding="utf-8"), args.source_head, extended_soak=args.extended_soak, host_inventory=host_registry.load(), proof=True)
    elif args.action == "record":
        if not args.scenario_id or not args.result:
            p.error("record requires --scenario-id and --result")
        record(args.run_root, args.scenario_id, result=args.result,
               target=args.target, installed_head=args.installed_head,
               command=args.actual_command, evidence=args.evidence,
               cleanup=args.cleanup, skip_reason=args.skip_reason,
               notes=args.notes, cleanup_evidence=args.cleanup_evidence, failed_targets=failed)
    elif args.action == "suspend":
        if not args.scenario_id:
            p.error("suspend requires --scenario-id")
        suspend(args.run_root, args.scenario_id, continuation=args.continuation, cleanup=args.cleanup,
                cleanup_evidence=args.cleanup_evidence, failed_targets=failed)
    elif args.action == "record-criterion":
        if not args.criterion_id or not args.result:
            p.error("record-criterion requires --criterion-id and --result")
        record_criterion(args.run_root, args.criterion_id, result=args.result,
                         installed_head=args.installed_head, target=args.target,
                         command=args.actual_command, evidence=args.evidence, reason=args.skip_reason)
    rows = read_ledger(args.run_root)
    plan = read_criteria(args.run_root)
    report = summary(rows, plan)
    if plan is not None:
        report["PLATFORMS_NOT_ASSIGNED"] = {k: len(v) for k, v in plan.get("platforms_not_assigned", {}).items()}
        report["PASS_AFTER_TEST_ERROR"] = sorted(cid for cid, item in plan["results"].items()
            if any(a["reason"].startswith(RETEST) for a in item.get("attempts", [])))
        report["LATE_FAILURES"] = sorted({f["criterion"] for f in plan.get("late_failures", [])})
        if report["PLATFORMS_NOT_ASSIGNED"]:
            report["ALL_APPLICABLE_CLI_E2E_PASS"] = False
    if lifecycle_enabled(args.run_root):
        with lifecycle.transaction(args.run_root,audit=args.action=="summary") as (state,_):
            report["ACTIVE_SCENARIOS"] = sorted(state["sessions"])
            report["QUARANTINED_RESOURCES"] = sorted(state["quarantine"])
            report["SUSPENDED_SCENARIOS"] = {s: x["continuation"] for s, x in state.get("suspended", {}).items()}
            if state["sessions"] or state["quarantine"]:
                for key in ("EXECUTABLE_SCOPE_COMPLETE","CLI_FUNCTIONAL_E2E_PASS","ALL_APPLICABLE_CLI_E2E_PASS"):
                    report[key]=False
    if args.action == "remaining":
        pending = pending_criteria(args.run_root, rows)
        report["remaining_criteria"] = pending
        report["remaining_scenarios"] = [r["SCENARIO_ID"] for r in rows
            if r["SCOPE"] != "EXCLUDED_AI_MCP" and r["RESULT"] not in POSITIVE | {"NOT_APPLICABLE"}
            and (r["SCENARIO_ID"] != "P-019" or report["EXTENDED_SOAK_SELECTED"])]
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError) as exc:
        raise SystemExit("CLI_E2E_ERROR: %s" % exc)
