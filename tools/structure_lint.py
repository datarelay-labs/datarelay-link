#!/usr/bin/env python3
"""Structural-violation ratchet (AST based; no third-party dependency).

Finds code shapes that previously produced repeated defects and compares them with
the registered baseline `.engineering/structure-baseline.json`.

Rules
  S1  `SET status =` written by a literal SQL statement outside the audited writer
      (state changes must go through the transition table).
  S2  Write SQL (UPDATE/INSERT/DELETE, literal or built with f-string/format/concatenation, or
      executescript) executed outside a writer scope: a function handed to _mutate/operate/
      transition, a `with ...batch()` block, or the owner modules (control plane, transitions).
  S3  Conditional UPDATE (status/version guard in WHERE) whose result is discarded,
      so a lost race or a skipped row is silent.
  S4  Manual `_batch_mode` assignment (use the re-entrant batch context).
  S5  Raw `commit()` / `rollback()` call outside the connection owner.
  S6  Exception handler whose body only passes/continues, including narrow handlers;
      broad handlers that warn and then report affirmative success are also findings.
  S7  UPDATE/DELETE whose cursor is bound to a name that is never read (rowcount unchecked).

A rule is only widened by raising ANALYZER_VERSION; `--adopt` then records the newly visible
legacy findings once (the baseline never grows otherwise). Closing a rule needs behavioural
evidence: baseline `closure_evidence` maps each closed rule to retro-detection ids whose
verifier fails on the defective tree. A clean AST scan alone is never a closure.

Baseline entries are keyed `rule:file:qualname:ordinal` and carry the line, the SQL
target or statement summary, the cause, and the step that removes it. The check fails
on any new finding and on any stale entry (a fixed finding must leave the baseline),
so the count can only decrease. Rules listed in `closed_rules` must have zero
findings and no baseline entries.

Usage
  tools/structure_lint.py --check [--against REF]
  tools/structure_lint.py --list [--rule S1]
  tools/structure_lint.py --init            (first baseline only; refuses to add later)
  tools/structure_lint.py --prune           (drop fixed entries, refresh line numbers)
  tools/structure_lint.py --adopt           (after an ANALYZER_VERSION bump: record new findings once)
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / ".engineering" / "structure-baseline.json"

RULES = {
    "S1": "SET status literal outside the audited transition writer",
    "S2": "write SQL executed outside a writer scope",
    "S3": "conditional UPDATE result discarded (rowcount unchecked)",
    "S4": "manual _batch_mode assignment",
    "S5": "raw commit/rollback outside the connection owner",
    "S6": "broad except that swallows the failure",
    "S7": "UPDATE/DELETE result bound but never read (rowcount unchecked)",
}
ANALYZER_VERSION = 7
# Where a rule is allowed by design: "file:qualname" prefixes. Keep empty until the
# replacement (transition(), plane.batch(), connection owner) exists.
ALLOWED: dict[str, tuple[str, ...]] = {r: () for r in RULES}
ALLOWED["S4"] = ("lib/drlink_control_plane.py:ControlPlane.batch",)  # the one place that owns the scope
# S2: the owner modules are the writer layer itself.
ALLOWED["S2"] = ("lib/drlink_control_plane.py:", "lib/drlink_transitions.py:")
WRITER_CALLS = ("_mutate", "operate", "transition")  # a function passed to these runs in a writer scope
# SQL transaction statements are permitted only in these routines that explicitly
# acquire/own the boundary (or return a borrowed connection to the pool). Keep this
# list function-scoped; module-wide exemptions would hide caller-owned boundaries.
SQL_TRANSACTION_OWNERS = {
    "lib/drlink_control_db.py": {"batch"},
    "lib/drlink_control_plane.py": {
        "_commit_open_transaction", "_rollback_open_transaction", "_return_worker_conn",
    },
    "lib/drlink_v24.py": {
        "snapshot_legacy_server_execution_rules", "resolve_ai_execution_grant",
        "_transition_agent_remote_service", "_synchronize_agent_remote_services_locked",
    },
    "lib/drlink_configuration_bundle.py": {"apply_change_plan"},
}

SET_STATUS = re.compile(r"\bSET\s+status\s*=", re.I)
STATUS_ASSIGNMENT = re.compile(r"(?:^|,)\s*status\s*=", re.I)
WRITE_SQL = re.compile(r"^\s*(UPDATE|INSERT|DELETE)\b", re.I)
GUARDED_UPDATE = re.compile(r"^\s*UPDATE\b.*\bWHERE\b.*\b(status|row_version|revision)\b", re.I | re.S)
TABLE = re.compile(r"^\s*(?:UPDATE|INSERT\s+(?:OR\s+\w+\s+)?INTO|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)", re.I)

# Step that is planned to remove each rule's findings (v2 design section 6).
REMOVAL_STEP = {"S1": "2/3", "S2": "3", "S3": "2/3", "S4": "1", "S5": "2/3", "S6": "3", "S7": "3"}


def _static_sql(node) -> str | None:
    """Static text of a SQL argument: literal, f-string, `+`/`%` concatenation or `.format`.

    Dynamic parts become `?` so the statement keyword and the SET/WHERE shape stay visible."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else "?" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = _static_sql(node.left)
        right = _static_sql(node.right) if isinstance(node.op, ast.Add) else ""
        if left is not None:
            return left + (right if right is not None else "?")
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
        return _static_sql(node.func.value)
    return None


def _sql_arg(call: ast.Call):
    return _static_sql(call.args[0]) if call.args else None


def _sets_status(sql: str) -> bool:
    """Detect status writes anywhere in a comma-separated SET assignment list."""
    match = re.search(r"\bSET\b(.*?)(?:\bWHERE\b|$)", sql, re.I | re.S)
    return bool(match and STATUS_ASSIGNMENT.search(match.group(1)))


def _writer_names(tree) -> set[str]:
    """Names of functions handed to a writer entry point (`_mutate(write)`, `operate(..., writer)`)."""
    names: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            f = n.func
            fname = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if fname in WRITER_CALLS:
                for a in list(n.args) + [k.value for k in n.keywords]:
                    if isinstance(a, ast.Name):
                        names.add(a.id)
    return names


def _writes_sql(sql: str, call_name: str) -> bool:
    if WRITE_SQL.match(sql):
        return True
    return call_name == "executescript" and bool(re.search(r"\b(UPDATE|INSERT|DELETE)\b", sql, re.I))


class Scanner(ast.NodeVisitor):
    def __init__(self, rel: str, writers: set[str] | None = None):
        self.rel = rel
        self.writers = writers or set()
        self.writer_stack: list[bool] = []
        self.in_batch = 0
        self.func_stack: list[ast.AST] = []
        self._seen: set[int] = set()
        self.stack: list[str] = []
        self.found: list[dict] = []
        self.ordinals: dict[tuple[str, str], int] = {}
        self._discarded: set[int] = set()

    def qual(self) -> str:
        return ".".join(self.stack) or "<module>"

    def add(self, rule: str, node: ast.AST, detail: str, cause: str):
        qual = self.qual()
        if any(f"{self.rel}:{qual}".startswith(p) for p in ALLOWED[rule]):
            return
        n = self.ordinals.get((rule, qual), 0)
        self.ordinals[(rule, qual)] = n + 1
        self.found.append({
            "key": f"{rule}:{self.rel}:{qual}:{n}",
            "rule": rule,
            "line": getattr(node, "lineno", 0),
            "detail": detail,
            "cause": cause,
            "step": REMOVAL_STEP[rule],
        })

    def _scoped(self, node, name):
        self.stack.append(name)
        self.generic_visit(node)
        self.stack.pop()

    def in_writer_scope(self) -> bool:
        return bool(self.in_batch or (self.writer_stack and any(self.writer_stack)))

    def visit_With(self, node):
        batch = any(isinstance(i.context_expr, ast.Call) and isinstance(i.context_expr.func, ast.Attribute)
                    and i.context_expr.func.attr == "batch" for i in node.items)
        self.in_batch += int(batch)
        self.generic_visit(node)
        self.in_batch -= int(batch)

    def visit_ClassDef(self, node):
        self._scoped(node, node.name)

    def visit_FunctionDef(self, node):
        self.writer_stack.append(node.name in self.writers or (bool(self.writer_stack) and self.writer_stack[-1]))
        self.func_stack.append(node)
        self._check_unread_results(node)
        self._scoped(node, node.name)
        self.func_stack.pop()
        self.writer_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Expr(self, node):
        if isinstance(node.value, ast.Call):
            self._discarded.add(id(node.value))
        self.generic_visit(node)

    def visit_Call(self, node):
        fn = node.func
        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        if name in ("commit", "rollback") and isinstance(fn, ast.Attribute):
            self.add("S5", node, f".{name}()", "transaction boundary owned by the caller, not the connection owner")
        if name in ("execute", "executemany", "executescript"):
            sql = _sql_arg(node)
            if sql:
                # S5 also covers SQL spelling of transaction boundaries. SAVEPOINT
                # control is intentionally distinct: ROLLBACK TO does not end the
                # caller's transaction.
                boundary = re.match(r"^\s*(COMMIT|END|ROLLBACK)(?!\s+TO\b)\b", sql, re.I)
                if boundary:
                    command = boundary.group(1).upper()
                    owner = bool(self.stack and self.stack[-1] in SQL_TRANSACTION_OWNERS.get(self.rel, set()))
                    if not owner:
                        self.add("S5", node, f"SQL {command}", "transaction boundary owned by the caller, not the connection owner")
                table = (TABLE.match(sql) or [None, "?"])[1]
                if _sets_status(sql):
                    self.add("S1", node, f"table={table}", "status changed without transition validation")
                if _writes_sql(sql, name) and not self.in_writer_scope():
                    self.add("S2", node, f"table={table}", "write outside a writer scope (transition/operate/_mutate/batch)")
                if GUARDED_UPDATE.match(sql) and id(node) in self._discarded:
                    self.add("S3", node, f"table={table}", "guarded UPDATE result discarded; lost race is silent")
        self.generic_visit(node)

    def _check_unread_results(self, fn):
        """S7: `cur = conn.execute("UPDATE|DELETE ...")` where `cur` is never read afterwards."""
        for stmt in ast.walk(fn):
            if not (isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call)):
                continue
            call = stmt.value
            f = call.func
            if not (isinstance(f, ast.Attribute) and f.attr in ("execute", "executemany")):
                continue
            if id(stmt) in self._seen:
                continue
            self._seen.add(id(stmt))
            sql = _sql_arg(call)
            if not sql or not re.match(r"^\s*(UPDATE|DELETE)\b", sql, re.I):
                continue
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    loads = [n for n in ast.walk(fn) if isinstance(n, ast.Name) and n.id == t.id
                             and isinstance(n.ctx, ast.Load)]
                    if not loads:
                        table = (TABLE.match(sql) or [None, "?"])[1]
                        self.stack.append(fn.name)
                        self.add("S7", stmt, f"table={table}", "write result bound but never read; a skipped row is silent")
                        self.stack.pop()

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Attribute) and t.attr == "_batch_mode":
                in_init = bool(self.stack) and self.stack[-1] == "__init__"
                if not (in_init and isinstance(node.value, ast.Constant) and node.value.value is False):
                    self.add("S4", node, "_batch_mode=", "hand-rolled batch scope that must be restored on every path")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        if (_swallows_only_noop_control_flow(node.body)
                or (_is_broad_exception_handler(node)
                    and _warns_then_returns_affirmative_success(node.body))):
            self.add("S6", node, "exception swallowed or reports success",
                     "failure swallowed; caller cannot tell success from failure")
        self.generic_visit(node)


def _is_broad_exception_handler(node: ast.ExceptHandler) -> bool:
    def contains_broad(expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            return expr.id in ("Exception", "BaseException")
        if isinstance(expr, ast.Tuple):
            return any(contains_broad(item) for item in expr.elts)
        return False

    return node.type is None or contains_broad(node.type)


def _swallows_only_noop_control_flow(body: list[ast.stmt]) -> bool:
    """Recognize pass/continue handlers through control-flow-only wrappers.

    An `if` without an `else` has an implicit empty branch, which also swallows
    the exception. Any substantive statement (including logging or a raise)
    keeps the existing narrow rule from flagging the handler.
    """
    def suite(stmts: list[ast.stmt]) -> bool:
        for stmt in stmts:
            if isinstance(stmt, (ast.Pass, ast.Continue)):
                continue
            if isinstance(stmt, ast.If):
                if not suite(stmt.body) or not suite(stmt.orelse):
                    return False
                continue
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                if not suite(stmt.body) or not suite(stmt.orelse):
                    return False
                continue
            if isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                if (not suite(stmt.body) or not suite(stmt.orelse) or not suite(stmt.finalbody)
                        or any(not suite(handler.body) for handler in stmt.handlers)):
                    return False
                continue
            match_node = getattr(ast, "Match", ())
            if match_node and isinstance(stmt, match_node):
                if any(not suite(case.body) for case in stmt.cases):
                    return False
                continue
            return False
        return True

    return suite(body)


def _warns_then_returns_affirmative_success(body: list[ast.stmt]) -> bool:
    """Detect a broad handler that warns of failure, then reports success.

    Walk control-flow suites, but do not treat a nested function's return as the
    outcome of the exception handler itself. A bare `return True` is not enough:
    security predicates intentionally return True when uncertainty must fail
    closed, so require an explicit warning/error log in the same handler.
    """
    warned = False

    def has_failure_warning(node: ast.AST) -> bool:
        return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr in ("warning", "error", "exception")
                   for n in ast.walk(node))

    def suite(stmts: list[ast.stmt]) -> bool:
        nonlocal warned
        for stmt in stmts:
            if has_failure_warning(stmt):
                warned = True
            if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                if warned:
                    return True
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            children = []
            if isinstance(stmt, ast.If):
                children.extend((stmt.body, stmt.orelse))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                children.extend((stmt.body, stmt.orelse))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                children.append(stmt.body)
            elif isinstance(stmt, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                children.extend((stmt.body, stmt.orelse, stmt.finalbody))
                children.extend(handler.body for handler in stmt.handlers)
            elif isinstance(stmt, getattr(ast, "Match", ())):
                children.extend(case.body for case in stmt.cases)
            if any(suite(child) for child in children):
                return True
        return False

    return suite(body) and warned


def _python_files():
    seen = []
    for pattern in ("lib/*.py", "server/*.py", "tools/*"):
        for p in sorted(ROOT.glob(pattern)):
            if not p.is_file():
                continue
            if p.suffix != ".py":
                try:
                    first = p.read_text(encoding="utf-8").split("\n", 1)[0]
                except (UnicodeDecodeError, OSError) as exc:
                    raise SystemExit(f"structure-lint: cannot inspect {p.relative_to(ROOT)}: {exc}") from exc
                if not (first.startswith("#!") and "python" in first):
                    continue
            seen.append(p)
    return seen


def scan() -> list[dict]:
    out: list[dict] = []
    for p in _python_files():
        rel = str(p.relative_to(ROOT))
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=rel)
        except SyntaxError as exc:
            raise SystemExit(f"structure-lint: cannot parse {rel}: {exc}")
        s = Scanner(rel, _writer_names(tree))
        s.visit(tree)
        out.extend(s.found)
    return out


def load_baseline(text: str | None = None) -> dict:
    if text is None:
        if not BASELINE.exists():
            return {"phase": "ratchet", "analyzer_version": ANALYZER_VERSION, "closed_rules": [], "closure_evidence": {}, "entries": {}}
        text = BASELINE.read_text(encoding="utf-8")
    return json.loads(text)


def write_baseline(data: dict):
    BASELINE.parent.mkdir(parents=True, exist_ok=True)
    BASELINE.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def counts(entries: dict) -> dict:
    c = {r: 0 for r in RULES}
    for e in entries.values():
        c[e["rule"]] += 1
    return c


def cmd_check(against: str | None) -> int:
    base = load_baseline()
    entries = base["entries"]
    cur = {f["key"]: f for f in scan()}
    new = sorted(set(cur) - set(entries))
    stale = sorted(set(entries) - set(cur))
    closed = [r for r in base.get("closed_rules", []) if any(e["rule"] == r for e in cur.values())]
    bad = 0
    if int(base.get("analyzer_version", 1)) < ANALYZER_VERSION:
        print(f"ANALYZER-VERSION baseline {base.get('analyzer_version', 1)} < {ANALYZER_VERSION}; run --adopt once")
        bad += 1
    for msg in _closure_problems(base, cur):
        print(msg)
        bad += 1
    for k in new:
        f = cur[k]
        print(f"NEW   {k} line {f['line']} ({f['detail']}): {f['cause']}")
        bad += 1
    for k in stale:
        print(f"STALE {k}: no longer found; run --prune so the baseline only shrinks")
        bad += 1
    for r in closed:
        print(f"CLOSED-RULE {r} has findings: {RULES[r]}")
        bad += 1
    if against:
        try:
            old_text = subprocess.run(["git", "show", f"{against}:.engineering/structure-baseline.json"],
                                      cwd=ROOT, capture_output=True, text=True, check=True).stdout
            old_base = load_baseline(old_text)
            if int(old_base.get("analyzer_version", 1)) != ANALYZER_VERSION:
                print(f"structure-lint: {against} used analyzer {old_base.get('analyzer_version', 1)}; "
                      f"counts are not comparable, skipped")
                old_base = None
            old = counts(old_base["entries"]) if old_base else None
            now = counts(entries)
            for r in (RULES if old else ()):
                if now[r] > old[r]:
                    print(f"GREW  {r}: {old[r]} -> {now[r]} versus {against}")
                    bad += 1
        except subprocess.CalledProcessError:
            print(f"structure-lint: no baseline at {against}; monotonic comparison skipped")
    c = counts(cur)
    print("structure-lint:", "FAIL" if bad else "OK", "findings", json.dumps(c, sort_keys=True))
    return 1 if bad else 0


def _retro_ids() -> set[str]:
    path = ROOT / ".engineering" / "retro-detection.json"
    try:
        return {d["id"] for d in json.loads(path.read_text(encoding="utf-8"))["defects"]}
    except (OSError, ValueError, KeyError):
        return set()


def _closure_problems(base: dict, cur: dict) -> list[str]:
    """A closed rule needs behavioural evidence, not only a clean AST scan."""
    problems = []
    evidence = base.get("closure_evidence", {})
    known = _retro_ids()
    for r in base.get("closed_rules", []):
        ids = evidence.get(r) or []
        if not ids:
            problems.append(f"CLOSED-RULE {r} has no closure_evidence (retro-detection ids)")
        for i in ids:
            if i not in known:
                problems.append(f"CLOSED-RULE {r}: evidence id {i} is not in the retro-detection manifest")
    return problems


def cmd_adopt():
    base = load_baseline()
    if int(base.get("analyzer_version", 1)) >= ANALYZER_VERSION:
        raise SystemExit("structure-lint: --adopt needs a higher ANALYZER_VERSION than the baseline")
    cur = {f["key"]: f for f in scan()}
    added = 0
    for k, f in cur.items():
        if k not in base["entries"]:
            base["entries"][k] = {kk: f[kk] for kk in ("rule", "line", "detail", "cause", "step")}
            added += 1
    base["analyzer_version"] = ANALYZER_VERSION
    write_baseline(base)
    print(f"structure-lint: adopted {added} finding(s) at analyzer version {ANALYZER_VERSION}",
          json.dumps(counts(base["entries"]), sort_keys=True))


def cmd_list(rule: str | None):
    for f in sorted(scan(), key=lambda f: f["key"]):
        if not rule or f["rule"] == rule:
            print(f"{f['key']}\tline {f['line']}\t{f['detail']}\t{f['cause']}\tstep {f['step']}")


def cmd_init():
    if BASELINE.exists() and load_baseline()["entries"]:
        raise SystemExit("structure-lint: baseline exists; --init refuses to add entries (ratchet)")
    entries = {f["key"]: {k: f[k] for k in ("rule", "line", "detail", "cause", "step")} for f in scan()}
    write_baseline({"phase": "ratchet", "analyzer_version": ANALYZER_VERSION, "closed_rules": [],
                    "closure_evidence": {}, "entries": entries})
    print("structure-lint: baseline", json.dumps(counts(entries), sort_keys=True))


def cmd_prune():
    base = load_baseline()
    cur = {f["key"]: f for f in scan()}
    before = len(base["entries"])
    base["entries"] = {k: {kk: cur[k][kk] for kk in ("rule", "line", "detail", "cause", "step")}
                       for k in base["entries"] if k in cur}
    write_baseline(base)
    print(f"structure-lint: pruned {before - len(base['entries'])}, remaining {len(base['entries'])}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--list", action="store_true")
    g.add_argument("--init", action="store_true")
    g.add_argument("--prune", action="store_true")
    g.add_argument("--adopt", action="store_true")
    ap.add_argument("--rule", choices=sorted(RULES))
    ap.add_argument("--against", help="git ref whose baseline counts must not be exceeded")
    a = ap.parse_args(argv)
    if a.check:
        return cmd_check(a.against)
    if a.list:
        cmd_list(a.rule)
        return 0
    if a.init:
        cmd_init()
        return 0
    if a.adopt:
        cmd_adopt()
        return 0
    cmd_prune()
    return 0


if __name__ == "__main__":
    sys.exit(main())
