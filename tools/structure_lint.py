#!/usr/bin/env python3
"""Structural-violation ratchet (AST based; no third-party dependency).

Finds code shapes that previously produced repeated defects and compares them with
the registered baseline `.engineering/structure-baseline.json`.

Rules
  S1  `SET status =` written by a literal SQL statement outside the audited writer
      (state changes must go through the transition table).
  S2  Write SQL (UPDATE/INSERT/DELETE literal) executed at module level.
  S3  Conditional UPDATE (status/version guard in WHERE) whose result is discarded,
      so a lost race or a skipped row is silent.
  S4  Manual `_batch_mode` assignment (use the re-entrant batch context).
  S5  Raw `commit()` / `rollback()` call outside the connection owner.
  S6  Broad `except` whose body only passes/continues (swallowed failure).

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
    "S2": "write SQL executed at module level",
    "S3": "conditional UPDATE result discarded (rowcount unchecked)",
    "S4": "manual _batch_mode assignment",
    "S5": "raw commit/rollback outside the connection owner",
    "S6": "broad except that swallows the failure",
}
# Where a rule is allowed by design: "file:qualname" prefixes. Keep empty until the
# replacement (transition(), plane.batch(), connection owner) exists.
ALLOWED: dict[str, tuple[str, ...]] = {r: () for r in RULES}
ALLOWED["S4"] = ("lib/drlink_control_plane.py:ControlPlane.batch",)  # the one place that owns the scope

SET_STATUS = re.compile(r"\bSET\s+status\s*=", re.I)
WRITE_SQL = re.compile(r"^\s*(UPDATE|INSERT|DELETE)\b", re.I)
GUARDED_UPDATE = re.compile(r"^\s*UPDATE\b.*\bWHERE\b.*\b(status|row_version|revision)\b", re.I | re.S)
TABLE = re.compile(r"^\s*(?:UPDATE|INSERT\s+(?:OR\s+\w+\s+)?INTO|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)", re.I)

# Step that is planned to remove each rule's findings (v2 design section 6).
REMOVAL_STEP = {"S1": "2/3", "S2": "3", "S3": "2/3", "S4": "1", "S5": "2/3", "S6": "3"}


def _sql_arg(call: ast.Call):
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return None


class Scanner(ast.NodeVisitor):
    def __init__(self, rel: str):
        self.rel = rel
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

    def visit_ClassDef(self, node):
        self._scoped(node, node.name)

    def visit_FunctionDef(self, node):
        self._scoped(node, node.name)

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
        if name in ("execute", "executemany"):
            sql = _sql_arg(node)
            if sql:
                table = (TABLE.match(sql) or [None, "?"])[1]
                if SET_STATUS.search(sql):
                    self.add("S1", node, f"table={table}", "status changed without transition validation")
                if WRITE_SQL.match(sql) and not self.stack:
                    self.add("S2", node, f"table={table}", "write at import time, outside any caller transaction")
                if GUARDED_UPDATE.match(sql) and id(node) in self._discarded:
                    self.add("S3", node, f"table={table}", "guarded UPDATE result discarded; lost race is silent")
        self.generic_visit(node)

    def visit_Assign(self, node):
        for t in node.targets:
            if isinstance(t, ast.Attribute) and t.attr == "_batch_mode":
                in_init = bool(self.stack) and self.stack[-1] == "__init__"
                if not (in_init and isinstance(node.value, ast.Constant) and node.value.value is False):
                    self.add("S4", node, "_batch_mode=", "hand-rolled batch scope that must be restored on every path")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node):
        broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
        if broad and all(isinstance(b, (ast.Pass, ast.Continue)) for b in node.body):
            self.add("S6", node, "except: pass/continue", "failure swallowed; caller cannot tell success from failure")
        self.generic_visit(node)


def _python_files():
    seen = []
    for pattern in ("lib/*.py", "server/*.py", "tools/*"):
        for p in sorted(ROOT.glob(pattern)):
            if not p.is_file():
                continue
            if p.suffix != ".py":
                try:
                    first = p.read_text(encoding="utf-8").split("\n", 1)[0]
                except (UnicodeDecodeError, OSError):
                    continue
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
        s = Scanner(rel)
        s.visit(tree)
        out.extend(s.found)
    return out


def load_baseline(text: str | None = None) -> dict:
    if text is None:
        if not BASELINE.exists():
            return {"phase": "ratchet", "closed_rules": [], "entries": {}}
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
            old = counts(load_baseline(old_text)["entries"])
            now = counts(entries)
            for r in RULES:
                if now[r] > old[r]:
                    print(f"GREW  {r}: {old[r]} -> {now[r]} versus {against}")
                    bad += 1
        except subprocess.CalledProcessError:
            print(f"structure-lint: no baseline at {against}; monotonic comparison skipped")
    c = counts(cur)
    print("structure-lint:", "FAIL" if bad else "OK", "findings", json.dumps(c, sort_keys=True))
    return 1 if bad else 0


def cmd_list(rule: str | None):
    for f in sorted(scan(), key=lambda f: f["key"]):
        if not rule or f["rule"] == rule:
            print(f"{f['key']}\tline {f['line']}\t{f['detail']}\t{f['cause']}\tstep {f['step']}")


def cmd_init():
    if BASELINE.exists() and load_baseline()["entries"]:
        raise SystemExit("structure-lint: baseline exists; --init refuses to add entries (ratchet)")
    entries = {f["key"]: {k: f[k] for k in ("rule", "line", "detail", "cause", "step")} for f in scan()}
    write_baseline({"phase": "ratchet", "closed_rules": [], "entries": entries})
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
    cmd_prune()
    return 0


if __name__ == "__main__":
    sys.exit(main())
