#!/usr/bin/env python3
"""Retro-detection: prove the verification really fails on the defective code.

For every registered defect the harness checks out the commit just before its fix
(`fix^`) into a throw-away worktree, overlays the verifier files from current HEAD
and runs them on the pre-fix tree and the current candidate tree.

A defect is DETECTED only when ALL of these hold:
  * the verifier PASSES on the current candidate tree;
  * on the pre-fix tree it FAILS as the entry's `expect` says. "FAIL: Class.test|FAIL: Class.test"
    names the unittest cases that must all fail by an assertion. The other selected cases check what
    worked before the fix too, and may pass. Any other `expect` is a regex for the output; a missing
    import, syntax, file or command in that output is never credited (status VERIFIER_UNUSABLE).
    A timeout is never credited either.

Statuses: DETECTED, NOT_DETECTED (passes on the defective tree), VERIFIER_UNUSABLE,
NOT_RUN (no executable verifier), WAIVED (entry carries a written `waiver` reason).

Exit status: 0 only when every entry that is not WAIVED is DETECTED; 1 otherwise; 2 on a
manifest or git error. `--allow-incomplete` reports without failing (development only).

Manifest: `.engineering/retro-detection.json`
  {"defects": [{"id": "F-16", "class": "C1", "fix": "<sha>", "tests": ["tests/..."],
                "support": [...], "expect": "<regex>", "waiver": "<reason>", "note": "..."}]}
`tests` defaults to the test files the fix commit itself added or changed.

Usage: tools/retro_detect.py [--id F-16 ...] [--verifier-ref REF] [--timeout 900]
                             [--json] [--allow-incomplete]
       tools/retro_detect.py --verify-manifest   (fast PR gate: every entry is runnable or waived)
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / ".engineering" / "retro-detection.json"
CLEAN_ENV_DROP = ("FRP_UPDATE_ROOT", "FRP_DEPLOY_TEST_ROOT", "FRP_SERVER_TEST_ROOT", "FRP_CLIENT_TEST_ROOT",
                  "FRP_UNINSTALL_TEST_ROOT", "FRP_ROLE_TEST_ROOT", "FRP_CTL_TEST_ROOT", "FRP_CTL_TEST_INPUT")
# Failures that say the verifier could not run, not that an invariant was violated.
UNUSABLE_MARKERS = re.compile(
    r"(ModuleNotFoundError|ImportError|SyntaxError|IndentationError|No such file or directory|"
    r"can't open file|command not found|Permission denied)")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
GENERIC_EXPECTATIONS = {"AssertionError", "FAIL:", "AssertionError|FAIL:"}


class ToolError(Exception):
    pass


def git(*args, cwd=ROOT, check=True):
    p = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise ToolError("git %s: %s" % (" ".join(args), p.stderr.strip()[:200]))
    return p.stdout


def fix_tests(fix: str) -> list[str]:
    out = git("diff-tree", "--no-commit-id", "--name-only", "--diff-filter=AM", "-r", fix).split()
    return [p for p in out if p.startswith("tests/") and Path(p).name.startswith("test") and p.endswith((".py", ".sh", ".ps1"))]


def run_tests(tree: Path, tests: list[str], timeout: int, selectors: dict[str, list[str]] | None = None) -> dict:
    """Run every verifier file; the result holds the output of all that failed."""
    env = {k: v for k, v in os.environ.items() if k not in CLEAN_ENV_DROP}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    failed: dict = {}
    for t in tests:
        if t.endswith(".sh"):
            cmd = ["bash", t]
        elif t.endswith(".ps1"):
            cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File", t, *(selectors or {}).get(t, [])]
        else:
            cmd = [sys.executable, t, *(selectors or {}).get(t, [])]
        try:
            p = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"ok": False, "kind": "TIMEOUT", "test": t, "output": "timeout %ss" % timeout}
        if p.returncode != 0:
            output = failure_output(p.stderr, p.stdout)
            if failed:
                failed["test"] += " " + t
                failed["output"] += "\n" + output
            else:
                failed = {"ok": False, "kind": "FAILED", "test": t, "output": output, "returncode": p.returncode}
    return failed or {"ok": True, "kind": "PASS", "output": ""}


def failure_output(stderr: str | None, stdout: str | None) -> str:
    """Retain both streams: assertions can be on stdout while setup logs use stderr."""
    return ANSI.sub("", (stderr or "") + (stdout or ""))


def expected_failures(expect: str | None) -> list[str]:
    """The unittest names of an ``expect`` of the form "FAIL: Class.test|FAIL: Class.test"; else none."""
    parts = [part.partition("FAIL: ") for part in (expect or "").split("|")]
    names = [name for before, marker, name in parts if not before and marker and re.fullmatch(r"\w+\.\w+", name)]
    return names if len(names) == len(parts) else []


def failure_blocks(output: str, name: str) -> list[str]:
    """What unittest printed for each FAIL of Class.test: its header names the class, with or without the test."""
    cls, test = name.split(".")
    header = r"^FAIL: %s \((?:[\w-]+\.)*%s(?:\.%s)?\)[^\n]*$" % (re.escape(test), re.escape(cls), re.escape(test))
    blocks = []
    for found in re.finditer(header, output, re.M):
        rest = output[found.end():]
        end = re.search(r"^(?:={70}|Ran \d+ tests? in )", rest, re.M)
        text = rest[:end.start()] if end else rest
        # The reason only: the lines of the test itself may well name a missing file.
        blocks.append("\n".join(line for line in text.splitlines() if re.match(r"\w*(?:Error|Exception)\b", line)
                                or not line.startswith((" ", "Traceback", "-"))))
    return blocks


def classify_failure(result: dict, expect: str | None) -> str:
    """INVARIANT when the output shows the expected invariant violated, else why it is not credited."""
    if result["kind"] == "TIMEOUT":
        return "TIMEOUT"
    out = result["output"]
    names = expected_failures(expect)
    if names:
        # unittest says FAIL only for an assertion, ERROR for all else. Each named test must fail, and it is known by
        # its class as well: another class can have a test of the same name.
        blocks = [failure_blocks(out, name) for name in names]
        if not all(blocks):
            return "UNEXPECTED_FAILURE"
        # An assertion about a program that could not even start proves nothing about the defect.
        broken = any(UNUSABLE_MARKERS.search(block) for found in blocks for block in found)
        return "VERIFIER_UNUSABLE" if broken else "INVARIANT"
    if UNUSABLE_MARKERS.search(out):
        return "VERIFIER_UNUSABLE"
    if not expect:
        return "UNEXPECTED_FAILURE"
    return "INVARIANT" if re.search(expect, out, re.M) else "UNEXPECTED_FAILURE"


def with_tree(commit: str, verifier_ref: str, overlay: list[str], tests: list[str], timeout: int,
              selectors: dict[str, list[str]] | None = None):
    tmp = Path(tempfile.mkdtemp(prefix="retro-"))
    tree = tmp / "w"
    try:
        git("worktree", "add", "--detach", str(tree), commit)
        for p in overlay:  # verifier files come from the verifier ref, product code stays at `commit`
            data = subprocess.run(["git", "show", f"{verifier_ref}:{p}"], cwd=ROOT, capture_output=True)
            if data.returncode != 0:
                return {"ok": False, "kind": "MISSING_VERIFIER", "test": p,
                        "output": f"verifier path missing at {verifier_ref}: {p}"}
            dest = tree / p
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data.stdout)
            dest.chmod(0o755)
        # What the verifiers import from tests/ may be newer than `commit`; a file of `commit` stays.
        shared = subprocess.run(["git", "archive", verifier_ref, "tests"], cwd=ROOT, capture_output=True, check=True)
        subprocess.run(["tar", "-x", "--skip-old-files", "--exclude=tests/test*", "-C", str(tree)],
                       input=shared.stdout, check=True)
        return run_tests(tree, tests, timeout, selectors)
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT, capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def tail(result: dict | None) -> str:
    if result is None:
        return "verifier missing on tree"
    if result["ok"]:
        return "pass"
    # Keep enough failure context to diagnose why a historical verifier is
    # unusable. A single final line often loses the failing assertion and makes
    # unrelated setup failures look indistinguishable from product regressions.
    lines = [ln.rstrip() for ln in result["output"].strip().splitlines() if ln.strip()]
    detail = diagnostic_tail(lines)
    exit_code = result.get("returncode")
    exit_detail = " exit=%s" % exit_code if exit_code is not None else ""
    return "%s%s %s: %s" % (result["kind"], exit_detail, result.get("test", ""), detail)


def diagnostic_tail(lines: list[str]) -> str:
    """Prioritize failure markers while retaining the ending context."""
    failure_lines = [line for line in lines if re.search(
        r"(?i)(AssertionError|ASSERT:|\bFAIL\b|\bfailed\b|expected=|not recognized|exception)", line)]
    selected = list(dict.fromkeys(failure_lines[-3:] + lines[-4:]))
    return " | ".join(selected)[-900:]


def evaluate(d: dict, verifier_ref: str, timeout: int) -> dict:
    fix = d["fix"]
    tests = d.get("tests") or fix_tests(fix)
    res = {"id": d["id"], "class": d.get("class", ""), "fix": fix[:8], "tests": tests}
    if d.get("waiver"):
        res.update(status="WAIVED", reason=d["waiver"])
        return res
    if not tests:
        res.update(status="NOT_RUN", reason="no executable verifier registered")
        return res
    # Current HEAD is both the default verifier source and the candidate under
    # audit. Historical refs are useful only for explicit diagnostic experiments.
    vref = verifier_ref or d.get("verifier_ref") or "HEAD"
    overlay = tests + d.get("support", [])
    selectors = d.get("selectors") or {}
    pre = with_tree(f"{fix}^", vref, overlay, tests, timeout, selectors)
    post = with_tree("HEAD", vref, overlay, tests, timeout, selectors)
    res.update(pre=tail(pre), post=tail(post))
    if pre is None or post is None:
        res["status"] = "NOT_RUN"
    elif not post["ok"]:
        res["status"] = "VERIFIER_UNUSABLE"  # fails on the fixed tree: cannot prove anything
    elif pre["ok"]:
        res["status"] = "NOT_DETECTED"
    else:
        kind = classify_failure(pre, d.get("expect"))
        res["pre_kind"] = kind
        res["status"] = "DETECTED" if kind == "INVARIANT" else "VERIFIER_UNUSABLE"
    return res


DEFECT_CLASSES = ("C1", "C2", "C3", "C4", "C5", "C6")


def verify_manifest(defects: list[dict]) -> list[str]:
    """Fast structural check of the manifest (no checkout, no test run)."""
    problems = []
    seen = set()
    for d in defects:
        i = d.get("id", "?")
        if i in seen:
            problems.append(f"{i}: duplicate id")
        seen.add(i)
        if d.get("class") not in DEFECT_CLASSES:
            problems.append(f"{i}: class must be one of {', '.join(DEFECT_CLASSES)}")
        fix = d.get("fix", "")
        for ref in (fix, fix + "^"):
            if subprocess.run(["git", "cat-file", "-e", ref + "^{commit}"], cwd=ROOT, capture_output=True).returncode:
                problems.append(f"{i}: commit {ref[:12]} not found (CI needs fetch-depth: 0)")
                break
        else:
            if d.get("waiver"):
                if len(str(d["waiver"]).strip()) < 20:
                    problems.append(f"{i}: waiver needs a written reason")
                continue
            tests = d.get("tests") or fix_tests(fix)
            if not tests:
                problems.append(f"{i}: no verifier and no waiver (would be NOT_RUN)")
            for t in tests:
                if not (ROOT / t).exists():
                    problems.append(f"{i}: verifier {t} missing at HEAD")
            if not d.get("expect"):
                problems.append(f"{i}: invariant-specific expect marker is required")
            elif d.get("expect") in GENERIC_EXPECTATIONS:
                problems.append(f"{i}: generic assertion marker cannot prove invariant-specific detection")
            else:
                if "FAIL: test_" in d["expect"]:
                    problems.append(f"{i}: expected failures are written as FAIL: Class.test")
                try:
                    re.compile(d["expect"])
                except re.error as exc:
                    problems.append(f"{i}: invalid expect regex ({exc})")
            for support in d.get("support", []):
                if not (ROOT / support).exists():
                    problems.append(f"{i}: support file {support} missing at HEAD")
            selectors = d.get("selectors", {})
            if not isinstance(selectors, dict):
                problems.append(f"{i}: selectors must map verifier paths to unittest names")
            else:
                for path, names in selectors.items():
                    if path not in tests:
                        problems.append(f"{i}: selector path {path} is not a registered verifier")
                        continue
                    if path.endswith(".py") and (ROOT / path).exists():
                        try:
                            tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
                            available = set()
                            for cls in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
                                available.update(f"{cls.name}.{n.name}" for n in cls.body
                                                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
                            for name in names:
                                if name not in available:
                                    problems.append(f"{i}: selected verifier {path}::{name} missing at HEAD")
                        except (OSError, SyntaxError) as exc:
                            problems.append(f"{i}: cannot inspect selector path {path}: {exc}")
                chosen = {name for names in selectors.values() if isinstance(names, list) for name in names}
                for name in expected_failures(d.get("expect")):
                    if name not in chosen:
                        problems.append(f"{i}: expected failure {name} is not a selected verifier")
        if d.get("expect"):
            try:
                re.compile(d["expect"])
            except re.error as exc:
                problems.append(f"{i}: invalid expect regex ({exc})")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--id", action="append")
    ap.add_argument("--verifier-ref", default=None,
                    help="take verifier files from this ref instead of the entry's ref or HEAD")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--allow-incomplete", action="store_true")
    ap.add_argument("--verify-manifest", action="store_true")
    a = ap.parse_args(argv)
    try:
        defects = json.loads(MANIFEST.read_text(encoding="utf-8"))["defects"]
        if a.verify_manifest:
            problems = verify_manifest(defects)
            for pr in problems:
                print("retro-detect: MANIFEST " + pr, file=sys.stderr)
            print("retro-detect: manifest %s (%d entries)" % ("FAIL" if problems else "OK", len(defects)), file=sys.stderr)
            return 1 if problems else 0
        if a.id:
            unknown = sorted(set(a.id) - {d["id"] for d in defects})
            if unknown:
                raise ValueError("not in the manifest: %s" % ", ".join(unknown))
            defects = [d for d in defects if d["id"] in a.id]
        results = []
        for d in defects:
            r = evaluate(d, a.verifier_ref, a.timeout)
            results.append(r)
            print("retro-detect: %-17s %s" % (r["status"], r["id"]), file=sys.stderr, flush=True)
    except (OSError, ValueError, KeyError, ToolError) as exc:
        print("retro-detect: ERROR %s" % exc, file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(results, indent=1, ensure_ascii=False))
    else:
        for r in results:
            print(f"{r['status']:<17} {r['id']:<10} {r['class']:<3} fix {r['fix']}  "
                  f"pre={r.get('pre', r.get('reason', '-'))}")
    tally: dict[str, int] = {}
    for r in results:
        tally[r["status"]] = tally.get(r["status"], 0) + 1
    print("retro-detect:", json.dumps(tally, sort_keys=True), file=sys.stderr)
    incomplete = [r["id"] for r in results if r["status"] not in ("DETECTED", "WAIVED")]
    if incomplete and not a.allow_incomplete:
        print("retro-detect: FAIL not detected: %s" % ", ".join(incomplete), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
