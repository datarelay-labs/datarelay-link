#!/usr/bin/env python3
"""Retro-detection: prove the verification really fails on the defective code.

For every registered defect the harness checks out the commit just before its fix
(`fix^`) into a throw-away worktree, overlays the verifier files from the chosen
verifier ref (default HEAD) and runs them. A defect counts as DETECTED only when the
verifier FAILS on the pre-fix tree AND PASSES on the fix tree, so a verifier that is
simply broken is never credited.

Manifest: `.engineering/retro-detection.json`
  {"defects": [{"id": "F-16", "class": "C1", "fix": "<sha>", "tests": ["tests/..."],
                "note": "..."}]}
`tests` defaults to the test files the fix commit itself added or changed. A defect
with no executable verifier is reported NOT_RUN (never counted as detected).

Usage: tools/retro_detect.py [--id F-16 ...] [--verifier-ref HEAD] [--timeout 900] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / ".engineering" / "retro-detection.json"
CLEAN_ENV_DROP = ("FRP_UPDATE_ROOT", "FRP_DEPLOY_TEST_ROOT", "FRP_SERVER_TEST_ROOT", "FRP_CLIENT_TEST_ROOT",
                  "FRP_UNINSTALL_TEST_ROOT", "FRP_ROLE_TEST_ROOT", "FRP_CTL_TEST_ROOT", "FRP_CTL_TEST_INPUT")


def git(*args, cwd=ROOT, check=True):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=check).stdout


def fix_tests(fix: str) -> list[str]:
    out = git("diff-tree", "--no-commit-id", "--name-only", "--diff-filter=AM", "-r", fix).split()
    return [p for p in out if p.startswith("tests/") and Path(p).name.startswith("test") and p.endswith((".py", ".sh"))]


def run_tests(tree: Path, tests: list[str], timeout: int) -> tuple[bool, str]:
    env = {k: v for k, v in os.environ.items() if k not in CLEAN_ENV_DROP}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for t in tests:
        cmd = ["bash", t] if t.endswith(".sh") else [sys.executable, t]
        try:
            p = subprocess.run(cmd, cwd=tree, env=env, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, f"{t}: timeout {timeout}s"
        if p.returncode != 0:
            tail = (p.stderr or p.stdout).strip().splitlines()[-1:] or [""]
            return False, f"{t}: exit {p.returncode} {tail[0][:140]}"
    return True, "pass"


def with_tree(commit: str, verifier_ref: str, overlay: list[str], tests: list[str], timeout: int):
    tmp = Path(tempfile.mkdtemp(prefix="retro-"))
    tree = tmp / "w"
    try:
        git("worktree", "add", "--detach", str(tree), commit)
        for p in overlay:  # verifier files come from the verifier ref, product code stays at `commit`
            data = subprocess.run(["git", "show", f"{verifier_ref}:{p}"], cwd=ROOT, capture_output=True)
            if data.returncode == 0:
                dest = tree / p
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data.stdout)
                dest.chmod(0o755)
        existing = [t for t in tests if (tree / t).exists()]
        if not existing:
            return None, "verifier missing on tree"
        return run_tests(tree, existing, timeout)
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=ROOT, capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def evaluate(d: dict, verifier_ref: str, timeout: int) -> dict:
    fix = d["fix"]
    tests = d.get("tests") or fix_tests(fix)
    res = {"id": d["id"], "class": d.get("class", ""), "fix": fix[:8], "tests": tests}
    if not tests:
        res.update(status="NOT_RUN", reason="no executable verifier registered")
        return res
    overlay = tests + d.get("support", [])
    pre_ok, pre = with_tree(f"{fix}^", verifier_ref, overlay, tests, timeout)
    post_ok, post = with_tree(fix, verifier_ref, overlay, tests, timeout)
    res.update(pre=pre, post=post)
    if pre_ok is None or post_ok is None:
        res["status"] = "NOT_RUN"
    elif not post_ok:
        res["status"] = "VERIFIER_UNUSABLE"  # fails on the fixed tree: cannot prove anything
    elif pre_ok:
        res["status"] = "NOT_DETECTED"
    else:
        res["status"] = "DETECTED"
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--id", action="append")
    ap.add_argument("--verifier-ref", default="HEAD")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    defects = json.loads(MANIFEST.read_text(encoding="utf-8"))["defects"]
    if a.id:
        defects = [d for d in defects if d["id"] in a.id]
    results = [evaluate(d, a.verifier_ref, a.timeout) for d in defects]
    if a.json:
        print(json.dumps(results, indent=1, ensure_ascii=False))
    else:
        for r in results:
            print(f"{r['status']:<17} {r['id']:<10} {r['class']:<3} fix {r['fix']}  pre={r.get('pre', '-')}")
    tally: dict[str, int] = {}
    for r in results:
        tally[r["status"]] = tally.get(r["status"], 0) + 1
    print("retro-detect:", json.dumps(tally, sort_keys=True), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
