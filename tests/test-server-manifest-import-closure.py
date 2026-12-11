#!/usr/bin/env python3
"""Server install manifest must be closed over first-party Python imports.

A module installed on the Server must not import (top-level or lazily) a
first-party lib/ module that the canonical server manifest does not install,
and every manifest lib source must be carried by the Server bundle list.
Regression guard for a fresh Server install that crash-looped the MCP bridge
with ModuleNotFoundError because drlink_agent_jobs.py was never installed.
"""
import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "lib", "server-project-files.manifest")
BUNDLES = os.path.join(ROOT, "scripts", "build-bundles.py")
LIB = os.path.join(ROOT, "lib")


def manifest_lib_modules():
    installed = {}
    for line in open(MANIFEST, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split()
        if len(cols) >= 4 and cols[0] in ("project", "optional"):
            src = cols[3]
            if src.startswith("lib/") and src.endswith(".py") and "/" not in src[4:]:
                installed[src[4:-3]] = src
    return installed


def first_party_imports(path, first_party):
    tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module.split(".")[0]]
        else:
            continue
        found.update(n for n in names if n in first_party)
    return found


def main():
    first_party = {f[:-3] for f in os.listdir(LIB) if f.endswith(".py")}
    installed = manifest_lib_modules()
    failures = []
    for mod, src in sorted(installed.items()):
        for dep in sorted(first_party_imports(os.path.join(ROOT, src), first_party)):
            if dep != mod and dep not in installed:
                failures.append("server manifest lacks lib/%s.py imported by %s" % (dep, src))
    bundle_text = open(BUNDLES, encoding="utf-8").read()
    for mod, src in sorted(installed.items()):
        if "'%s'" % src not in bundle_text:
            failures.append("server bundle list lacks %s" % src)
    if failures:
        for item in failures:
            print("FAIL " + item)
        return 1
    print("PASS server manifest import closure (%d lib modules)" % len(installed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
