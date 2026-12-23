#!/usr/bin/env python3
"""Every packaged module must ship with the product modules it imports.

A new lib/ module that is imported by Management Core but missing from the
Server manifest or the bundle list passes every source-tree test and then
fails to import on an installed Server. This suite derives the requirement
from the imports themselves, so there is no second list to keep in step.
"""
from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_agent_payload import agent_source_rels  # noqa: E402
from frp_project_files import load_entries  # noqa: E402

PRODUCT = {path.stem: "lib/" + path.name for path in (ROOT / "lib").glob("*.py")}


def product_imports(rel: str, *, module_level_only: bool) -> set[str]:
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"), filename=rel)
    found: set[str] = set()

    def visit(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Import):
                found.update(item.name.split(".")[0] for item in child.names)
            elif isinstance(child, ast.ImportFrom) and child.module and not child.level:
                found.add(child.module.split(".")[0])
            elif module_level_only and isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Try)
            ):
                # Role-specific or optional code; not needed to import the module.
                continue
            visit(child)

    visit(tree)
    return {PRODUCT[name] for name in found if name in PRODUCT}


def is_python(rel: str) -> bool:
    path = ROOT / rel
    if path.suffix == ".py":
        return True
    with path.open("rb") as handle:
        return b"python" in handle.readline(128)


def missing(shipped: set[str], available: set[str]) -> list[str]:
    return sorted(
        "%s imports %s" % (rel, need)
        for rel in shipped if is_python(rel)
        for need in product_imports(rel, module_level_only=True) - available
    )


def server_sources() -> set[str]:
    return {
        entry.source for entry in load_entries(ROOT / "lib/server-project-files.manifest")
        if entry.source and (ROOT / entry.source).is_file()
    }


def bundle_sources() -> set[str]:
    tree = ast.parse((ROOT / "scripts/build-bundles.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "files":
            return set(ast.literal_eval(node.value))
    raise AssertionError("Server bundle file list was not found")


class PackageImportClosureTests(unittest.TestCase):
    def test_server_manifest_ships_every_imported_module(self):
        shipped = server_sources()
        self.assertIn("lib/drlink_management_core.py", shipped)
        self.assertEqual(missing(shipped, shipped), [])

    def test_server_bundle_carries_every_manifest_source(self):
        # SHA256SUMS lists the bundle's own digest, so it can never be inside it.
        self.assertEqual(sorted(server_sources() - bundle_sources() - {"SHA256SUMS"}), [])

    def test_agent_payload_ships_every_imported_module(self):
        shipped = set(agent_source_rels())
        self.assertEqual(missing(shipped, shipped), [])

    def test_optional_web_package_needs_only_itself_and_the_server(self):
        shipped = set()
        for line in (ROOT / "lib/web-project-files.manifest").read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                shipped.add(line.split()[0])
        self.assertEqual(missing(shipped, shipped | server_sources()), [])

    def test_web_package_contains_the_whole_console_source(self):
        # The package ships its source so an operator can rebuild the console.
        text = (ROOT / "scripts/build-web-bundle.py").read_text(encoding="utf-8")
        self.assertIn('WEB_SOURCE_GLOBS = ("web/src/*.ts", "web/src/*.tsx")', text)
        pattern = re.compile(r'from "\./([A-Za-z0-9_-]+)"')
        for path in sorted((ROOT / "web/src").glob("*.ts*")):
            for name in pattern.findall(path.read_text(encoding="utf-8")):
                self.assertTrue(
                    any((ROOT / "web/src" / (name + ext)).is_file() for ext in (".ts", ".tsx")),
                    "%s imports missing %s" % (path.name, name))


if __name__ == "__main__":
    unittest.main()
