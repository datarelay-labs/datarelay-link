#!/usr/bin/env python3
"""What a person reads calls things by their product names. FRP is named only where the engine itself is meant."""
import ast
import json
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORD = re.compile(r"(?<![\w/.-])FRP(?![\w.=-])|frp\.example")
# Where FRP stays on the screen, and why. docs/CLI_REFERENCE.md has the same list for operators.
ALLOWED = {
    r"Relay Engine \(FRP\)": "the version and the binary of the engine are those of the upstream project FRP",
    r"'FRP (Client|Server)'": "descriptions of units that releases before 2.0 installed; they are recognized by it",
    r"official FRP release|does not fork FRP|FRP is copyright the fatedier|FRP remains upstream": "origin and licence of the engine",
    r"hard-codes the websocket path|FRP 0\.72\.1 constant": "a constant of the engine",
}

# The process for enrollment and management is a service of the Link Server; its name is not a word for operators.
SERVICE = re.compile(r"(?<![\w/.${-])[Aa]llocator(?= (?:certificate|server certificate|private key|cert|CA|Python|HTTPS|GET|backend|public"
                     r"|and|or|to|PKI is|%s private|URL must|health|module|returned|unreachable|/healthz)\b)|^Allocator +: ")


def python_strings(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {id(node.body[0].value) for node in ast.walk(tree)
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body
            and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            for line in node.value.split("\n"):
                if not line.lstrip().startswith("#"):
                    yield node.lineno, line


def shell_lines(path):
    block = False
    for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        block = (block or "<#" in line) and "#>" not in line
        if not block and not line.lstrip().startswith("#"):
            yield number, line


def shipped():
    files = subprocess.run(["git", "ls-files", "*.sh", "client", "lib", "server", "tools", "windows"], cwd=ROOT, text=True,
                           capture_output=True, check=False).stdout.split()
    if not files:   # an unpacked package
        files = [str(p.relative_to(ROOT)) for d in ("", "client", "lib", "server", "tools", "windows") for p in sorted((ROOT / d).glob("*" if d else "*.sh"))]
    for name in files:
        path = ROOT / name
        if not path.is_file() or name.startswith(("tests/", "scripts/", "dist/")) or path.suffix in (".md", ".cil", ".pub", ".asc", ".zip", ".gz"):
            continue
        try:
            head = path.read_text(encoding="utf-8")[:64]
        except UnicodeDecodeError:
            continue
        python = path.suffix == ".py" or "python" in head.split("\n")[0]
        yield name, (python_strings if python else shell_lines)(path)


class ProductTerms(unittest.TestCase):
    def test_no_message_help_or_example_says_frp_for_a_part_of_the_product(self):
        wrong, scanned = [], 0
        for name, lines in shipped():
            scanned += 1
            for number, line in lines:
                rest = line
                for allowed in ALLOWED:
                    rest = re.sub(allowed, "", rest)
                if WORD.search(rest):
                    wrong.append("%s:%d: %s" % (name, number, line.strip()[:150]))
        self.assertGreater(scanned, 60, "the scan reached the product")
        self.assertEqual(wrong, [], "\n".join(wrong))

    def test_the_name_of_the_service_for_enrollment_is_not_a_word_for_operators(self):
        for old in ("ERROR: allocator returned a malformed response", "Allocator CA: kept", "Allocator         : %s", "Do not downgrade the allocator to HTTP"):
            self.assertRegex(old, SERVICE)
        wrong = ["%s:%d: %s" % (name, number, line.strip()[:150]) for name, lines in shipped() if name != "server/frp-port-allocator.py"   # its own log
                 for number, line in lines if SERVICE.search(line)]
        self.assertEqual(wrong, [], "\n".join(wrong))

    def test_the_exceptions_are_written_down_for_operators(self):
        text = (ROOT / "docs/CLI_REFERENCE.md").read_text(encoding="utf-8")
        section = text.split("## Product terms", 1)[1].split("\n## ", 1)[0]
        for word in ("DataRelay Link", "Link Server", "Link Agent", "Link Control", "Relay Engine", "Relay Engine (FRP): 0.72.1",
                     "frps", "frpc", "/etc/frp", "FRP_", "licence", "drlink-allocator"):
            self.assertIn(word, section)

    def test_help_and_catalog_agree(self):
        catalog = json.dumps(json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8")))
        self.assertNotIn("frp.example", catalog)
        self.assertIn("Relay Engine (FRP)", catalog)


if __name__ == "__main__":
    unittest.main(verbosity=2)
