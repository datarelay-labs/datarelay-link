#!/usr/bin/env python3
"""Keep the UMCP-1 parity fixture bound to the pre-replacement Python server."""
import ast
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def python_baseline():
    source = (ROOT / "lib/drlink_mcp_bridge.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    values = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in {
                "MCP_SERVER_VERSION", "MCP_TRANSPORT", "MCP_PROTOCOL_VERSION",
                "TOOL_DEFS",
            }:
                values[target.id] = ast.literal_eval(node.value)
    tools = [item[0] for item in values["TOOL_DEFS"]]
    # Only the Rust server speaks to clients, so it alone has the list of older versions.
    server = (ROOT / "native/drlink-mcp-server/src/main.rs").read_text(encoding="utf-8")
    handshake = re.search(r"const HANDSHAKE_VERSIONS: &\[&str\] = &(\[[^\]]*\]);", server).group(1)
    return {
        "python_mcp_version": values["MCP_SERVER_VERSION"],
        "transport": values["MCP_TRANSPORT"],
        "current_protocol_version": values["MCP_PROTOCOL_VERSION"],
        "classic_handshake_versions": json.loads(handshake),
        "tools": tools,
    }


class PythonBaselineContractTests(unittest.TestCase):
    def test_fixture_matches_current_python_public_contract(self):
        fixture = json.loads(
            (ROOT / "tests/fixtures/umcp-python-baseline.json").read_text(encoding="utf-8")
        )
        actual = python_baseline()
        for field, value in actual.items():
            self.assertEqual(fixture[field], value, field)
        self.assertEqual(len(fixture["tools"]), len(set(fixture["tools"])))
        # A second list in the Python adapter would be one that nobody uses.
        self.assertNotIn("HANDSHAKE", (ROOT / "lib/drlink_mcp_bridge.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
