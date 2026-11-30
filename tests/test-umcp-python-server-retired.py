#!/usr/bin/env python3
"""Prevent reintroduction of the retired Python MCP public listener."""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_bridge


class PythonMcpRetirementTests(unittest.TestCase):
    def test_legacy_entrypoint_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "Python MCP public transport has been retired"):
            drlink_mcp_bridge.serve()
        with self.assertRaisesRegex(SystemExit, "Python MCP public transport has been retired"):
            drlink_mcp_bridge.main([])

    def test_deployment_only_installs_rust_listener(self):
        self.assertFalse((ROOT / "server/drlink-mcp-bridge.py").exists())
        manifest = (ROOT / "lib/server-project-files.manifest").read_text()
        service = (ROOT / "server/drlink-mcp-bridge.service").read_text()
        self.assertNotIn("server/drlink-mcp-bridge.py", manifest)
        self.assertIn("ExecStart=/usr/local/lib/drlink/drlink-mcp-server", service)

    def test_public_entrypoint_cannot_start_python_http_server(self):
        tree = ast.parse((ROOT / "lib/drlink_mcp_bridge.py").read_text())
        funcs = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        for name in ("serve", "main"):
            calls = [node for node in ast.walk(funcs[name]) if isinstance(node, ast.Call)]
            self.assertFalse(any(
                isinstance(call.func, ast.Name) and call.func.id in {"ThreadingHTTPServer", "_supervise"}
                for call in calls
            ), name)


if __name__ == "__main__":
    unittest.main()
