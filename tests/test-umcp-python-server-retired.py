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
        preview = (ROOT / "tools/operator-native-mcp-preview.py").read_text(encoding="utf-8")
        upgrade = (ROOT / "tools/operator-native-mcp-upgrade.py").read_text(encoding="utf-8")
        domain = (ROOT / "tools/operator-native-mcp-domain.py").read_text(encoding="utf-8")
        self.assertNotIn("ExecStart=/usr/bin/python3", preview)
        self.assertIn("drlink-mcp-server", preview)
        self.assertNotIn("drlink_mcp_bridge\\.py", upgrade)
        self.assertNotIn("drlink_mcp_bridge\\.py", domain)

    def test_public_http_transport_is_absent_from_the_adapter(self):
        self.assertFalse(hasattr(drlink_mcp_bridge, "make_handler"))
        self.assertFalse(hasattr(drlink_mcp_bridge, "ThreadingHTTPServer"))
        self.assertFalse(hasattr(drlink_mcp_bridge, "HTTPServer"))
        self.assertFalse(hasattr(drlink_mcp_bridge, "BaseHTTPRequestHandler"))
        self.assertFalse(hasattr(drlink_mcp_bridge, "oauth_pending_approval_page"))
        tree = ast.parse((ROOT / "lib/drlink_mcp_bridge.py").read_text())
        names = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        self.assertFalse(names & {"make_handler", "ThreadingHTTPServer", "_ReusePortServer", "_supervise"})
        source = (ROOT / "lib/drlink_mcp_bridge.py").read_text(encoding="utf-8")
        for retired in ("BaseHTTPRequestHandler", "ThreadingMixIn", "from http.server", "oauth_pending_approval_page",
                        "DRLINK_MCP_WORKERS", "serve(workers="):
            self.assertNotIn(retired, source)

    def test_ci_uses_rust_contract_instead_of_python_public_suites(self):
        for relative in ("tests/run-fast-pr.sh", "tests/run-all.sh"):
            source = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("tests/test-umcp-rust-server.py", source, relative)
            for retired in ("test-ai-access-mcp-e2e.py", "test-oauth-redirect-uri-validation.py",
                            "test-mcp-server-full-control-public.py", "test-mcp-remote-connector-interop.py"):
                self.assertNotIn(retired, source, (relative, retired))
        product_docs = (ROOT / "docs/SERVER_NATIVE_MCP.md").read_text(encoding="utf-8")
        self.assertNotIn("test-ai-access-mcp-e2e.py", product_docs)
        self.assertNotIn("test-mcp-server-full-control-public.py", product_docs)


if __name__ == "__main__":
    unittest.main()
