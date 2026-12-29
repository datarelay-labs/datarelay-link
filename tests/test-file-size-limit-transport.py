#!/usr/bin/env python3
"""A file of the size that AI file tools accept also fits every step of its way back to the caller.

The Agent reads at most MAX_FILE_BYTES. The result is Base64 in the signed completion of the job, which the HTTPS
frontend and the allocator accept up to a size, and it is in the MCP answer twice: as structured content and as text.
"""
from __future__ import annotations

import http.client
import importlib.util
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_ai_agent as AGENT  # noqa: E402
import drlink_mcp_bridge as BRIDGE  # noqa: E402
import drlink_mcp_control as CONTROL  # noqa: E402
import drlink_mgmt_sync as SYNC  # noqa: E402
import frp_frontend as FRONTEND  # noqa: E402

BINARY = Path(os.environ.get("DRLINK_MCP_SERVER_BINARY")
              or ROOT / "lib/native" / (platform.machine() + "-unknown-linux-gnu") / "drlink-mcp-server")
VERSION = "2026-07-28"

# Stands in for the control service: the answer to a tool call comes from a file.
STUB = r'''
import json, os, socketserver, sys
path = sys.argv[sys.argv.index("--socket") + 1]
answer = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "answer.json")))
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        request = self.rfile.readline()
        reply = {"ok": True, "principal": "test", "status": {"db_healthy": True}, "base": "https://mcp.example.invalid",
                 "resource": {}, "authorization_server": {}, "result": answer if b"read_file" in request else {}}
        self.wfile.write(json.dumps(reply, separators=(",", ":")).encode() + b"\n")
class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
Server(path, Handler).serve_forever()
'''


def nginx_bytes(text):
    number, unit = re.fullmatch(r"(\d+)([km]?)", text).groups()
    return int(number) * {"": 1, "k": 1024, "m": 1024 * 1024}[unit]


class FileSizeLimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="drlink-file-limit-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name).resolve()
        cls.path = cls.root / ("a" * 200)
        cls.path.write_bytes(os.urandom(AGENT.MAX_FILE_BYTES))
        cls.result = AGENT.read_file(str(cls.path), [str(cls.root) + "/**"])
        cls.answer = BRIDGE._structured_result(dict(cls.result, result="ALLOW"),
                                               text=json.dumps(dict(cls.result, result="ALLOW"), indent=2))

    def test_the_largest_file_is_read_whole_and_one_byte_more_is_refused(self):
        self.assertEqual((self.result["bytes"], self.result["truncated"]), (AGENT.MAX_FILE_BYTES, False))
        larger = self.root / "larger"
        larger.write_bytes(b"x" * (AGENT.MAX_FILE_BYTES + 1))
        with self.assertRaisesRegex(Exception, "file too large"):
            AGENT.read_file(str(larger), [str(self.root) + "/**"])

    def test_the_server_accepts_the_completion_with_the_largest_file(self):
        sent = len(json.dumps({"id": "job_" + "0" * 64, "claim_token": "atk_" + "0" * 128,
                               "attempt_id": "att_" + "0" * 64, "result": self.result}).encode())
        self.assertLessEqual(sent, SYNC.AI_JOB_COMPLETION_MAX_BYTES)
        allocator = (ROOT / "server/frp-port-allocator.py").read_text(encoding="utf-8")
        self.assertIn("MGMT_SYNC.AI_JOB_COMPLETION_MAX_BYTES if path == '/v1/ai-jobs/complete'", allocator)

    def test_the_https_frontend_lets_the_completion_through_and_nothing_else_grows(self):
        text = FRONTEND.allocator_proxy_locations(6443, "/ca.crt")
        blocks = re.findall(r"location (.+?) \{(.*?)\n        \}", text, re.S)
        sizes = {match: re.findall(r"client_max_body_size (\w+);", body) for match, body in blocks}
        self.assertEqual(nginx_bytes(sizes.pop("= /v1/ai-jobs/complete")[0]), SYNC.AI_JOB_COMPLETION_MAX_BYTES)
        self.assertEqual([size for size in sizes.values() if size], [])
        self.assertEqual([m for m in sizes if "ai-jobs/complete" in m], [], "a second route for the completion")

    def test_the_control_service_sends_the_answer(self):
        frame = json.dumps({"ok": True, "result": self.answer}, separators=(",", ":")).encode() + b"\n"
        self.assertLessEqual(len(frame), CONTROL.MAX_ANSWER_FRAME)

    @unittest.skipUnless(sys.platform.startswith("linux") and BINARY.is_file(), "needs the Linux MCP server")
    def test_the_caller_gets_the_largest_file(self):
        (self.root / "answer.json").write_text(json.dumps(self.answer), encoding="utf-8")
        stub = self.root / "control.py"
        stub.write_text(STUB, encoding="utf-8")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DRLINK_", "FRP_"))}
        env.update(DRLINK_TEST_ROOT=str(self.root), DRLINK_MCP_ROOT=str(self.root), DRLINK_MCP_LISTEN="127.0.0.1",
                   DRLINK_MCP_PORT=str(port), DRLINK_MCP_CONTROL_SOCKET=str(self.root / "control.sock"),
                   DRLINK_MCP_CONTROL_PROGRAM=str(stub),
                   DRLINK_MCP_NATIVE_PUBLIC_URL="https://mcp.example.invalid/mcp")
        proc = subprocess.Popen([str(BINARY)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.terminate)
        for _ in range(200):
            self.assertIsNone(proc.poll(), "the MCP server ended")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(.05)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "read_file", "arguments": {"endpoint": "a", "path": "/a"}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}}}})
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        self.addCleanup(conn.close)
        conn.request("POST", "/mcp", body=body, headers={
            "Content-Type": "application/json", "Authorization": "Bearer test-only", "Connection": "close",
            "MCP-Protocol-Version": VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "read_file"})
        answer = conn.getresponse()
        reply = json.loads(answer.read() or b"{}")
        self.assertEqual(answer.status, 200, str(reply)[:300])
        self.assertEqual(reply["result"]["structuredContent"]["content_b64"], self.result["content_b64"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
