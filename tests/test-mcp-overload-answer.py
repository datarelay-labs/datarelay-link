#!/usr/bin/env python3
"""More callers than the MCP server takes at once: each is told to come back, not that the Server is down."""
from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("DRLINK_MCP_SERVER_BINARY")
              or ROOT / "lib/native" / (platform.machine() + "-unknown-linux-gnu") / "drlink-mcp-server")
CALLERS = 60
VERSION = "2026-07-28"

# Stands in for the control service: it answers every request, slowly.
CONTROL = r'''
import json, socketserver, sys, time
path = sys.argv[sys.argv.index("--socket") + 1]
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        request = json.loads(self.rfile.readline())
        op = request.get("op")
        if op == "authenticate":
            time.sleep(1.0)
        reply = {"ok": True, "principal": "test", "status": {"db_healthy": True}, "base": "https://mcp.example.invalid",
                 "resource": {}, "authorization_server": {},
                 "result": {"content": [{"type": "text", "text": "done"}], "isError": False}}
        self.wfile.write(json.dumps(reply).encode() + b"\n")
class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 256
Server(path, Handler).serve_forever()
'''


@unittest.skipUnless(sys.platform.startswith("linux") and BINARY.is_file(), "needs the Linux MCP server")
class OverloadAnswerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-mcp-overload-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        control = root / "control.py"
        control.write_text(CONTROL, encoding="utf-8")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DRLINK_", "FRP_"))}
        env.update(DRLINK_TEST_ROOT=str(root), DRLINK_MCP_ROOT=str(root), DRLINK_MCP_LISTEN="127.0.0.1",
                   DRLINK_MCP_PORT=str(self.port), DRLINK_MCP_CONTROL_SOCKET=str(root / "control.sock"),
                   DRLINK_MCP_CONTROL_PROGRAM=str(control),
                   DRLINK_MCP_NATIVE_PUBLIC_URL="https://mcp.example.invalid/mcp")
        self.log = (root / "log").open("w+b")
        self.addCleanup(self.log.close)
        self.proc = subprocess.Popen([str(BINARY)], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                     stdout=self.log, stderr=self.log)
        self.addCleanup(self._stop)
        for _ in range(200):
            if self.proc.poll() is not None:
                self.log.seek(0)
                self.fail("the MCP server ended: %s" % self.log.read().decode(errors="replace")[-600:])
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                break
            except OSError:
                time.sleep(.05)

    def _stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)

    def _call(self, number, start=None):
        body = json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {
            "name": "list_hosts", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/protocolVersion": VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}}}})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            if start is not None:
                start.wait(timeout=20)
            conn.request("POST", "/mcp", body=body, headers={
                "Content-Type": "application/json", "Authorization": "Bearer test-only", "Connection": "close",
                "MCP-Protocol-Version": VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "list_hosts"})
            answer = conn.getresponse()
            return answer.status, json.loads(answer.read() or b"{}")
        finally:
            conn.close()

    def test_a_refused_caller_is_told_when_to_come_back(self):
        start = threading.Barrier(CALLERS)
        with concurrent.futures.ThreadPoolExecutor(max_workers=CALLERS) as pool:
            answers = list(pool.map(lambda i: (i, self._call(i, start)), range(CALLERS)))
        served = [reply for _, (status, reply) in answers if status == 200 and "result" in reply]
        refused = [(number, status, reply) for number, (status, reply) in answers if "result" not in reply]
        self.assertTrue(served)
        self.assertTrue(refused, "the load did not reach the limit")
        for number, status, reply in refused:
            self.assertEqual(status, 200, reply)
            self.assertEqual(reply.get("id"), number)
            self.assertEqual(reply["error"]["code"], -32001)
            self.assertEqual(reply["error"]["data"], {"retryable": True, "retry_after_ms": 1000})
        # Whoever comes back as told is served.
        status, reply = self._call(1000)
        self.assertEqual((status, "result" in reply), (200, True), reply)


if __name__ == "__main__":
    unittest.main(verbosity=2)
