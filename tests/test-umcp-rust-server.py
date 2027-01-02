#!/usr/bin/env python3
"""Isolated HTTP/OAuth/AI Access contract test for the Rust MCP service."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import pwd
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
import drlink_v24 as v24  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class CimdMetadataHandler(BaseHTTPRequestHandler):
    document = b"{}"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):  # noqa: N802
        if self.path != "/client.json":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(type(self).document)))
        self.end_headers()
        self.wfile.write(type(self).document)


class RustNativeMcpE2E(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid()==0,
                         "native Server owner fixture requires Linux root")
    def test_uei_native_server_parent_watchdog(self):
        import signal,uuid
        import drlink_mcp_full_control as full
        if not Path("/run/systemd/system").is_dir():
            self.skipTest("systemd unavailable")
        binary=Path(os.environ.get("DRLINK_MCP_SERVER_BINARY",
            str(ROOT/"native/drlink-mcp-server/target/release/drlink-mcp-server")))
        self.assertTrue(binary.is_file())
        users=[u for u in pwd.getpwall() if 1000<=u.pw_uid<60000 and Path(u.pw_dir).is_dir()]
        if not users:self.skipTest("nonroot account unavailable")
        user=next((u for u in users if u.pw_name=="aella"),users[0])
        with tempfile.TemporaryDirectory(prefix="uei-rust-owner-") as directory:
            root=Path(directory);root.chmod(0o711)
            work=root/"workspace";work.mkdir();os.chown(work,user.pw_uid,user.pw_gid)
            config=root/"etc/drlink/config.json";config.parent.mkdir(parents=True)
            (root/"var/lib/drlink").mkdir(parents=True)
            from frp_server_config import persist_server_execution_approval
            settings={user.pw_name:{"administrative":False,"roots":[str(work)],"cwd":str(work)}}
            config.write_text("{}")
            config.chmod(0o600)
            record=persist_server_execution_approval(root,expected_generation=None,default=user.pw_name,accounts=settings)
            plane=ControlPlane(str(root))
            try:
                identity="uei-rust-owner"
                plane.set_ai_principal(identity,enabled=True)
                bearer=plane.rotate_ai_credential(identity)["token"]
                v24.set_permission_object(plane,"owner-ops",permissions=["host-info","command-exec"],
                    oneshot=True)
                v24.set_ai_access_rule(plane,"owner-self",mode="whitelist",source=identity,
                    destination="server:self",permission="owner-ops",paths=[str(work)+"/**"],
                    enabled=True,oneshot=True)
                plane.conn.execute("UPDATE ai_policy_rules SET execution_json=?,row_version=row_version+1 WHERE name=?",
                    (json.dumps({"mode":"host-default"}),"owner-self"))
                plane.conn.commit()
            finally:plane.close()
            with socket.socket() as probe:
                probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
            runtime_name="drlink-uei-rust-owner-"+uuid.uuid4().hex
            unit=runtime_name+".service"
            control=Path("/run")/runtime_name/"control.sock"
            env={"DRLINK_MCP_NATIVE_OWNER_UNIT":unit,"DRLINK_MCP_ROOT":str(root),
                "DRLINK_MCP_CONTROL_SOCKET":str(control),"DRLINK_MCP_CONTROL_PROGRAM":str(ROOT/"lib/drlink_mcp_control.py"),
                "DRLINK_MCP_PORT":str(port),"DRLINK_MCP_LISTEN":"127.0.0.1",
                "DRLINK_MCP_NATIVE_PUBLIC_URL":"https://uei-owner.example.invalid/mcp"}
            def observe(unit):
                result=subprocess.run(["/usr/bin/systemctl","show",unit,"--no-pager",
                    "-p","MainPID,ActiveState,Result,ControlGroup,BindsTo,InvocationID"],
                    check=True,capture_output=True,text=True,timeout=3)
                return dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)
            def wait_until(predicate,seconds,detail):
                end=time.monotonic()+seconds
                while time.monotonic()<end:
                    if predicate():return
                    time.sleep(.05)
                self.fail(detail)
            def call(name,args):
                body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                    "name":name,"arguments":args,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities":{}}}}
                req=urllib.request.Request("http://127.0.0.1:%d/mcp"%port,
                    data=json.dumps(body).encode(),headers={"Content-Type":"application/json",
                    "Authorization":"Bearer "+bearer,"MCP-Protocol-Version":"2026-07-28",
                    "Mcp-Method":"tools/call","Mcp-Name":name},method="POST")
                with urllib.request.urlopen(req,timeout=5) as response:
                    result=json.load(response)["result"]
                self.assertFalse(result.get("isError"),result)
                return result["structuredContent"]
            def alive(pid):
                try:return Path("/proc/%d/stat"%pid).read_text().rsplit(")",1)[1].split()[0] not in ("Z","X")
                except FileNotFoundError:return False
            child_unit=None
            def start_owner():
                subprocess.run(["/usr/bin/systemd-run","--quiet","--no-block","--unit="+unit,
                    "--property=Type=notify","--property=NotifyAccess=main","--property=WatchdogSec=6s",
                    "--property=TimeoutStartSec=30s","--property=TimeoutStopSec=2s",
                    "--property=NoNewPrivileges=true","--property=LimitCORE=0","--property=Restart=no",
                    "--property=RuntimeDirectory="+runtime_name,"--property=RuntimeDirectoryMode=0700",
                    "--property=RuntimeDirectoryPreserve=no",
                    *["--setenv="+k+"="+v for k,v in env.items()],str(binary)],
                    check=True,capture_output=True,timeout=5)
                wait_until(lambda:observe(unit)["ActiveState"]=="active",12,"Rust owner startup failed: "+unit)
                self.assertTrue(control.is_socket())
                return observe(unit)
            def retire_owner():
                subprocess.run(["/usr/bin/systemctl","stop",unit],capture_output=True,timeout=8)
                subprocess.run(["/usr/bin/systemctl","reset-failed",unit],capture_output=True,timeout=5)
                wait_until(lambda:not control.parent.exists(),5,"private runtime directory not retired")
            try:
                owner=start_owner();parent=int(owner["MainPID"])
                from drlink_control_db import uei_legacy_disabled
                reopened=ControlPlane(str(root))
                try:self.assertTrue(uei_legacy_disabled(reopened.conn))
                finally:reopened.close()
                ctx=call("get_server",{})["execution_context"]
                self.assertEqual(ctx["default_account"],user.pw_name)
                # Same UID but wrong PID cannot request a sweep proof.
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
                    sock.settimeout(2);sock.connect(str(control))
                    sock.sendall(b'{"op":"native_owner_sweep"}\n')
                    self.assertFalse(json.loads(sock.makefile("rb").readline())["ok"])
                import shlex
                workload="import os,time; p=os.fork(); os.setsid() if p==0 else None; open('pid-'+str(os.getpid()),'w').write(str(os.getpid())); time.sleep(30)"
                job=call("server_exec",{"cwd":str(work),"command":"python3 -c "+shlex.quote(workload),
                    "wait_ms":0,"timeout_seconds":40})["job_id"]
                wait_until(lambda:len(list(work.glob("pid-*")))==2,6,"native descendants did not start")
                pids=[int(p.read_text()) for p in work.glob("pid-*")]
                meta=json.loads((root/"var/lib/drlink/server-jobs"/job/"meta.json").read_text())
                child_unit="drlink-uei-job-"+meta["native"]["nonce"]+".service"
                self.assertEqual(meta["native"]["owner_binding"]["pid"],parent)
                self.assertIn(unit,observe(child_unit)["BindsTo"].split())
                self.assertNotEqual(os.getsid(pids[0]),os.getsid(pids[1]))
                # A healthy parent must survive more than one watchdog interval.
                time.sleep(7)
                self.assertEqual(observe(unit)["InvocationID"],owner["InvocationID"])
                self.assertTrue(all(alive(pid) for pid in pids))
                # Freeze only this isolated control child, not any installed service.
                children=Path("/proc/%d/task/%d/children"%(parent,parent)).read_text().split()
                # Tokio may spawn the child from a worker thread.
                if not children:
                    children=[pid for task in Path("/proc/%d/task"%parent).iterdir()
                        for pid in (task/"children").read_text().split()]
                adapter=[int(pid) for pid in set(children)
                    if b"drlink_mcp_control.py" in Path("/proc/%s/cmdline"%pid).read_bytes()]
                self.assertEqual(len(adapter),1)
                start=time.monotonic();os.kill(adapter[0],signal.SIGSTOP)
                wait_until(lambda:all(not alive(pid) for pid in pids),10,"detached descendants survived owner stall")
                wait_until(lambda:observe(unit)["ActiveState"]!="active",4,"Rust owner remained active")
                self.assertLess(time.monotonic()-start,12)
                print("UEI actual Rust MCP owner: verified parent, live HTTP job, child stall containment %.3fs"%(time.monotonic()-start),flush=True)
                retire_owner()
                restarted=start_owner()
                self.assertNotEqual(restarted["InvocationID"],owner["InvocationID"])
                self.assertEqual(call("get_server",{})["execution_context"]["default_account"],user.pw_name)
                recovered=call("server_job_poll",{"job_id":job})
                self.assertEqual(recovered["state"],"completed")
                self.assertFalse(recovered["output_complete"])
                # Abrupt main-process death cannot execute normal socket cleanup.
                os.kill(int(restarted["MainPID"]),signal.SIGKILL)
                wait_until(lambda:observe(unit)["ActiveState"]!="active",5,"owner crash not observed")
                retire_owner()
                final=start_owner()
                self.assertNotEqual(final["InvocationID"],restarted["InvocationID"])
                self.assertEqual(call("get_server",{})["execution_context"]["default_account"],user.pw_name)
                withdrawn=persist_server_execution_approval(root,expected_generation=record["generation"])
                self.assertIsNone(withdrawn["profile"])
                self.assertFalse(call("get_server",{})["execution_context"]["command_authorized"])
                print("UEI private systemd runtime directory crash cleanup, fresh invocation, durable receipt recovery and live withdrawal PASS",flush=True)
            finally:
                for name in (child_unit,unit):
                    if name:
                        subprocess.run(["/usr/bin/systemctl","stop",name],capture_output=True,timeout=8)
                        subprocess.run(["/usr/bin/systemctl","reset-failed",name],capture_output=True,timeout=5)

    def test_invalid_retention_rejects_native_listener_startup(self):
        binary = Path(os.environ.get(
            "DRLINK_MCP_SERVER_BINARY",
            str(ROOT / "native/drlink-mcp-server/target/release/drlink-mcp-server"),
        ))
        self.assertTrue(binary.is_file(), "build the pinned Rust server before this test")
        with tempfile.TemporaryDirectory(prefix="drlink-mcp-retention-") as root:
            control = Path(root) / "control.sock"
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("DRLINK_", "FRP_"))}
            env.update({
                "DRLINK_MCP_LISTEN": "127.0.0.1",
                "DRLINK_MCP_PORT": "0",
                "DRLINK_MCP_ROOT": root,
                "DRLINK_MCP_CONTROL_SOCKET": str(control),
                "DRLINK_MCP_CONTROL_PROGRAM": str(ROOT / "lib/drlink_mcp_control.py"),
                "DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": "invalid",
            })
            result = subprocess.run([str(binary)], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("configuration error", result.stderr)
            self.assertIn("DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS", result.stderr)
            self.assertIn("startup failed", result.stderr)
            self.assertFalse(control.exists())

    def test_requests_without_a_token_leave_room_and_a_page_can_read_every_answer(self):
        """Forty requests for the public metadata made authenticated callers "busy"."""
        binary = Path(os.environ.get(
            "DRLINK_MCP_SERVER_BINARY",
            str(ROOT / "native/drlink-mcp-server/target/release/drlink-mcp-server"),
        ))
        self.assertTrue(binary.is_file(), "build the pinned Rust server before this test")
        with tempfile.TemporaryDirectory(prefix="drlink-umcp-public-") as directory:
            program = Path(directory) / "control.py"
            program.write_text(
                "import json, socketserver, sys, time\n"
                "asked = []\n"
                "class Answer(socketserver.StreamRequestHandler):\n"
                "    def handle(self):\n"
                "        op = json.loads(self.rfile.readline())['op']\n"
                "        if op == 'oauth_metadata':\n"
                "            asked.append(op)\n"
                "            time.sleep(0 if len(asked) == 1 else 1.5)\n"
                "        reply = {'ok': op != 'authenticate', 'base': 'https://public.example.invalid', 'resource': {},\n"
                "                 'authorization_server': {}, 'status': {}}\n"
                "        self.wfile.write(json.dumps(reply).encode() + b'\\n')\n"
                "class Server(socketserver.ThreadingUnixStreamServer):\n"
                "    daemon_threads, request_queue_size = True, 128\n"
                "Server(sys.argv[sys.argv.index('--socket') + 1], Answer).serve_forever()\n", encoding="utf-8")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            process = subprocess.Popen([str(binary)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env={
                "PATH": os.environ["PATH"], "DRLINK_MCP_LISTEN": "127.0.0.1", "DRLINK_MCP_PORT": str(port),
                "DRLINK_PYTHON": sys.executable, "DRLINK_MCP_CONTROL_PROGRAM": str(program),
                "DRLINK_MCP_CONTROL_SOCKET": str(Path(directory) / "control.sock")})

            def ask(path, method="GET", **headers):
                body = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}' if method == "POST" else None
                request = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=body, method=method,
                                                 headers={name.replace("_", "-"): value for name, value in headers.items()})
                try:
                    with urllib.request.urlopen(request, timeout=30) as answer:
                        return answer.status, answer.headers, answer.read()
                except urllib.error.HTTPError as exc:
                    return exc.code, exc.headers, exc.read()

            try:
                for _ in range(100):
                    try:
                        self.assertEqual(ask("/healthz")[0], 200)
                        break
                    except OSError:
                        time.sleep(0.05)
                page = {"Origin": "https://app.example", "Host": "public.example.invalid", "Content_Type": "application/json"}
                with ThreadPoolExecutor(40) as pool:
                    public = [pool.submit(ask, "/.well-known/oauth-protected-resource") for _ in range(40)]
                    time.sleep(0.5)
                    status, headers, body = ask("/mcp", "POST", Authorization="Bearer unknown", **page)
                    self.assertEqual({answer.result()[0] for answer in public}, {200})
                self.assertEqual(status, 401, body)
                self.assertEqual(headers["Access-Control-Allow-Origin"], "*")
                self.assertIn("WWW-Authenticate", headers["Access-Control-Expose-Headers"])
                self.assertIn("resource_metadata", headers["WWW-Authenticate"])
                status, headers, _body = ask("/mcp", "OPTIONS", **page)
                self.assertEqual((status, headers["Access-Control-Allow-Origin"]), (204, "*"))
                status, headers, _body = ask("/mcp", "POST", **dict(page, Origin="http://other.example"))
                self.assertEqual((status, headers["Access-Control-Allow-Origin"]), (403, None))
            finally:
                process.terminate()
                process.wait(10)

    def test_a_changed_public_address_reaches_every_oauth_answer(self):
        """The service kept the address of its start. After "MCP public address" was set to another
        name, the metadata named the new one and the 401 challenge the old one, so no client could sign in."""
        built = ROOT / "native/drlink-mcp-server/target/release/drlink-mcp-server"
        shipped = ROOT / ("lib/native/%s-unknown-linux-gnu/drlink-mcp-server" % platform.machine())
        binary = Path(os.environ.get("DRLINK_MCP_SERVER_BINARY") or (built if built.is_file() else shipped))
        self.assertTrue(binary.is_file(), "build the pinned Rust server before this test")
        with tempfile.TemporaryDirectory(prefix="drlink-umcp-address-") as directory:
            address = Path(directory) / "address"
            address.write_text("https://before.example.invalid", encoding="utf-8")
            program = Path(directory) / "control.py"
            program.write_text(
                "import json, pathlib, socketserver, sys\n"
                "class Answer(socketserver.StreamRequestHandler):\n"
                "    def handle(self):\n"
                "        op = json.loads(self.rfile.readline())['op']\n"
                "        base = pathlib.Path(%r).read_text()\n"
                "        approved = {'status': 'approved', 'redirect_uri': 'https://client.example/cb', 'code': 'c'}\n"
                "        reply = {\n"
                "            'oauth_metadata': {'ok': bool(base), 'base': base, 'resource': {'resource': base + '/mcp'},\n"
                "                               'authorization_server': {'issuer': base}},\n"
                "            'authenticate': {'ok': False},\n"
                "            'oauth_token': {'ok': False, 'kind': 'invalid_client'},\n"
                "            'oauth_authorize': {'ok': True, 'kind': 'approved', 'approved': approved, 'base': base},\n"
                "            'oauth_complete': {'ok': True, 'result': dict(approved, base=base)},\n"
                "        }.get(op, {'ok': True, 'status': {}})\n"
                "        self.wfile.write(json.dumps(reply).encode() + b'\\n')\n"
                "class Server(socketserver.ThreadingUnixStreamServer):\n"
                "    daemon_threads = True\n"
                "Server(sys.argv[sys.argv.index('--socket') + 1], Answer).serve_forever()\n" % str(address), encoding="utf-8")
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            process = subprocess.Popen([str(binary)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env={
                "PATH": os.environ["PATH"], "DRLINK_MCP_LISTEN": "127.0.0.1", "DRLINK_MCP_PORT": str(port),
                "DRLINK_PYTHON": sys.executable, "DRLINK_MCP_CONTROL_PROGRAM": str(program),
                "DRLINK_MCP_CONTROL_SOCKET": str(Path(directory) / "control.sock")})

            def ask(path, body=None, kind="application/json"):
                request = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=body, headers={
                    "Content-Type": kind, "Host": "attacker.example", "X-Forwarded-Host": "attacker.example"})
                try:
                    with urllib.request.build_opener(NoRedirect).open(request, timeout=10) as answer:
                        return answer.status, answer.headers, answer.read()
                except urllib.error.HTTPError as exc:
                    return exc.code, exc.headers, exc.read()

            initialize = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).encode()

            def check(base):
                metadata = base + "/.well-known/oauth-protected-resource/mcp"
                status, headers, body = ask("/mcp", initialize)
                self.assertEqual(status, 401, body)
                named = re.findall(r'resource_metadata="([^"]*)"', headers["WWW-Authenticate"])
                self.assertEqual([url.split("/.well-known/")[0] for url in named], [base])
                self.assertIn(named[0], json.loads(body)["error"]["data"]["_meta"]["mcp/www_authenticate"][0])
                # The address that the challenge names answers on this service, for the same resource.
                status, _headers, body = ask(urllib.parse.urlsplit(metadata).path)
                self.assertEqual((status, json.loads(body)["resource"]), (200, base + "/mcp"))
                status, headers, _body = ask("/oauth/token", b"grant_type=client_credentials", "application/x-www-form-urlencoded")
                self.assertEqual(status, 401)
                self.assertIn('resource_metadata="%s"' % named[0], headers["WWW-Authenticate"])
                for path in ("/oauth/authorize?client_id=x&response_type=code", "/oauth/continue?t=x"):
                    status, headers, body = ask(path)
                    self.assertEqual(status, 302, body)
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
                    self.assertEqual(query["iss"], [base], path)
                return named, metadata

            try:
                for _ in range(100):
                    try:
                        self.assertEqual(ask("/healthz")[0], 200)
                        break
                    except OSError:
                        time.sleep(0.05)
                check("https://before.example.invalid")
                address.write_text("https://after.example.invalid", encoding="utf-8")
                time.sleep(1.2)
                named, metadata = check("https://after.example.invalid")
                # RFC 9728 section 3.1: the metadata of .../mcp is found below the path of that resource.
                self.assertEqual(named, [metadata])
                # Without a known address there is no challenge that leads somewhere else.
                address.write_text("", encoding="utf-8")
                time.sleep(1.2)
                status, headers, body = ask("/mcp", initialize)
                self.assertEqual((status, headers["WWW-Authenticate"]), (503, None), body)
            finally:
                process.terminate()
                process.wait(10)

    def test_streamable_http_oauth_and_current_ai_access(self):
        binary = Path(os.environ.get(
            "DRLINK_MCP_SERVER_BINARY",
            str(ROOT / "native/drlink-mcp-server/target/release/drlink-mcp-server"),
        ))
        self.assertTrue(binary.is_file(), "build the pinned Rust server before this test")
        with tempfile.TemporaryDirectory(prefix="drlink-umcp-rust-") as root:
            os.environ["DRLINK_TEST_ROOT"] = root
            os.environ["DRLINK_CONFIRM"] = "yes"
            target = Path(root) / "private.txt"
            target.write_text("isolated", encoding="utf-8")
            plane = ControlPlane(root)
            try:
                identity = "umcp-rust-test"
                plane.set_ai_principal(identity, enabled=True)
                plane.conn.execute(
                    "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name=?",
                    (identity,),
                )
                plane.conn.commit()
                v24.set_permission_object(
                    plane,
                    "umcp-host-info",
                    permissions=["host-info", "process-read", "file-read", "file-write",
                                 "file-upload", "file-download", "command-exec"],
                    oneshot=True,
                )
                v24.set_ai_access_rule(
                    plane,
                    "umcp-self-read-only",
                    mode="whitelist",
                    source=identity,
                    destination="server:self",
                    permission="umcp-host-info",
                    paths=[str(Path(root)) + "/**"],
                    enabled=True,
                    oneshot=True,
                )
                bearer = plane.rotate_ai_credential(identity)["token"]
                agent_id = "client-umcp-agent-00000001"
                plane.upsert_client(agent_id, label="umcp-rust-agent")
                agent_bearer = plane.issue_agent_credential(agent_id, rotate=True)
                self.assertTrue(agent_bearer)
                v24.set_permission_object(
                    plane, "umcp-managed-info-only", permissions=["host-info"], oneshot=True,
                )
                v24.set_ai_access_rule(
                    plane, "umcp-managed-fixture", mode="whitelist", source=identity,
                    destination="umcp-rust-agent", permission="umcp-managed-info-only",
                    enabled=True, oneshot=True,
                )
            finally:
                plane.close()

            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                cimd_port = probe.getsockname()[1]
            key = Path(root) / "cimd-key.pem"
            cert = Path(root) / "cimd-cert.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
                 "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=cimd.test"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            cimd_handler = type("CimdHandler", (CimdMetadataHandler,), {})
            cimd_server = ThreadingHTTPServer(("127.0.0.1", cimd_port), cimd_handler)
            cimd_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            cimd_tls.load_cert_chain(str(cert), str(key))
            cimd_server.socket = cimd_tls.wrap_socket(cimd_server.socket, server_side=True)
            cimd_thread = threading.Thread(target=cimd_server.serve_forever, daemon=True)
            cimd_thread.start()
            cimd_client_id = f"https://cimd.test:{cimd_port}/client.json"
            cimd_handler.document = json.dumps({
                "client_id": cimd_client_id,
                "redirect_uris": ["http://127.0.0.1:4301/callback"],
                "client_name": "UMCP scripted CIMD client",
                "scope": "drlink.ai offline_access",
            }).encode("utf-8")
            control = str(Path(root) / "mcp-control.sock")
            env = dict(os.environ)
            env.update({
                "DRLINK_MCP_LISTEN": "127.0.0.1",
                "DRLINK_MCP_PORT": str(port),
                "DRLINK_MCP_ROOT": root,
                "DRLINK_MCP_CONTROL_SOCKET": control,
                "DRLINK_MCP_CONTROL_PROGRAM": str(ROOT / "tests/umcp-cimd-control-wrapper.py"),
                "DRLINK_UMCP_CIMD_TEST_PORT": str(cimd_port),
                "DRLINK_MCP_SERVER_SELF_ENABLED": "1",
                "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED": "1",
                "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED": "1",
                "DRLINK_MCP_SERVER_ADMIN_ENABLED": "1" if os.geteuid() == 0 else "0",
                "DRLINK_MCP_SERVER_EXEC_USER": pwd.getpwuid(os.geteuid()).pw_name,
                "DRLINK_MCP_SERVER_ALLOWED_ROOTS": root,
                "DRLINK_MCP_SERVER_DEFAULT_CWD": root,
                "DRLINK_MCP_NATIVE_PUBLIC_URL": "https://umcp-test.example.invalid/mcp",
                "DRLINK_MCP_RUNTIME": "rust",
                "DRLINK_MCP_NATIVE_LIBRARY": os.environ.get(
                    "DRLINK_MCP_NATIVE_LIBRARY",
                    str(ROOT / "native/drlink-mcp-runtime/target/release/libdrlink_mcp_runtime.so"),
                ),
            })
            proc = subprocess.Popen(
                [str(binary)], cwd=ROOT, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            base = "http://127.0.0.1:%d" % port

            def open_request(path, *, data=None, headers=None, method=None, redirects=True):
                request = urllib.request.Request(base + path, data=data, headers=headers or {}, method=method)
                opener = urllib.request.build_opener() if redirects else urllib.request.build_opener(NoRedirect)
                try:
                    response = opener.open(request, timeout=5)
                    return response.status, response.headers, response.read()
                except urllib.error.HTTPError as exc:
                    return exc.code, exc.headers, exc.read()

            def wait_ready():
                for _ in range(100):
                    if proc.poll() is not None:
                        self.fail("Rust MCP server exited during isolated startup")
                    if Path(control).exists():
                        try:
                            status, _, _ = open_request("/healthz")
                            if status == 200:
                                return
                        except OSError:
                            pass
                    time.sleep(0.05)
                self.fail("Rust MCP server did not become ready")

            try:
                wait_ready()
                self.assertEqual(Path(control).stat().st_mode & 0o777, 0o600)
                status, _, resource_body = open_request("/.well-known/oauth-protected-resource")
                self.assertEqual(status, 200)
                resource = json.loads(resource_body)["resource"]
                status, _, auth_body = open_request("/.well-known/oauth-authorization-server")
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(auth_body)["issuer"], "https://umcp-test.example.invalid")

                status, _, _ = open_request(
                    "/agent/v1/claim", data=b'{"limit":4,"wait_ms":0}',
                    headers={"Content-Type": "application/json", "Authorization": "Bearer " + agent_bearer},
                    method="POST",
                )
                self.assertEqual(status, 200)
                status, _, _ = open_request(
                    "/agent/v1/complete", data=b'{"id":"missing-job","result":{}}',
                    headers={"Content-Type": "application/json", "Authorization": "Bearer " + agent_bearer},
                    method="POST",
                )
                self.assertEqual(status, 403)

                with ThreadPoolExecutor(max_workers=1) as pool:
                    claim = pool.submit(
                        open_request,
                        "/agent/v1/claim",
                        data=b'{"limit":4,"wait_ms":3000}',
                        headers={"Content-Type": "application/json", "Authorization": "Bearer " + agent_bearer},
                        method="POST",
                    )
                    time.sleep(0.2)
                    plane = ControlPlane(root)
                    try:
                        principal_id = plane.get_principal(identity)["id"]
                        queued = plane.enqueue_ai_job(
                            principal_id=principal_id, endpoint_object_id="umcp-agent-endpoint",
                            client_id=agent_id, capability="host-info", arguments={}, patterns=[], timeout=30,
                        )
                    finally:
                        plane.close()
                    status, _, held_body = claim.result(timeout=5)
                self.assertEqual(status, 200)
                claimed_jobs = json.loads(held_body)["jobs"]
                self.assertEqual([job["id"] for job in claimed_jobs], [queued])
                claimed_job = claimed_jobs[0]
                status, _, _ = open_request(
                    "/agent/v1/complete",
                    data=json.dumps({
                        "id": queued, "claim_token": claimed_job["claim_token"],
                        "attempt_id": claimed_job["attempt_id"], "result": {"result": "ALLOW"},
                    }).encode(),
                    headers={"Content-Type": "application/json", "Authorization": "Bearer " + agent_bearer},
                    method="POST",
                )
                self.assertEqual(status, 200)

                wrong_origin = {"Origin": "https://evil.example", "Host": "localhost:%d" % port}
                status, _, _ = open_request("/oauth/token", data=b"", headers=wrong_origin, method="POST")
                self.assertEqual(status, 403)

                def mcp_call(method, params, token, name=None, protocol="2026-07-28"):
                    params = dict(params)
                    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
                    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
                    if protocol == "2026-07-28":
                        params["_meta"] = {
                            "io.modelcontextprotocol/protocolVersion": protocol,
                            "io.modelcontextprotocol/clientCapabilities": {},
                        }
                        headers.update({"MCP-Protocol-Version": protocol, "Mcp-Method": method})
                        if name:
                            headers["Mcp-Name"] = name
                    elif protocol:
                        params["protocolVersion"] = protocol
                        headers["MCP-Protocol-Version"] = protocol
                    status, _, payload = open_request("/mcp", data=json.dumps(body).encode(), headers=headers, method="POST")
                    return status, json.loads(payload)

                status, listed = mcp_call("tools/list", {}, bearer)
                self.assertEqual(status, 200)
                listed_names = {tool["name"] for tool in listed["result"]["tools"]}
                # 20 host/server tools plus the four Agent-managed job tools.
                self.assertEqual(len(listed["result"]["tools"]), 24)
                self.assertLessEqual({"job_start", "job_poll", "job_input", "job_stop"}, listed_names)
                status, unknown = mcp_call("unknown/method", {}, bearer)
                self.assertEqual(status, 200, unknown)
                self.assertEqual(unknown["error"]["code"], -32601)
                status, allowed = mcp_call("tools/call", {"name": "get_server", "arguments": {}}, bearer, "get_server")
                self.assertEqual(status, 200)
                self.assertEqual(allowed["result"]["structuredContent"]["target"], "server:self")
                # A real HTTP tools/call waits on the durable job produced
                # for this disposable Agent identity. Rejected completion
                # must not poison the result returned to the active caller.
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(
                        mcp_call, "tools/call",
                        {"name": "get_system_info", "arguments": {"endpoint": "umcp-rust-agent"}},
                        bearer, "get_system_info",
                    )
                    agent_headers = {"Content-Type": "application/json",
                                     "Authorization": "Bearer " + agent_bearer}
                    code, _, claimed = open_request(
                        "/agent/v1/claim", data=b'{"limit":4,"wait_ms":3000}',
                        headers=agent_headers, method="POST",
                    )
                    self.assertEqual(code, 200)
                    jobs = json.loads(claimed)["jobs"]
                    self.assertEqual(len(jobs), 1)
                    job = jobs[0]
                    payload = {"id": job["id"], "claim_token": job["claim_token"],
                               "attempt_id": job["attempt_id"],
                               "result": {"result": "ALLOW", "fixture": "verified-result"}}
                    denied_payload = dict(payload, claim_token="invalid-fixture-token",
                                          result={"result":"ALLOW","fixture":"rejected-result"})
                    code, _, _ = open_request(
                        "/agent/v1/complete", data=json.dumps(denied_payload).encode(),
                        headers=agent_headers, method="POST",
                    )
                    self.assertEqual(code, 403)
                    code, _, _ = open_request(
                        "/agent/v1/complete", data=json.dumps(payload).encode(),
                        headers=agent_headers, method="POST",
                    )
                    self.assertEqual(code, 200)
                    code, response = pending.result(timeout=8)
                    self.assertEqual(code, 200)
                    self.assertFalse(response["result"].get("isError"))
                    self.assertEqual(response["result"]["structuredContent"]["fixture"], "verified-result")
                plane = ControlPlane(root)
                try:
                    self.assertEqual(plane.get_ai_job(job["id"])["output_state"], "consumed")
                finally:
                    plane.close()

                public_file = str(Path(root) / "rust-public-contract.txt")
                status, written = mcp_call(
                    "tools/call",
                    {"name": "server_write_file", "arguments": {"path": public_file, "content": "rust-native\n"}},
                    bearer,
                    "server_write_file",
                )
                self.assertEqual(status, 200, written)
                self.assertFalse(written["result"].get("isError"), written)
                self.assertEqual(Path(public_file).read_text(encoding="utf-8"), "rust-native\n")
                status, read = mcp_call(
                    "tools/call",
                    {"name": "server_read_file", "arguments": {"path": public_file}},
                    bearer,
                    "server_read_file",
                )
                self.assertEqual(status, 200, read)
                self.assertFalse(read["result"].get("isError"), read)
                self.assertEqual(read["result"]["structuredContent"]["content_b64"], "cnVzdC1uYXRpdmUK")
                with ThreadPoolExecutor(max_workers=30) as pool:
                    burst = list(pool.map(
                        lambda _: mcp_call(
                            "tools/call", {"name": "get_server", "arguments": {}}, bearer, "get_server"
                        ),
                        range(30),
                    ))
                self.assertTrue(all(status == 200 for status, _ in burst), burst)
                self.assertTrue(all(
                    result.get("result", {}).get("structuredContent", {}).get("target") == "server:self"
                    for _, result in burst
                ), burst)
                status, denied = mcp_call(
                    "tools/call", {"name": "server_read_file", "arguments": {"path": "/etc/passwd"}},
                    bearer, "server_read_file",
                )
                self.assertEqual(status, 200)
                self.assertTrue(denied["result"].get("isError"))
                status, classic = mcp_call("initialize", {"protocolVersion": "2025-11-25"}, bearer, protocol="")
                self.assertEqual(status, 200)
                self.assertEqual(classic["result"]["protocolVersion"], "2025-11-25")

                # Full regression provisions the official SDK. Its real handshake,
                # discovery and authorized/denied calls must reach the Rust listener.
                # The fast PR/native build matrix exercises the raw HTTP contract
                # without provisioning the separate SDK dependency.
                sdk_python = os.environ.get("DRLINK_MCP_SDK_PYTHON")
                if sdk_python:
                    with tempfile.TemporaryDirectory(prefix="drlink-sdk-outside-") as outside:
                        denied_path = Path(outside) / "fixture.txt"
                        denied_path.write_text("outside fixture", encoding="utf-8")
                        sdk = subprocess.run(
                            [sdk_python, str(ROOT / "tests/mcp_sdk_interop_client.py"),
                             "--url", base + "/mcp", "--token", bearer,
                             "--endpoint", "server:self", "--path", str(target),
                             "--denied-path", str(denied_path)],
                            capture_output=True, text=True, timeout=90,
                        )
                    self.assertEqual(sdk.returncode, 0, "official MCP SDK interop failed")
                    payload = json.loads(sdk.stdout.splitlines()[-1])
                    self.assertEqual(payload["initialize_protocol"], "2025-11-25")
                    self.assertEqual(payload["initialize_server"]["name"], "data-relay-link")
                    self.assertEqual(payload["protocol"], "2026-07-28")
                    self.assertEqual(set(payload["tools"]), listed_names)
                    meta = {item["name"]: item for item in payload["tool_meta"]}
                    self.assertTrue(meta["server_read_file"]["readOnlyHint"])
                    self.assertTrue(meta["server_write_file"]["destructiveHint"])
                    self.assertFalse(payload["read_error"])
                    self.assertTrue(payload["denied_error"])
                    self.assertEqual(payload["system_structured"]["target"], "server:self")
                    self.assertEqual(payload["read_structured"]["content_b64"],
                                     base64.b64encode(b"isolated").decode())
                    print("OFFICIAL_MCP_SDK_RUST_INTEROP=PASS")

                registration = {
                    "client_name": "UMCP isolated native test",
                    "redirect_uris": ["http://127.0.0.1:4300/callback"],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "scope": "drlink.ai offline_access",
                }
                status, _, registered_body = open_request(
                    "/oauth/register", data=json.dumps(registration).encode(),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                self.assertEqual(status, 201)
                client_id = json.loads(registered_body)["client_id"]
                dynamic_registration = dict(registration, redirect_uris=["http://localhost/callback"])
                status, _, dynamic_body = open_request(
                    "/oauth/register", data=json.dumps(dynamic_registration).encode(),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                self.assertEqual(status, 201)
                dynamic_client = json.loads(dynamic_body)["client_id"]
                dynamic_fields = {
                    "response_type": "code", "client_id": dynamic_client,
                    "redirect_uri": "http://localhost:46589/callback",
                    "code_challenge": "a" * 43, "code_challenge_method": "S256",
                    "resource": resource, "scope": "drlink.ai offline_access", "state": "dynamic-port",
                }
                status, _, dynamic_page = open_request(
                    "/oauth/authorize?" + urllib.parse.urlencode(dynamic_fields)
                )
                self.assertEqual(status, 200, dynamic_page.decode()[:160])
                self.assertIn("Approve Data Relay Link connection", dynamic_page.decode())
                invalid_registration = dict(registration, redirect_uris=["http://127.0.0.1:4300/*"])
                status, _, _ = open_request(
                    "/oauth/register", data=json.dumps(invalid_registration).encode(),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                self.assertEqual(status, 400)
                verifier = "v" * 43
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                fields = {
                    "response_type": "code", "client_id": client_id,
                    "redirect_uri": registration["redirect_uris"][0],
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "resource": resource, "scope": "drlink.ai offline_access", "state": "umcp-state",
                }
                weak_pkce = dict(fields, code_challenge_method="plain")
                status, _, _ = open_request("/oauth/authorize?" + urllib.parse.urlencode(weak_pkce))
                self.assertEqual(status, 400)
                status, _, page_bytes = open_request("/oauth/authorize?" + urllib.parse.urlencode(fields))
                self.assertEqual(status, 200)
                page = page_bytes.decode()
                pending = re.search(r"(oap_[A-Za-z0-9_-]+)", page).group(1)
                completion = re.search(r"/oauth/continue\?t=([^&\" ]+)", page).group(1)
                plane = ControlPlane(root)
                try:
                    plane.approve_oauth_pending(pending, identity)
                finally:
                    plane.close()
                status, headers, _ = open_request("/oauth/continue?t=" + completion, redirects=False)
                self.assertEqual(status, 302)
                callback = urllib.parse.urlparse(headers["Location"])
                query = urllib.parse.parse_qs(callback.query)
                self.assertEqual(query["state"], ["umcp-state"])
                # The completion token is single use: replay must be rejected and must never re-issue a code.
                status, replay_headers, replay_body = open_request(
                    "/oauth/continue?t=" + completion, redirects=False
                )
                self.assertGreaterEqual(status, 400, status)
                self.assertLess(status, 500, status)
                self.assertNotIn("code=", replay_headers.get("Location", ""))
                self.assertNotIn(query["code"][0].encode(), replay_body)

                def token_request(fields):
                    return open_request(
                        "/oauth/token", data=urllib.parse.urlencode(fields).encode(),
                        headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST",
                    )

                status, _, _ = token_request({
                    "grant_type": "authorization_code", "code": query["code"][0],
                    "redirect_uri": registration["redirect_uris"][0], "client_id": client_id,
                    "code_verifier": "x" * 43, "resource": resource,
                })
                self.assertEqual(status, 400)
                status, token_headers, token_body = token_request({
                    "grant_type": "authorization_code", "code": query["code"][0],
                    "redirect_uri": registration["redirect_uris"][0], "client_id": client_id,
                    "code_verifier": verifier, "resource": resource,
                })
                self.assertEqual(status, 200)
                # RFC 6749 section 5.1: nothing on the way may keep the tokens.
                self.assertEqual(token_headers.get("Cache-Control"), "no-store")
                issued = json.loads(token_body)
                self.assertIn("access_token", issued)
                self.assertIn("refresh_token", issued)
                # A second user of the SAME registered application must
                # have a fresh independently approved request and grant.
                second_identity = "umcp-second-user"
                second_verifier = "s" * 43
                second_fields = dict(fields, state="second-user", code_challenge=base64.urlsafe_b64encode(
                    hashlib.sha256(second_verifier.encode()).digest()).decode().rstrip("="))
                status, _, second_page_bytes = open_request(
                    "/oauth/authorize?" + urllib.parse.urlencode(second_fields))
                self.assertEqual(status, 200)
                second_page = second_page_bytes.decode()
                second_pending = re.search(r"(oap_[A-Za-z0-9_-]+)", second_page).group(1)
                second_completion = re.search(r'/oauth/continue\?t=([^&" ]+)', second_page).group(1)
                plane = ControlPlane(root)
                try:
                    plane.approve_oauth_pending(second_pending, second_identity)
                finally:
                    plane.close()
                status, second_headers, _ = open_request(
                    "/oauth/continue?t=" + second_completion, redirects=False)
                self.assertEqual(status, 302)
                second_query = urllib.parse.parse_qs(urllib.parse.urlparse(second_headers["Location"]).query)
                self.assertEqual(second_query["state"], ["second-user"])
                status, _, second_body = token_request({
                    "grant_type": "authorization_code", "code": second_query["code"][0],
                    "redirect_uri": registration["redirect_uris"][0], "client_id": client_id,
                    "code_verifier": second_verifier, "resource": resource,
                })
                self.assertEqual(status, 200)
                second = json.loads(second_body)
                plane = ControlPlane(root)
                try:
                    self.assertEqual(plane.authenticate_oauth_token(second["access_token"], resource)["name"], second_identity)
                    self.assertEqual(plane.authenticate_oauth_token(issued["access_token"], resource)["name"], identity)
                finally:
                    plane.close()
                status, second_denied = mcp_call(
                    "tools/call", {"name": "server_read_file", "arguments": {"path": str(target)}},
                    second["access_token"], "server_read_file")
                self.assertEqual(status, 200)
                self.assertTrue(second_denied["result"].get("isError"))
                status, _, refreshed_body = token_request({
                    "grant_type": "refresh_token", "refresh_token": issued["refresh_token"],
                    "client_id": client_id, "resource": resource,
                })
                self.assertEqual(status, 200)
                refreshed = json.loads(refreshed_body)
                self.assertNotEqual(refreshed["refresh_token"], issued["refresh_token"])
                status, _, _ = open_request(
                    "/oauth/revoke", data=urllib.parse.urlencode({"token": refreshed["refresh_token"]}).encode(),
                    headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST",
                )
                self.assertEqual(status, 200)
                status, _ = mcp_call("tools/list", {}, refreshed["access_token"])
                self.assertEqual(status, 401)
                status, _, second_refreshed_body = token_request({
                    "grant_type": "refresh_token", "refresh_token": second["refresh_token"],
                    "client_id": client_id, "resource": resource,
                })
                self.assertEqual(status, 200)
                second_refreshed = json.loads(second_refreshed_body)
                plane = ControlPlane(root)
                try:
                    self.assertEqual(plane.authenticate_oauth_token(second_refreshed["access_token"], resource)["name"], second_identity)
                finally:
                    plane.close()

                cimd_verifier = "c" * 43
                cimd_challenge = base64.urlsafe_b64encode(
                    hashlib.sha256(cimd_verifier.encode()).digest()
                ).decode().rstrip("=")
                cimd_fields = {
                    "response_type": "code", "client_id": cimd_client_id,
                    "redirect_uri": "http://127.0.0.1:4301/callback",
                    "code_challenge": cimd_challenge, "code_challenge_method": "S256",
                    "resource": resource, "scope": "drlink.ai offline_access", "state": "cimd-flow",
                }
                status, _, cimd_page_bytes = open_request(
                    "/oauth/authorize?" + urllib.parse.urlencode(cimd_fields)
                )
                self.assertEqual(status, 200)
                cimd_page = cimd_page_bytes.decode()
                cimd_pending = re.search(r"(oap_[A-Za-z0-9_-]+)", cimd_page).group(1)
                cimd_completion = re.search(r"/oauth/continue\?t=([^&\" ]+)", cimd_page).group(1)
                plane = ControlPlane(root)
                try:
                    approved = plane.approve_oauth_pending(cimd_pending, identity)
                    self.assertEqual(approved.get("status"), "approved")
                finally:
                    plane.close()
                status, cimd_headers, _ = open_request(
                    "/oauth/continue?t=" + cimd_completion, redirects=False
                )
                self.assertEqual(status, 302)
                cimd_callback = urllib.parse.urlparse(cimd_headers["Location"])
                cimd_query = urllib.parse.parse_qs(cimd_callback.query)
                self.assertEqual(cimd_query["state"], ["cimd-flow"])
                status, cimd_replay_headers, cimd_replay_body = open_request(
                    "/oauth/continue?t=" + cimd_completion, redirects=False
                )
                self.assertGreaterEqual(status, 400, status)
                self.assertLess(status, 500, status)
                self.assertNotIn("code=", cimd_replay_headers.get("Location", ""))
                self.assertNotIn(cimd_query["code"][0].encode(), cimd_replay_body)
                status, _, cimd_token_body = token_request({
                    "grant_type": "authorization_code", "code": cimd_query["code"][0],
                    "redirect_uri": "http://127.0.0.1:4301/callback", "client_id": cimd_client_id,
                    "code_verifier": cimd_verifier, "resource": resource,
                })
                self.assertEqual(status, 200)
                cimd_token = json.loads(cimd_token_body)["access_token"]
                status, listed = mcp_call("tools/list", {}, cimd_token)
                self.assertEqual(status, 200)
                self.assertGreaterEqual(len(listed["result"]["tools"]), 24)
                status, cimd_allowed = mcp_call(
                    "tools/call", {"name": "server_read_file", "arguments": {"path": str(target)}},
                    cimd_token, "server_read_file",
                )
                self.assertEqual(status, 200)
                self.assertFalse(cimd_allowed["result"].get("isError"))

                # The waiting page may ask 120 times a minute from one address. Last, because
                # the requests above count too: at most 121 more are enough to be refused.
                for _ in range(121):
                    status, limited, _ = open_request("/oauth/continue?t=unknown", redirects=False)
                    if status == 429:
                        break
                    self.assertEqual(status, 400)
                self.assertEqual(status, 429)
                self.assertEqual(limited.get("Retry-After"), "60")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if Path(control).exists():
                    self.fail("Rust shutdown left the control socket behind")
                cimd_server.shutdown()
                cimd_server.server_close()
                cimd_thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
