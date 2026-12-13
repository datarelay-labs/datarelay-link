#!/usr/bin/env python3
"""Bounded native MCP HTTP load against a disposable, read-only AI Access fixture.

No installed daemon, real host credentials, external endpoints or auth stubs.
Measures the actual Rust listener and its Python control adapter, not managed
Agent execution, public TLS, OAuth registration or production capacity.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

TARGET = "x86_64-unknown-linux-gnu"
IDENTITY = "nra-mcp-perf-local"


def percentile(values, p):
    ordered = sorted(values)
    index = (len(ordered) - 1) * p
    low = int(index)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (index-low), 3)


def process_tree(pid):
    seen = set()
    todo = [pid]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for children in Path(f"/proc/{current}/task").glob("*/children"):
            try:
                todo.extend(map(int, children.read_text().split()))
            except FileNotFoundError:
                pass
    return seen


def sample(pid, database):
    total = dict(cpu_seconds=0., pss_kib=0, threads=0, fds=0, processes=0, sqlite_fds=0)
    for child in process_tree(pid):
        proc = Path(f"/proc/{child}")
        try:
            # Include already-waited children; live descendants are sampled
            # separately. CPU endpoint samples are taken at quiescent points.
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            ticks = sum(int(fields[i]) for i in (11, 12, 13, 14))
            status = (proc / "status").read_text()
            smaps = (proc / "smaps_rollup").read_text()
            pss = int(next(line.split()[1] for line in smaps.splitlines()
                           if line.startswith("Pss:")))
            threads = int(next(line.split()[1] for line in status.splitlines()
                               if line.startswith("Threads:")))
            descriptors = list((proc / "fd").iterdir())
            fds = len(descriptors)
            sqlite_fds = 0
            for fd in descriptors:
                try:
                    name = os.readlink(fd)
                except FileNotFoundError:
                    continue
                if name in (database, database+"-wal", database+"-shm"):
                    sqlite_fds += 1
        except (FileNotFoundError, ProcessLookupError):
            continue
        total["cpu_seconds"] += ticks / os.sysconf("SC_CLK_TCK")
        total["pss_kib"] += pss
        total["threads"] += threads
        total["fds"] += fds
        total["sqlite_fds"] += sqlite_fds
        total["processes"] += 1
    return total


def run(output, operation, report):
    if not sys.platform.startswith("linux") or os.uname().machine != "x86_64" or os.geteuid() == 0:
        raise RuntimeError("requires nonroot x86_64 native Linux")
    native = ROOT / "lib/native" / TARGET
    binary = native / "drlink-mcp-server"
    library = native / "libdrlink_mcp_runtime.so"
    for path in (binary, library):
        if not path.is_file() or path.is_symlink():
            raise RuntimeError("missing regular canonical native asset")
    report.update({"head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "source_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()),
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "operation": operation,
              "assets_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in (binary, library)},
              "scope": "isolated native MCP server:self HTTP read-only policy fixture",
              "release_qualified": False, "real_user_e2e": "NOT_RUN", "waves": []})
    with tempfile.TemporaryDirectory(prefix="drlink-nra-mcp-") as tmp:
        root = Path(tmp)
        allowed = root / "allowed"
        allowed.mkdir()
        # Each file has unique deterministic bytes to detect crossed replies.
        paths = []
        for i in range(30):
            data = hashlib.sha256(f"fixture-{i}".encode()).digest() * 2048
            path = allowed / f"payload-{i}.bin"
            path.write_bytes(data)
            paths.append((path, base64.b64encode(data).decode()))
        denied = root / "denied.txt"
        denied.write_text("outside allowed fixture directory")
        plane = ControlPlane(str(root))
        try:
            database = str(Path(plane.db_file).resolve())
            plane.set_ai_principal(IDENTITY, enabled=True)
            plane.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name=?", (IDENTITY,))
            plane.conn.commit()
            v24.set_permission_object(plane, "perf-read-only", permissions=["host-info","file-read"], oneshot=True)
            v24.set_ai_access_rule(plane, "perf-read-scope", mode="whitelist", source=IDENTITY,
                                  destination="server:self", permission="perf-read-only",
                                  paths=[str(allowed)+"/**"], enabled=True, oneshot=True)
            token = plane.rotate_ai_credential(IDENTITY)["token"]
        finally:
            plane.close()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        control = root / "control.sock"
        # Do not inherit installed runtime routing, credential or account settings.
        env = {k:v for k,v in os.environ.items() if not k.startswith(("DRLINK_", "FRP_"))}
        env.update(DRLINK_TEST_ROOT=str(root), DRLINK_MCP_ROOT=str(root),
                   DRLINK_MCP_LISTEN="127.0.0.1", DRLINK_MCP_PORT=str(port),
                   DRLINK_MCP_CONTROL_SOCKET=str(control),
                   DRLINK_MCP_CONTROL_PROGRAM=str(ROOT/"lib/drlink_mcp_control.py"),
                   DRLINK_MCP_SERVER_SELF_ENABLED="1", DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED="1",
                   DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED="1",
                   DRLINK_MCP_SERVER_EXEC_USER=pwd.getpwuid(os.geteuid()).pw_name,
                   DRLINK_MCP_SERVER_ALLOWED_ROOTS=str(root), DRLINK_MCP_SERVER_DEFAULT_CWD=str(root),
                   DRLINK_MCP_NATIVE_PUBLIC_URL="https://nra-perf.example.invalid/mcp",
                   DRLINK_MCP_RUNTIME="rust", DRLINK_MCP_NATIVE_LIBRARY=str(library),
                   PYTHONDONTWRITEBYTECODE="1")
        base = f"http://127.0.0.1:{port}"
        def request(path, data=None, headers=None):
            req = urllib.request.Request(base+path, data=data, headers=headers or {})
            # Local loopback only, never route through an ambient HTTP proxy.
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(req, timeout=15) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as exc:
                return exc.code, exc.read()
        def call(i, name, arguments):
            protocol = "2026-07-28"
            body = {"jsonrpc":"2.0","id":i,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments,"_meta":{
                        "io.modelcontextprotocol/protocolVersion":protocol,
                        "io.modelcontextprotocol/clientCapabilities":{}}}}
            start = time.monotonic()
            status, raw = request("/mcp", json.dumps(body).encode(), {
                "Content-Type":"application/json","Authorization":"Bearer "+token,
                "MCP-Protocol-Version":protocol,"Mcp-Method":"tools/call","Mcp-Name":name})
            latency = (time.monotonic()-start)*1000
            if status != 200:
                return status, {}, latency
            message = json.loads(raw)
            if message.get("id") != i or "result" not in message:
                raise RuntimeError("MCP correlation or result contract failure")
            return status, message["result"], latency
        proc = None
        try:
            with (root/"listener.log").open("wb") as log:
                proc = subprocess.Popen([str(binary)],cwd=ROOT,env=env,stdin=subprocess.DEVNULL,
                                        stdout=log,stderr=log)
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("native listener startup failed")
                    if control.exists():
                        try:
                            if request("/healthz")[0] == 200:
                                break
                        except OSError:
                            pass
                    time.sleep(.05)
                else:
                    raise RuntimeError("native listener readiness timeout")
                if control.stat().st_mode & 0o777 != 0o600:
                    raise RuntimeError("unexpected private control socket mode")
                status, result, _ = call(1,"get_server",{})
                if status != 200 or result.get("isError") or result.get("structuredContent",{}).get("target") != "server:self":
                    raise RuntimeError("authorized initial probe failed")
                status, result, _ = call(2,"server_read_file",{"path":str(denied)})
                if status != 200 or not result.get("isError"):
                    raise RuntimeError("out-of-scope file was not denied")
                for repeat in (1,2):
                    for count in (1,10,30):
                        barrier = threading.Barrier(count+1)
                        stop = threading.Event()
                        samples = []
                        sample_errors = []
                        def collect():
                            try:
                                while not stop.is_set():
                                    samples.append(sample(proc.pid, database))
                                    stop.wait(.02)
                            except Exception as exc:
                                sample_errors.append(type(exc).__name__)
                        def one(i):
                            barrier.wait(timeout=10)
                            path, expected = paths[i]
                            args = {"path":str(path)} if operation == "server_read_file" else {}
                            code, result, latency = call(repeat*1000+count*40+i, operation, args)
                            payload = result.get("structuredContent",{})
                            valid = (payload.get("content_b64") == expected if operation == "server_read_file"
                                     else payload.get("target") == "server:self")
                            if code != 200 or result.get("isError") or not valid:
                                raise RuntimeError(f"allowed payload failed: HTTP {code}")
                            return latency
                        before = sample(proc.pid, database)
                        watcher = threading.Thread(target=collect)
                        watcher.start()
                        try:
                            with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
                                futures = [pool.submit(one,i) for i in range(count)]
                                start = time.monotonic()
                                barrier.wait(timeout=10)
                                values = [f.result(timeout=25) for f in futures]
                                elapsed = time.monotonic()-start
                        finally:
                            stop.set()
                            watcher.join(timeout=5)
                        after = sample(proc.pid, database)
                        if watcher.is_alive() or sample_errors or not samples or before["processes"] < 2 or after["processes"] < 2:
                            raise RuntimeError("incomplete process-tree resource measurement")
                        row = {"operation":operation,"repeat":repeat,"concurrency":count,"success":len(values),
                               "payload_bytes":len(values)*65536 if operation == "server_read_file" else None,
                               "p50_ms":percentile(values,.5),"p95_ms":percentile(values,.95),
                               "p99_ms":percentile(values,.99),"wall_s":round(elapsed,4),
                               "calls_per_second":round(count/elapsed,2),
                               "service_cpu_s":round(after["cpu_seconds"]-before["cpu_seconds"],4),
                               "before":before,"after":after,
                               "peak_sample":{k:max(s[k] for s in [before,after,*samples])
                                              for k in ("pss_kib","threads","fds","processes","sqlite_fds")},
                               "resource_samples":len(samples)}
                        report["waves"].append(row)
                        print(json.dumps(row,sort_keys=True),flush=True)
                plane = ControlPlane(str(root))
                try:
                    rows = plane.conn.execute("SELECT capability,result,count(*) FROM ai_activity WHERE principal_name=? GROUP BY capability,result", (IDENTITY,)).fetchall()
                    report["audit_counts"] = [list(row) for row in rows]
                    actual = {(r[0],r[1]):r[2] for r in rows}
                    expected = {("get_server","ALLOW"): 83 if operation == "get_server" else 1,
                                ("server_read_file","DENY"): 1}
                    if operation == "server_read_file":
                        expected[("server_read_file","ALLOW")] = 82
                    if actual != expected:
                        raise RuntimeError("AI activity receipt count mismatch")
                    plane.set_ai_principal(IDENTITY,enabled=False)
                finally:
                    plane.close()
                code, _, _ = call(9999,"get_server",{})
                if code not in (401,403):
                    raise RuntimeError("disabled principal was not denied")
                report["disabled_principal_http_status"] = code
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                    raise RuntimeError("native listener shutdown timed out")
                if control.exists():
                    raise RuntimeError("native listener left its control socket")
    report["status"] = "PASS_LOCAL"
    print("NRA_MCP_PERFORMANCE=PASS_LOCAL report="+str(output),flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--operation", choices=("get_server", "server_read_file"), default="server_read_file")
    args = parser.parse_args()
    # Exclusive output preserves previous evidence and partial failed results.
    with args.output.open("x") as output:
        report = {"status": "FAILED"}
        try:
            run(args.output, args.operation, report)
        except Exception as exc:
            report["status"] = "FAILED"
            report["error_class"] = type(exc).__name__
            raise
        finally:
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
