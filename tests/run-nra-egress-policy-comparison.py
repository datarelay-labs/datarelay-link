#!/usr/bin/env python3
"""Compare real SQLite-policy CONNECT on the same host, FFI vs Worker.

Synthetic origin and client driver run outside the measured gateway tree.
Only a kernel-local IPv4 route is allowed; real socket peer checks remain.
No installed configuration, external traffic or production mutations.
Endpoint resource samples are not peaks or installed acceptance evidence.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tests" / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load("policy_fixture", "nra-mixed-egress-fixture.py")
driver = load("policy_driver", "run-nra-mcp-performance.py")


def gateway(root, address, port, mode, count):
    root = Path(root).resolve()
    if (os.geteuid() == 0 or not root.name.startswith("drlink-nra-policy-")
            or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077
            or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
        raise RuntimeError("private nonroot fixture required")
    address = fixture.local_address(address)
    if mode not in ("rust", "worker") or not 1 <= count <= 31:
        raise ValueError("invalid comparison bounds")
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    os.environ["DRLINK_EGRESS_RUNTIME"] = "rust"
    gwmod = fixture.load("policy_gateway", ROOT / "server/frp-egress-gateway.py")
    from drlink_control_plane import ControlPlane
    import drlink_v24 as v24
    cfg = root / "egress-fixture.json"
    cfg.write_text(json.dumps({"control_plane_root":str(root),
                               "egress_conn_log_file":"/egress-mixed-audit.jsonl"}))
    plane = ControlPlane(str(root))
    try:
        with plane.batch():
            v24.set_network_object(plane,"src",type="ip",value="127.0.0.1",oneshot=True)
            v24.set_network_object(plane,"dst",type="fqdn",value=fixture.HOST,oneshot=True)
            v24.set_service_object(plane,"connect",type="tcp",port=port,oneshot=True)
            v24.set_access_rule(plane,"internet","allow",mode="whitelist",
                source="src",destination="dst",service="connect",enabled=True,oneshot=True)
        plane.compile_runtime()
        database = str(Path(plane.db_file).resolve())
    finally:
        plane.close()

    def resolve(host):
        if host not in (fixture.HOST,fixture.DENIED):
            raise OSError("outside fixture")
        return [address]

    with contextlib.ExitStack() as stack:
        cache = gwmod.PolicyCache(cfg)
        stack.callback(cache._cp._close_cached_plane)
        cached,error,_,_ = cache.snapshot()
        if error or cached is None:
            raise RuntimeError("policy unavailable")
        actual = str(Path(next(row[2] for row in cached.conn.execute("PRAGMA database_list")
                              if row[1]=="main")).resolve())
        if actual != database:
            raise RuntimeError("policy DB mismatch")
        worker = None
        opts = {}
        if mode == "worker":
            worker = gwmod._open_native_worker(
                ROOT/"lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker",32)
            stack.callback(worker.close)
            opts = dict(native_broker=worker.broker,native_http_io=worker.http_io(),
                        native_connect_io=worker.connect_io())
        gw = gwmod.GatewayState(cache,resolve_fn=resolve,max_concurrent=32,
                               per_source_limit=32,**opts)
        server = gwmod.ThreadedTCPServer(("127.0.0.1",0),gw)
        stack.callback(server.server_close)
        if worker:
            server.enable_native_accept(worker)
        server.timeout = .05
        stop = threading.Event()
        signal.signal(signal.SIGTERM,lambda *_:stop.set())
        fixture.write_json(root/"ready.json",{"proxy_port":server.server_address[1],
                           "origin_port":port,"database":database,"mode":mode})
        audit = root/"egress-mixed-audit.jsonl"
        while not stop.is_set():
            if worker and not worker.healthy():
                raise RuntimeError("worker exited")
            server.handle_request()
            with gw._lock:
                idle = gw._active == 0
            if not idle or not audit.exists() or (root/"receipt.json").exists():
                continue
            try:
                rows = [json.loads(line) for line in audit.read_text().splitlines()]
            except json.JSONDecodeError:
                continue
            if len(rows) < 2*count+1:
                continue
            counters = worker.broker.runtime_snapshot() if worker else gwmod.RT.relay_runtime_snapshot()
            fixture.write_json(root/"receipt.json",{"mode":mode,"counters":counters,
                "audit":rows})
        gw.shutting_down = True


def trial(address,mode,count,mib):
    address = fixture.local_address(address)
    hello = fixture.load("policy_hello",ROOT/"tests/run-egress-benchmark-worker.py").build_client_hello(fixture.HOST)
    payload = hello + b"0123456789abcdef" * (mib*1024*1024//16)
    material = (fixture.HOST,fixture.DENIED,payload,fixture.ACK)
    counts = dict(accepted=0,acknowledged=0,invalid=0,nonlocal_peers=0)
    lock = threading.Lock()

    class Origin(socketserver.ThreadingTCPServer):
        daemon_threads = True
        request_queue_size = 32
        def verify_request(self, request, peer):
            with lock:
                if peer[0] != address:
                    counts["nonlocal_peers"] += 1
                    return False
                counts["accepted"] += 1
                return counts["accepted"] <= count

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(15)
            cursor = 0
            try:
                while cursor < len(payload):
                    chunk = self.request.recv(min(65536,len(payload)-cursor))
                    if not chunk or chunk != payload[cursor:cursor+len(chunk)]:
                        raise ValueError("payload mismatch")
                    cursor += len(chunk)
                self.request.sendall(fixture.ACK)
                with lock:
                    counts["acknowledged"] += 1
            except (OSError,ValueError):
                with lock:
                    counts["invalid"] += 1

    with tempfile.TemporaryDirectory(prefix="drlink-nra-policy-") as tmp, Origin((address,0),Handler) as origin:
        root = Path(tmp)
        env = {k:v for k,v in os.environ.items() if not k.startswith(("DRLINK_","FRP_"))}
        env.update(DRLINK_TEST_ROOT=str(root),PYTHONDONTWRITEBYTECODE="1")
        t = threading.Thread(target=origin.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        t.start()
        try:
            with (root/"gateway.log").open("wb") as log:
                proc = subprocess.Popen([sys.executable,"-B",__file__,"--gateway",str(root),address,
                    str(origin.server_address[1]),mode,str(count)],cwd=ROOT,env=env,
                    stdin=subprocess.DEVNULL,stdout=log,stderr=log)
                try:
                    deadline=time.monotonic()+15
                    while not (root/"ready.json").exists():
                        if proc.poll() is not None or time.monotonic()>deadline:
                            raise RuntimeError("gateway startup failed")
                        time.sleep(.05)
                    ready=json.loads((root/"ready.json").read_text())
                    before=driver.sample(proc.pid,ready["database"])
                    barrier=threading.Barrier(count+2)
                    def request(index):
                        barrier.wait(timeout=5)
                        return driver.mixed_connect(ready,material,denied=index==count)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=count+1) as pool:
                        futures=[pool.submit(request,i) for i in range(count+1)]
                        started=time.monotonic()
                        barrier.wait(timeout=5)
                        results=[f.result(timeout=25) for f in futures]
                    elapsed=time.monotonic()-started
                    deadline=time.monotonic()+8
                    receipt_path=root/"receipt.json"
                    while not receipt_path.exists() and time.monotonic()<deadline:
                        time.sleep(.05)
                    receipt=json.loads(receipt_path.read_text())
                    after=driver.sample(proc.pid,ready["database"])
                    with lock:
                        observed=dict(counts)
                    rows=receipt["audit"]
                    counters=receipt["counters"]
                    accepted=[r for r in rows if r.get("decision")=="ALLOW"]
                    denied=[r for r in rows if r.get("decision")=="DENY"]
                    connected=[r for r in accepted if r.get("outcome")=="CONNECTED"]
                    terminal=[r for r in accepted if r.get("outcome") in ("CLIENT_CLOSED","UPSTREAM_CLOSED")]
                    ids={r.get("connection_id") for r in connected}
                    valid=(observed==dict(accepted=count,acknowledged=count,invalid=0,nonlocal_peers=0)
                        and sum(bool(r.get("ack")) for r in results)==count
                        and sum(bool(r.get("denied")) for r in results)==1
                        and len(rows)==2*count+1 and len(ids)==count and None not in ids
                        and len(connected)==len(terminal)==count
                        and {r.get("connection_id") for r in terminal}==ids
                        and all(r.get("hostname")==fixture.HOST for r in accepted)
                        and len(denied)==1 and denied[0].get("connection_id") not in ids
                        and bool(denied[0].get("connection_id"))
                        and denied[0].get("outcome")=="POLICY_DENY"
                        and denied[0].get("hostname")==fixture.DENIED)
                    if mode=="worker":
                        valid=valid and counters["handoff_admitted"]==counters["terminal_receipts"]==count and counters["terminal_missing"]==0
                    else:
                        valid=valid and counters["rust_started"]==counters["rust_finished"]==count and counters["rust_failed"]==0
                    if not valid:
                        raise RuntimeError("receipt mismatch: "+json.dumps({"origin":observed,"counters":counters,"results":results,"audit_count":len(rows)}))
                    cpu=after["cpu_seconds"]-before["cpu_seconds"]
                    return {"mode":mode,"connections":count,"mib":mib,"status":"PASS_LOCAL",
                        "mib_per_second":count*mib/elapsed,"gateway_cpu_s":cpu,
                        "gateway_cpu_per_gib":cpu/(count*mib/1024),
                        "latency_p95_ms":driver.percentile([r["latency_ms"] for r in results if r.get("ack")],.95),
                        "before":before,"after":after,"origin":observed,"audit_ids":len(ids)+1,"audit_rows":len(rows),
                        "denials":1,"counters":counters}
                except Exception:
                    log.flush()
                    print((root/"gateway.log").read_text(errors="replace")[-2000:],file=sys.stderr)
                    raise
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                    if proc.returncode!=0:
                        raise RuntimeError("gateway shutdown: "+str(proc.returncode))
        finally:
            origin.shutdown()
            t.join(2)


if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--gateway":
        root,address,port,mode,count=sys.argv[2:]
        gateway(root,address,int(port),mode,int(count))
    else:
        parser=argparse.ArgumentParser()
        parser.add_argument("--local-ip",required=True)
        parser.add_argument("--connections",type=int,default=20,choices=range(1,32))
        parser.add_argument("--mib",type=int,default=8,choices=range(1,17))
        parser.add_argument("--repeats",type=int,default=3,choices=range(1,5))
        parser.add_argument("--output",required=True,type=Path)
        args=parser.parse_args()
        if os.geteuid()==0:
            parser.error("nonroot required")
        head=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
        if subprocess.check_output(["git","status","--porcelain"],cwd=ROOT):
            parser.error("clean source required")
        with args.output.open("x",buffering=1) as out:
            for repeat in range(args.repeats):
                for mode in (("rust","worker") if repeat%2==0 else ("worker","rust")):
                    result=trial(args.local_ip,mode,args.connections,args.mib)
                    result.update(head=head,repeat=repeat+1,harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
                    out.write(json.dumps(result,sort_keys=True)+"\n")
                    print(mode,repeat+1,round(result["mib_per_second"],2),round(result["gateway_cpu_per_gib"],3),flush=True)
