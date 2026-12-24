#!/usr/bin/env python3
"""Isolated Linux TCP relay comparison, NOT full product or security acceptance.

Actual loopback TCP sockets, exact peer binding at the worker seam. Fixture
authorization only, no production config/listeners or DNS/SQLite policy.
Separate traffic driver process: CPU includes only relay service/its worker
(including initialization, idle hold and shutdown). Measure active-idle PSS,
thread counts and verified byte delivery. Use a release-built native worker.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import multiprocessing as mp
import os
from pathlib import Path
import resource
import socket
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

def pair():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        a = socket.create_connection(listener.getsockname(), timeout=10)
        b, _ = listener.accept()
        b.settimeout(10)
        return a, b

def proc_metrics(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    threads = int(next(s.split()[1] for s in status.splitlines() if s.startswith("Threads:")))
    smaps = Path(f"/proc/{pid}/smaps_rollup").read_text()
    pss = int(next(s.split()[1] for s in smaps.splitlines() if s.startswith("Pss:")))
    return threads, pss

def cpu():
    u, c = resource.getrusage(resource.RUSAGE_SELF), resource.getrusage(resource.RUSAGE_CHILDREN)
    return u.ru_utime + u.ru_stime + c.ru_utime + c.ru_stime

def relay(mode, executable, pairs, pipe, driver_pipe):
    driver_pipe.close()
    for client, a, b, origin in pairs:
        client.close()
        origin.close()
    start_cpu = cpu()
    start_wall = time.monotonic()
    worker = None
    tasks = []
    receipts = []
    lock = threading.Lock()
    count = len(pairs)
    authorized = threading.Event()
    auth_seen = set()
    def allow(index):
        with lock:
            auth_seen.add(index)
            if len(auth_seen) == count:
                authorized.set()
        return True
    def complete(receipt):
        with lock:
            receipts.append(receipt)
    try:
        if mode == "worker":
            from drlink_egress_worker import NativeWorker
            worker = NativeWorker(executable, max_sessions=count, policy_workers=min(4,count),
                                  completion_workers=min(2,count), setup_workers=min(8,count))
            for index, (_, a, b, _) in enumerate(pairs):
                def authorize(*args, i=index):
                    allow(i)
                    return args[-1]
                if not worker.broker.handoff(a,b,client_peer=a.getpeername(),
                    upstream_peer=b.getpeername(),revision=1,
                    authorize=authorize,complete=complete):
                    raise RuntimeError("worker admission failed")
        else:
            os.environ["DRLINK_EGRESS_RUNTIME"] = mode
            import frp_egress_runtime as RT
            def run(index,a,b):
                try:
                    outcome = RT.relay_bidirectional(a,b,authorize_fn=lambda:allow(index),
                                revalidate_interval=2,idle_timeout=10)
                    complete(outcome)
                finally:
                    a.close()
                    b.close()
            for index, (_, a, b, _) in enumerate(pairs):
                t=threading.Thread(target=run,args=(index,a,b),daemon=True)
                t.start()
                tasks.append(t)
        if not authorized.wait(5):
            raise RuntimeError("initial authority fixture not reached")
        # Same minimum setup/idle period for all three modes; legacy
        # checks the fixture callback on its first 2-second revalidation.
        time.sleep(max(0.0, 2.5 - (time.monotonic() - start_wall)))
        metrics=[proc_metrics(os.getpid())]
        if worker:
            metrics.append(proc_metrics(worker.process.pid))
        pipe.send(("ready", {"threads":sum(m[0] for m in metrics),
                             "pss_kib":sum(m[1] for m in metrics)}))
        if not pipe.poll(15) or pipe.recv() != "done":
            raise RuntimeError("driver did not finish")
        deadline=time.monotonic()+5
        while len(receipts)<count and time.monotonic()<deadline:
            time.sleep(0.01)
        if len(receipts)!=count:
            raise RuntimeError("missing terminal receipts")
        if worker:
            snapshot=worker.broker.runtime_snapshot()
            if snapshot["terminal_receipts"]!=count or snapshot["terminal_missing"]:
                raise RuntimeError("invalid worker receipt counts")
            if any(r is None or r["outcome"] not in (0,1) for r in receipts):
                raise RuntimeError("worker relay did not close normally")
            worker.close()
            worker=None
        else:
            for t in tasks:
                t.join(2)
            if any(t.is_alive() for t in tasks) or any(
                r not in (RT.EG.AUDIT_CLIENT_CLOSED, RT.EG.AUDIT_UPSTREAM_CLOSED) for r in receipts):
                raise RuntimeError("legacy relay did not close normally")
            snapshot=RT.relay_runtime_snapshot()
            key="rust_started" if mode=="rust" else "python_explicit_started"
            if snapshot[key]!=count or snapshot["rust_failed"]:
                raise RuntimeError("runtime selection mismatch")
        pipe.send(("done",{"relay_cpu_seconds":cpu()-start_cpu,"counters":snapshot}))
    except BaseException as exc:
        pipe.send(("error",repr(exc)))
    finally:
        if worker:
            worker.close()
        for _,a,b,_ in pairs:
            a.close(); b.close()
        pipe.close()

def transfer(client, origin, size):
    payload=b"x"*65536
    def receive():
        got=0
        while True:
            data=origin.recv(65536)
            if not data:break
            if data!=b"x"*len(data):raise AssertionError("payload corruption")
            got+=len(data)
        if got!=size:raise AssertionError((got,size))
        origin.sendall(b"receipt")
        origin.shutdown(socket.SHUT_WR)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(receive)
        left=size
        while left:
            n=min(left,len(payload))
            client.sendall(payload[:n]); left-=n
        client.shutdown(socket.SHUT_WR)
        got=bytearray()
        while True:
            data=client.recv(65536)
            if not data:break
            got.extend(data)
        future.result(timeout=10)
        if got!=b"receipt":raise AssertionError("missing origin receipt")
    return size

def trial(mode, executable, count, size):
    ctx=mp.get_context("fork")
    pairs=[(*pair(),*pair()) for _ in range(count)]
    # pair order: client, accepted relay side, outbound relay side, origin.
    driver, child=ctx.Pipe()
    proc=ctx.Process(target=relay,args=(mode,executable,pairs,child,driver))
    try:
        proc.start()
        child.close()
        for _,a,b,_ in pairs:a.close();b.close()
        if not driver.poll(10):raise RuntimeError("relay startup timeout")
        status, metrics=driver.recv()
        if status!="ready":raise RuntimeError(metrics)
        start=time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            futures=[pool.submit(transfer,c,o,size) for c,_,_,o in pairs]
            total=sum(f.result(timeout=15) for f in futures)
        elapsed=time.monotonic()-start
        driver.send("done")
        if not driver.poll(10):raise RuntimeError("terminal result timeout")
        status, result=driver.recv()
        if status!="done":raise RuntimeError(result)
        proc.join(5)
        if proc.exitcode!=0:raise RuntimeError("relay process did not exit cleanly")
        if mode == "worker" and result["counters"]["relay_upstream_bytes"] != total:
            raise RuntimeError("terminal byte accounting mismatch")
        return {"mode":mode,"connections":count,"bytes":total,
                "transfer_seconds":round(elapsed,5),
                "mib_per_second":round(total/2**20/elapsed,2),
                "relay_cpu_per_gib":round(result["relay_cpu_seconds"]/(total/2**30),4),
                **metrics,**result}
    finally:
        for sockets in pairs:
            for s in sockets:s.close()
        if proc.is_alive():
            proc.terminate();proc.join(5)
        driver.close();child.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker",required=True)
    parser.add_argument("--connections",type=int,default=8)
    parser.add_argument("--mib",type=int,default=4)
    parser.add_argument("--repeats",type=int,default=1)
    args=parser.parse_args()
    if not 1<=args.connections<=32 or not 1<=args.mib<=8 or not 1<=args.repeats<=3:
        parser.error("bounded fixture: 1..32 connections, 1..8 MiB per connection, 1..3 repeats")
    if not sys.platform.startswith("linux"):parser.error("Linux native host required")
    for repeat in range(args.repeats):
        for mode in ("rust","worker","python"):
            result=trial(mode,args.worker,args.connections,args.mib*2**20)
            result["repeat"]=repeat+1
            result["scope"]="isolated_connected_TCP_relay_fixture"
            print(json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    main()
