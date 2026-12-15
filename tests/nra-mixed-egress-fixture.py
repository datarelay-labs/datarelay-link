#!/usr/bin/env python3
"""Disposable native Egress fixture sharing the actual MCP/Allocator DB.

Only an already configured, globally scoped IPv4 address with a kernel
local route is accepted. No network configuration change or external dial.
The ephemeral synthetic origin rejects non-local peers, and the gateway
listens on loopback. DNS is a two-name local fixture; real policy, native
numeric connect, kernel peer verification and worker handoff are retained.
"""
import contextlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

HOST = "nra-mixed-allowed.test"
DENIED = "nra-mixed-denied.test"
PAYLOAD = b"0123456789abcdef" * 8192
ACK = b"NRA_MIXED_ORIGIN_COMPLETE"
TRANSFERS = 20


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def local_address(value):
    addr = ipaddress.IPv4Address(value)
    if not addr.is_global:
        raise ValueError("mixed origin requires a globally scoped local IPv4")
    route = json.loads(subprocess.check_output(
        ["ip", "-j", "route", "get", str(addr)], text=True, timeout=3))
    if (len(route) != 1 or route[0].get("type") != "local"
            or route[0].get("dev") != "lo" or route[0].get("prefsrc") != str(addr)):
        raise ValueError("mixed origin must use the existing local kernel route")
    return str(addr)


def write_json(path, value):
    pending = path.with_suffix(".tmp")
    pending.write_text(json.dumps(value, sort_keys=True))
    pending.chmod(0o600)
    pending.replace(path)


def main(root, address):
    root = Path(root).resolve()
    if (os.geteuid() == 0 or not root.name.startswith("drlink-nra-mcp-")
            or root.stat().st_uid != os.geteuid()
            or root.stat().st_mode & 0o077
            or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
        raise RuntimeError("requires private nonroot MCP fixture root")
    address = local_address(address)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    gwmod = load("nra_mixed_gateway", ROOT / "server/frp-egress-gateway.py")
    bench = load("nra_mixed_hello", ROOT / "tests/run-egress-benchmark-worker.py")
    expected = bench.build_client_hello(HOST) + PAYLOAD
    counts = {"accepted": 0, "acknowledged": 0, "invalid": 0, "nonlocal": 0}
    lock = threading.Lock()

    class Origin(socketserver.ThreadingTCPServer):
        daemon_threads = True
        request_queue_size = 32

        def verify_request(self, request, client_address):
            with lock:
                if client_address[0] != address:
                    counts["nonlocal"] += 1
                    return False
                counts["accepted"] += 1
                return counts["accepted"] <= TRANSFERS

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            received = bytearray()
            try:
                while len(received) < len(expected):
                    chunk = self.request.recv(min(65536, len(expected)-len(received)))
                    if not chunk:
                        break
                    received.extend(chunk)
                if received != expected:
                    raise ValueError("synthetic payload mismatch")
                self.request.sendall(ACK)
                with lock:
                    counts["acknowledged"] += 1
            except (OSError, ValueError):
                with lock:
                    counts["invalid"] += 1

    with contextlib.ExitStack() as stack:
        origin = Origin((address, 0), Handler)
        stack.callback(origin.server_close)
        origin_thread = threading.Thread(target=origin.serve_forever,
                                         kwargs={"poll_interval": .1}, daemon=True)
        origin_thread.start()
        def close_origin():
            origin.shutdown()
            origin_thread.join(3)
        stack.callback(close_origin)
        port = origin.server_address[1]
        cfg = root / "egress-fixture.json"
        cfg.write_text(json.dumps({"control_plane_root":str(root),
                                   "egress_conn_log_file":"/egress-mixed-audit.jsonl"}))
        plane = ControlPlane(str(root))
        try:
            with plane.batch():
                v24.set_network_object(plane,"mixed-src",type="ip",value="127.0.0.1",oneshot=True)
                v24.set_network_object(plane,"mixed-destination",type="fqdn",value=HOST,oneshot=True)
                v24.set_service_object(plane,"mixed-service",type="tcp",port=port,oneshot=True)
                v24.set_access_rule(plane,"internet","mixed-allow",mode="whitelist",
                    source="mixed-src",destination="mixed-destination",
                    service="mixed-service",enabled=True,oneshot=True)
            plane.compile_runtime()
            main_db = Path(plane.db_file).resolve()
            identity = [main_db.stat().st_dev, main_db.stat().st_ino]
        finally:
            plane.close()

        def resolve(host):
            if host not in (HOST,DENIED):
                raise OSError("outside local mixed fixture")
            return [address]

        cache = gwmod.PolicyCache(cfg)
        stack.callback(cache._cp._close_cached_plane)
        cached, error, _, _ = cache.snapshot()
        if error or cached is None:
            raise RuntimeError("mixed Egress policy not healthy: " + str(error))
        actual = Path(next(row[2] for row in cached.conn.execute("PRAGMA database_list")
                           if row[1] == "main")).resolve()
        if actual != main_db or [actual.stat().st_dev,actual.stat().st_ino] != identity:
            raise RuntimeError("mixed Egress DB identity mismatch")
        worker = gwmod._open_native_worker(
            ROOT/"lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker", 32)
        stack.callback(worker.close)
        gw = gwmod.GatewayState(cache,resolve_fn=resolve,max_concurrent=32,
            per_source_limit=32,native_broker=worker.broker,
            native_http_io=worker.http_io(),native_connect_io=worker.connect_io())
        server = gwmod.ThreadedTCPServer(("127.0.0.1",0),gw)
        stack.callback(server.server_close)
        server.enable_native_accept(worker)
        server.timeout = .1
        stop = threading.Event()
        signal.signal(signal.SIGTERM,lambda *_:stop.set())
        write_json(root/"mixed-egress-ready.json",{"proxy_port":server.server_address[1],
                   "origin_port":port,"db_identity":identity,"db_main":str(actual),
                   "origin_route":"kernel local", "origin_peer_guard":True,
                   "native_worker":True})
        while not stop.is_set():
            if not worker.healthy():
                raise RuntimeError("mixed native worker exited")
            server.handle_request()
            with lock:
                origin_counts = dict(counts)
            if origin_counts["acknowledged"] == TRANSFERS:
                metrics = worker.broker.runtime_snapshot()
                if metrics["active_sessions"] == 0:
                    write_json(root/"mixed-egress-receipt.json",{"origin":origin_counts,
                               "native":metrics,"db_identity":identity})
        gw.shutting_down = True


if __name__ == "__main__":
    main(*sys.argv[1:])
