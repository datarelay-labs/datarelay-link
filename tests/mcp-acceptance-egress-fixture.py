#!/usr/bin/env python3
"""Internet Access traffic beside the MCP load of run-mcp-acceptance.py, on the same Control DB.

    gateway http|tcp ROOT ADDRESS   the product gateway of one kind and its local origin
    load ROOT ADDRESS               clients that transfer without a break until SIGTERM

Only an address that this host already has is used; nothing outside it is contacted. The
policy decision, the pinned connect, the peer check and the audit log are the product's own.
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import signal
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

PACE_SECONDS = 1.0
PAIRS = 10  # transfers of each kind in one pace


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MIXED = load("mcp_acceptance_mixed", ROOT / "tests/nra-mixed-egress-fixture.py")
HOST, DENIED, PAYLOAD, ACK = MIXED.HOST, MIXED.DENIED, MIXED.PAYLOAD, MIXED.ACK


def private_root(value):
    root = Path(value).resolve()
    if (os.geteuid() == 0 or not root.name.startswith("drlink-mcp-acceptance-")
            or root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077
            or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
        raise RuntimeError("requires the private nonroot fixture root")
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    return root


def client_hello():
    bench = load("mcp_acceptance_hello", ROOT / "tests/run-egress-benchmark-worker.py")
    return bench.build_client_hello(HOST)


class Origin(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 256


def origin_handler(expected, counts, lock):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(20)
            received = 0
            wanted = len(expected)
            good = True
            try:
                while received < wanted:
                    chunk = self.request.recv(min(65536, wanted - received))
                    if not chunk:
                        break
                    good = good and chunk == expected[received:received + len(chunk)]
                    received += len(chunk)
                if received != wanted or not good:
                    raise ValueError("payload mismatch")
                self.request.sendall(ACK)
                name = "acknowledged"
            except (OSError, ValueError):
                name = "invalid"
            with lock:
                counts[name] += 1
    return Handler


def policy(root, kind, port):
    """One allowed name for each gateway; the other name stays denied."""
    from drlink_control_plane import ControlPlane
    import product_fixtures  # noqa: E402,F401
    import drlink_v24 as v24
    plane = ControlPlane(str(root))
    try:
        with plane.batch():
            v24.set_network_object(plane, "load-src-" + kind, type="ip", value="127.0.0.1", oneshot=True)
            v24.set_network_object(plane, "load-dst-" + kind, type="fqdn", value=HOST, oneshot=True)
            v24.set_service_object(plane, "load-svc-" + kind, type="tcp", port=port, oneshot=True)
            v24.set_access_rule(plane, "internet", "load-allow-" + kind, mode="whitelist",
                                source="load-src-" + kind, destination="load-dst-" + kind,
                                service="load-svc-" + kind, enabled=True, oneshot=True)
        relay = None
        if kind == "tcp":
            relay = plane.set_fixed_tcp("load-relay", dest_host=HOST, dest_port=port,
                                        listen_port=6210, enabled=True)["entity"]["id"]
        plane.compile_runtime()
        return relay
    finally:
        plane.close()


def gateway(kind, root, address):
    root, address = private_root(root), MIXED.local_address(address)
    counts, lock = {"acknowledged": 0, "invalid": 0}, threading.Lock()
    expected = client_hello() + PAYLOAD if kind == "http" else PAYLOAD
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with contextlib.ExitStack() as stack:
        origin = Origin((address, 0), origin_handler(expected, counts, lock))
        stack.callback(origin.server_close)
        threading.Thread(target=origin.serve_forever, kwargs={"poll_interval": .1}, daemon=True).start()
        stack.callback(origin.shutdown)
        port = origin.server_address[1]
        relay = policy(root, kind, port)
        cfg = root / ("egress-%s.json" % kind)
        cfg.write_text(json.dumps({"control_plane_root": str(root),
                                   "egress_conn_log_file": "/egress-%s-audit.jsonl" % kind}))

        def resolve(host):
            if host not in (HOST, DENIED):
                raise OSError("outside the local fixture")
            return [address]

        if kind == "http":
            gwmod = load("mcp_acceptance_gateway", ROOT / "server/frp-egress-gateway.py")
            cache = gwmod.PolicyCache(cfg)
            stack.callback(cache._cp._close_cached_plane)
            worker = gwmod._open_native_worker(
                ROOT / "lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker", 64)
            stack.callback(worker.close)
            state = gwmod.GatewayState(cache, resolve_fn=resolve, max_concurrent=64, per_source_limit=64,
                                       native_broker=worker.broker, native_http_io=worker.http_io(),
                                       native_connect_io=worker.connect_io())
            server = gwmod.ThreadedTCPServer(("127.0.0.1", 0), state)
            server.enable_native_accept(worker)
        else:
            tcp = load("mcp_acceptance_tcp", ROOT / "server/drlink-tcp-egress.py")
            import frp_egress_runtime as runtime
            cache = runtime.PolicyCache(cfg)
            stack.callback(cache._cp._close_cached_plane)
            state = tcp.TcpEgressState(cache, resolve_fn=resolve, max_concurrent=64, per_source_limit=64)
            server = tcp.RelayServer(("127.0.0.1", 0), state, relay)
        stack.callback(server.server_close)
        server.timeout = .1
        MIXED.write_json(root / ("egress-%s-ready.json" % kind),
                         {"port": server.server_address[1], "origin_port": port, "pid": os.getpid()})
        while not stop.is_set():
            if kind == "http" and not worker.healthy():
                raise RuntimeError("the native Egress worker ended")
            server.handle_request()
        state.shutting_down = True
        MIXED.write_json(root / ("egress-%s-origin.json" % kind), counts)


def http_transfer(ports, hello, denied=False):
    host = DENIED if denied else HOST
    with socket.create_connection(("127.0.0.1", ports["port"]), timeout=20) as sock:
        sock.settimeout(20)
        target = "%s:%d" % (host, ports["origin_port"])
        sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
        header = bytearray()
        while not header.endswith(b"\r\n\r\n") and len(header) < 8192:
            part = sock.recv(1)
            if not part:
                break
            header.extend(part)
        if denied:
            return header.startswith(b"HTTP/1.1 403 ")
        if not header.startswith(b"HTTP/1.1 200 "):
            raise OSError("CONNECT refused")
        sock.sendall(hello + PAYLOAD)
        return acknowledged(sock)


def tcp_transfer(ports):
    with socket.create_connection(("127.0.0.1", ports["port"]), timeout=20) as sock:
        sock.settimeout(20)
        sock.sendall(PAYLOAD)
        return acknowledged(sock)


def acknowledged(sock):
    receipt = bytearray()
    while len(receipt) < len(ACK):
        part = sock.recv(len(ACK) - len(receipt))
        if not part:
            break
        receipt.extend(part)
    return bytes(receipt) == ACK


def client_load(root, _address):
    root = private_root(root)
    ports = {kind: json.loads((root / ("egress-%s-ready.json" % kind)).read_text())
             for kind in ("http", "tcp")}
    hello = client_hello()
    stop, lock = threading.Event(), threading.Lock()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    rows = []

    def client(kind, index):
        turn = 0
        while not stop.is_set():
            began = time.monotonic()
            # One client asks for the name without a rule, all the time.
            denied = kind == "http" and index == 0
            try:
                good = http_transfer(ports["http"], hello, denied) if kind == "http" else tcp_transfer(ports["tcp"])
                error = None if good else "NOT_DENIED" if denied else "no_receipt"
            except (OSError, ValueError) as exc:
                error = type(exc).__name__
            took = (time.monotonic() - began) * 1000
            with lock:
                rows.append((round(began, 4), "http-denied" if denied else kind, round(took, 1), error))
            turn += 1
            stop.wait(max(0.0, PACE_SECONDS - (time.monotonic() - began)))

    threads = [threading.Thread(target=client, args=(kind, i))
               for kind in ("http", "tcp") for i in range(PAIRS + (kind == "http"))]
    for thread in threads:
        thread.start()
    MIXED.write_json(root / "egress-load-ready.json", {"clients": len(threads)})
    for thread in threads:
        thread.join()
    MIXED.write_json(root / "egress-load.json", rows)


if __name__ == "__main__":
    if sys.argv[1] == "gateway":
        gateway(*sys.argv[2:])
    else:
        client_load(*sys.argv[2:])
