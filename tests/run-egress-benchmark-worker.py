#!/usr/bin/env python3
"""Worker for tests/run-egress-benchmark.py — local CONNECT latency under load."""
from __future__ import annotations

import importlib.util
import json
import os
import resource
import socket
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

spec_eg = importlib.util.spec_from_file_location(
    "frp_egress_control", ROOT / "lib" / "frp_egress_control.py"
)
EG = importlib.util.module_from_spec(spec_eg)
spec_eg.loader.exec_module(EG)
import egress_state  # noqa: E402

egress_state.attach(EG)


def benchmark_passes(
    failure_rate: float,
    latencies_ms: list[float],
    audit_drop_count: int,
    audit_parse_errors: int,
    negative_ok: bool,
    churn: int,
    churn_ok: int,
    churn_fail: int,
) -> bool:
    churn_total = churn_ok + churn_fail
    churn_okay = churn == 0 or (
        churn_total > 0 and churn_ok > 0 and (churn_fail / float(churn_total)) < 0.05
    )
    return (
        failure_rate < 0.05
        and bool(latencies_ms)
        and audit_drop_count == 0
        and audit_parse_errors == 0
        and negative_ok
        and churn_okay
    )


def build_client_hello(sni: str) -> bytes:
    host = sni.encode("ascii")
    name_entry = b"\x00" + len(host).to_bytes(2, "big") + host
    sni_list = len(name_entry).to_bytes(2, "big") + name_entry
    sni_ext = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list
    body = bytearray()
    body += b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    body += len(sni_ext).to_bytes(2, "big") + sni_ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(body)
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


# This is a disposable local application-layer receipt, not a TLS response.
# A CONNECT benchmark only passes after the origin itself has read every byte.
TRANSFER_ACK = b"LPERF_ORIGIN_COMPLETE_v1"

class Origin:
    def __init__(self, expected_tls_bytes: int):
        self.expected_tls_bytes = expected_tls_bytes
        self.acknowledged_transfers = 0
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(256)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._bytes_lock = threading.Lock()
        self.bytes = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        """Acknowledge CONNECT only after exact upstream byte receipt."""
        try:
            conn.settimeout(10)
            header_buf = bytearray()
            http_remaining = None
            tls_received = 0
            is_tls = None
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                with self._bytes_lock:
                    self.bytes += len(data)
                if is_tls is None:
                    # First byte is sufficient, even when TCP fragments a record.
                    is_tls = data[:1] == b"\x16"
                if is_tls:
                    tls_received += len(data)
                    if tls_received == self.expected_tls_bytes:
                        conn.sendall(TRANSFER_ACK)
                        with self._bytes_lock:
                            self.acknowledged_transfers += 1
                        break
                    if tls_received > self.expected_tls_bytes:
                        break
                    continue
                if http_remaining is not None:
                    http_remaining -= len(data)
                else:
                    if len(header_buf) + len(data) > 65536:
                        break  # Header cap; never buffer unbounded request bodies.
                    header_buf.extend(data)
                    if b"\r\n\r\n" not in header_buf:
                        continue
                    header, initial = bytes(header_buf).split(b"\r\n\r\n", 1)
                    length = 0
                    for field in header.split(b"\r\n")[1:]:
                        if field.lower().startswith(b"content-length:"):
                            length = int(field.split(b":", 1)[1].strip())
                    http_remaining = length - len(initial)
                    header_buf.clear()
                if http_remaining is not None and http_remaining <= 0:
                    body = b"hello-egress"
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                        % len(body) + body
                    )
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return ordered[f]
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def main() -> int:
    concurrency = int(os.environ.get("DRLINK_EGRESS_BENCH_CONCURRENCY", "100"))
    hold_ms = int(os.environ.get("DRLINK_EGRESS_BENCH_HOLD_MS", "100"))
    churn = int(os.environ.get("DRLINK_EGRESS_BENCH_CHURN", "0"))
    transfer_kib = int(os.environ.get("DRLINK_EGRESS_BENCH_TRANSFER_KIB", "0"))
    protocol = os.environ.get("DRLINK_EGRESS_BENCH_PROTOCOL", "connect")
    negative_during_load = os.environ.get("DRLINK_EGRESS_BENCH_NEGATIVE") == "1"
    if protocol not in ("connect", "http"):
        raise SystemExit("INVALID_EGRESS_BENCH_PROTOCOL")

    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    libdir = root / "usr/local/lib/drlink"
    libdir.mkdir(parents=True)
    for name in ("frp_egress_control.py", "frp_public_suffix.py", "frp_bounded_server.py", "frp_policy_fingerprint.py"):
        (libdir / name).write_text((ROOT / "lib" / name).read_text(encoding="utf-8"), encoding="utf-8")
    data_dst = libdir / "data"
    data_dst.mkdir(parents=True)
    (data_dst / "public_suffix_list.dat").write_bytes(
        (ROOT / "lib" / "data" / "public_suffix_list.dat").read_bytes()
    )
    state_path = root / "var/lib/drlink/egress-control.json"
    state_path.parent.mkdir(parents=True)
    EG.save_egress_state(EG.empty_egress_state(), path=state_path)

    def mut(state):
        pid, _ = EG.create_profile(state, "bench", enabled=False)
        EG.add_source(state, pid, "127.0.0.1/32")
        EG.add_destination(state, pid, "allowed.test", 443, protocol="https")
        EG.add_destination(state, pid, "allowed.test", 80, protocol="http")
        EG.set_profile_enabled(state, pid, True)
        return pid

    EG.mutate_egress_state(mut, path=state_path)
    cfg = {
        "egress_control_file": "/var/lib/drlink/egress-control.json",
        "egress_conn_log_file": "/var/log/drlink/egress/connections.jsonl",
        "egress_listen_addr": "127.0.0.1",
        "egress_listen_port": 0,
    }
    cfg_path = root / "etc/drlink/config.json"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    (root / "var/log/drlink/egress").mkdir(parents=True, exist_ok=True)

    # Both a gateway profile and a compiled Internet Access rule are required.
    from drlink_control_plane import ControlPlane
    import drlink_v24 as v24

    plane = ControlPlane(str(root))
    try:
        v24.set_network_object(plane, "proxy-src", type="ip", value="127.0.0.1", oneshot=True)
        v24.set_network_object(plane, "allowed-host", type="fqdn", value="allowed.test", oneshot=True)
        v24.set_service_object(plane, "https", type="tcp", port=443, oneshot=True)
        v24.set_service_object(plane, "http", type="tcp", port=80, oneshot=True)
        v24.set_access_rule(
            plane, "internet", "allow-https", mode="whitelist", source="proxy-src",
            destination="allowed-host", service="https", enabled=True, oneshot=True,
        )
        v24.set_access_rule(
            plane, "internet", "allow-http", mode="whitelist", source="proxy-src",
            destination="allowed-host", service="http", enabled=True, oneshot=True,
        )
        plane.compile_runtime()
    finally:
        plane.close()

    hello = build_client_hello("allowed.test")
    if os.environ.get("DRLINK_EGRESS_BENCH_INVALID_TLS_PREFACE") == "1":
        hello = b"NOT_A_TLS_CLIENTHELLO"
    origin = Origin(expected_tls_bytes=len(hello) + transfer_kib * 1024)
    gw_path = ROOT / "server" / "frp-egress-gateway.py"
    spec = importlib.util.spec_from_file_location("frp_egress_gateway_bench", gw_path)
    GW = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(GW)

    def resolve2(hostname: str):
        if hostname == "allowed.test":
            return ["1.2.3.4"]
        raise OSError("nxdomain")

    forbidden_origin_attempts = []
    def connect(ip: str, port: int, hostname: str, timeout: float):
        if hostname != "allowed.test":
            forbidden_origin_attempts.append(hostname)
            raise OSError("Unauthorized upstream connect attempted")
        return socket.create_connection(("127.0.0.1", origin.port), timeout=timeout)

    cache = GW.PolicyCache(cfg_path)
    gw_state = GW.GatewayState(
        cache,
        resolve_fn=resolve2,
        connect_fn=connect,
        max_concurrent=max(concurrency, 256),
        per_source_limit=max(concurrency, 256),
        dns_pending_limit=128,
    )
    server = GW.ThreadedTCPServer(("127.0.0.1", 0), gw_state)
    proxy_port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    time.sleep(0.1)

    latencies_ms: list[float] = []
    setup_latencies_ms: list[float] = []
    failures = 0
    denied_correctly = False
    lock = threading.Lock()
    def fd_count() -> int:
        try:
            return len(os.listdir("/proc/self/fd"))
        except OSError:
            return 0

    fd_before = fd_count()
    fd_peak = fd_before
    surge = threading.Barrier(concurrency + 1) if negative_during_load else None

    def one_denied():
        nonlocal denied_correctly
        try:
            if surge:
                surge.wait(timeout=10)
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as sock:
                sock.settimeout(10)
                if protocol == "http":
                    sock.sendall(b"GET http://denied.test/x HTTP/1.1\r\nHost: denied.test\r\n\r\n")
                else:
                    sock.sendall(b"CONNECT denied.test:443 HTTP/1.1\r\nHost: denied.test:443\r\n\r\n")
                response = sock.recv(4096)
                denied_correctly = response.startswith(b"HTTP/1.1 403")
        except (OSError, threading.BrokenBarrierError):
            denied_correctly = False

    def one_connect(_i: int) -> None:
        nonlocal failures, fd_peak
        t0 = time.perf_counter()
        try:
            if surge:
                surge.wait(timeout=10)
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=10) as sock:
                sock.settimeout(10)
                observed_fds = fd_count()
                with lock:
                    fd_peak = max(fd_peak, observed_fds)
                if protocol == "http":
                    body_length = transfer_kib * 1024
                    method = b"POST" if body_length else b"GET"
                    sock.sendall(
                        method + b" http://allowed.test/path HTTP/1.1\r\nHost: allowed.test\r\n"
                        + (b"Content-Length: %d\r\n" % body_length if body_length else b"")
                        + b"Connection: close\r\n\r\n"
                    )
                    if body_length:
                        data = b"x" * 16384
                        while body_length:
                            count = min(body_length, len(data))
                            sock.sendall(data[:count])
                            body_length -= count
                    first = sock.recv(4096)
                    accepted = first.startswith(b"HTTP/1.1 200") and b"hello-egress" in first
                else:
                    sock.sendall(
                        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n"
                    )
                    first = sock.recv(4096)
                    accepted = first.startswith(b"HTTP/1.1 200")
                    if accepted:
                        setup_ms = (time.perf_counter() - t0) * 1000.0
                        with lock:
                            setup_latencies_ms.append(setup_ms)
                        sock.sendall(hello)  # SNI is checked after CONNECT 200.
                        remaining = transfer_kib * 1024
                        data = b"x" * 16384
                        while remaining:
                            count = min(remaining, len(data))
                            sock.sendall(data[:count])
                            remaining -= count
                        if hold_ms:
                            time.sleep(hold_ms / 1000.0)
                        receipt = bytearray()
                        while len(receipt) < len(TRANSFER_ACK):
                            part = sock.recv(len(TRANSFER_ACK) - len(receipt))
                            if not part:
                                break
                            receipt.extend(part)
                        accepted = bytes(receipt) == TRANSFER_ACK
                if not accepted:
                    with lock:
                        failures += 1
                    return
                elapsed = (time.perf_counter() - t0) * 1000.0
                with lock:
                    latencies_ms.append(elapsed)
        except Exception:
            with lock:
                failures += 1

    cpu_start = resource.getrusage(resource.RUSAGE_SELF)
    t_wall0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency + int(negative_during_load)) as pool:
        futs = [pool.submit(one_connect, i) for i in range(concurrency)]
        if negative_during_load:
            futs.append(pool.submit(one_denied))
        for fut in as_completed(futs):
            fut.result()
    wall = time.perf_counter() - t_wall0
    fd_after = fd_count()
    cpu_end = resource.getrusage(resource.RUSAGE_SELF)
    user_cpu = cpu_end.ru_utime - cpu_start.ru_utime
    sys_cpu = cpu_end.ru_stime - cpu_start.ru_stime

    # Optional bounded connection churn. Finish every spawned request before
    # collecting the audit ledger; never report partial thread counters.
    churn_ok = 0
    churn_fail = 0
    if churn > 0:
        deadline = time.monotonic() + 2.0
        interval = 1.0 / float(churn)
        next_t = time.monotonic()
        spawned = []

        def churn_one():
            nonlocal churn_ok, churn_fail
            ok = False
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
                    sock.settimeout(5)
                    if protocol == "http":
                        sock.sendall(
                            b"GET http://allowed.test/churn HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n"
                        )
                    else:
                        sock.sendall(
                            b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n"
                        )
                    response = sock.recv(4096)
                    ok = response.startswith(b"HTTP/1.1 200")
                    if ok and protocol == "connect":
                        sock.sendall(hello)
                        time.sleep(0.02)
            except OSError:
                pass
            with lock:
                if ok:
                    churn_ok += 1
                else:
                    churn_fail += 1

        while time.monotonic() < deadline:
            thread = threading.Thread(target=churn_one, daemon=True)
            thread.start()
            spawned.append(thread)
            next_t += interval
            delay = next_t - time.monotonic()
            if delay > 0:
                time.sleep(delay)
        for thread in spawned:
            thread.join(timeout=6)


    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    total = len(latencies_ms) + failures
    failure_rate = (failures / total) if total else 1.0
    throughput = (origin.bytes / (1024.0 * 1024.0)) / wall if wall > 0 else 0.0

    print("MAX_STABLE_CONCURRENT=%d" % concurrency)
    print("THROUGHPUT_MBPS=%.3f" % (throughput * 8.0))
    print("CPU_PERCENT=%.2f" % (100 * (user_cpu + sys_cpu) / wall if wall else 0))
    print("CPU_USER_S=%.5f" % user_cpu)
    print("CPU_SYS_S=%.5f" % sys_cpu)
    print("CPU_SCOPE=combined_local_gateway_origin_and_clients")
    print("TRANSFER_KIB_PER_CONNECTION=%d" % transfer_kib)
    print("BENCH_PROTOCOL=%s" % protocol)
    print("ORIGIN_RECEIVED_BYTES=%d" % origin.bytes)
    print("ORIGIN_ACKNOWLEDGED_TRANSFERS=%d" % origin.acknowledged_transfers)
    print("RSS_MB=%.1f" % rss)
    print("CONNECT_P50_MS=%.2f" % percentile(latencies_ms, 50))
    print("CONNECT_P95_MS=%.2f" % percentile(latencies_ms, 95))
    print("CONNECT_P99_MS=%.2f" % percentile(latencies_ms, 99))
    print("MEASUREMENT_SCOPE=%s" % ("connect_establish_plus_payload" if protocol == "connect" else "http_full_response"))
    if protocol == "connect":
        print("CONNECT_SETUP_P50_MS=%.2f" % percentile(setup_latencies_ms, 50))
        print("CONNECT_SETUP_P95_MS=%.2f" % percentile(setup_latencies_ms, 95))
        print("CONNECT_SETUP_P99_MS=%.2f" % percentile(setup_latencies_ms, 99))
    else:
        print("CONNECT_SETUP_P50_MS=n/a")
        print("CONNECT_SETUP_P95_MS=n/a")
        print("CONNECT_SETUP_P99_MS=n/a")
    print("FD_BEFORE=%d" % fd_before)
    print("FD_PEAK=%d" % fd_peak)
    print("FD_AFTER=%d" % fd_after)
    print("DNS_P95_MS=n/a")
    print("TCP_CONNECT_P95_MS=n/a")
    print("FAILURE_RATE=%.4f" % failure_rate)
    # Distinct connection IDs allow actual audit-loss assessment. Read this
    # temporary file after all concurrent requests have finished, not a claim
    # about external / production audit transports.
    audit_file = root / "var/log/drlink/egress/connections.jsonl"
    audit_ids = set()
    audit_denied_receipts = 0
    audit_parse_errors = 0
    if audit_file.exists():
        for line in audit_file.read_text(encoding="utf-8").splitlines():
            try:
                event = json.loads(line)
                if event.get("connection_id"):
                    audit_ids.add(event["connection_id"])
                if event.get("hostname") == "denied.test" and event.get("decision") == EG.DECISION_DENY:
                    audit_denied_receipts += 1
            except (ValueError, KeyError, TypeError):
                audit_parse_errors += 1
    expected_audit = concurrency + churn_ok + churn_fail + int(negative_during_load)
    audit_drop_count = max(0, expected_audit - len(audit_ids))
    print("AUDIT_EXPECTED_CONNECTIONS=%d" % expected_audit)
    print("AUDIT_UNIQUE_CONNECTIONS=%d" % len(audit_ids))
    print("AUDIT_PARSE_ERRORS=%d" % audit_parse_errors)
    print("AUDIT_DROP_COUNT=%d" % audit_drop_count)
    if negative_during_load:
        print("NEGATIVE_DURING_LOAD_DENIED=%d" % int(denied_correctly))
        print("NEGATIVE_UPSTREAM_ATTEMPTS=%d" % len(forbidden_origin_attempts))
        print("NEGATIVE_AUDIT_RECEIPTS=%d" % audit_denied_receipts)
    if churn > 0:
        print("CHURN_TARGET_PER_SEC=%d" % churn)
        print("CHURN_OK=%d" % churn_ok)
        print("CHURN_FAIL=%d" % churn_fail)
        churn_total = churn_ok + churn_fail
        churn_failure_rate = churn_fail / float(churn_total) if churn_total else 1.0
        print("CHURN_FAILURE_RATE=%.4f" % churn_failure_rate)
    print(
        "NOTES=local userspace gateway; DNS/connect stubbed; no production/network capacity claim"
    )

    try:
        server.shutdown()
    except Exception:
        pass
    origin.stop()
    tmp.cleanup()
    os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
    negative_ok = (not negative_during_load or
                   (denied_correctly and not forbidden_origin_attempts and audit_denied_receipts == 1))
    return 0 if benchmark_passes(
        failure_rate,
        latencies_ms,
        audit_drop_count,
        audit_parse_errors,
        negative_ok,
        churn,
        churn_ok,
        churn_fail,
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
