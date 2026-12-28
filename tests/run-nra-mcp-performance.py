#!/usr/bin/env python3
"""Bounded native MCP HTTP load against a disposable, read-only AI Access fixture.

No installed daemon, real host credentials, external endpoints or auth stubs.
Measures the actual Rust listener and its Python control adapter. Managed mode
uses isolated signed Agent workers and the actual Allocator TLS listener by
default; the legacy in-memory HTTP fixture remains available for comparison.
No public TLS, OAuth registration or production capacity qualification.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import contextlib
import hashlib
import http.client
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
import product_fixtures  # noqa: E402,F401
import drlink_v24 as v24

TARGET = "x86_64-unknown-linux-gnu"
IDENTITY = "nra-mcp-perf-local"
def managed_names(count):
    return tuple(f"nra-perf-agent-{i+1:03d}" for i in range(count))


def stop_processes(processes, report):
    """One stop signal per child, one shared bounded drain deadline."""
    deadline = time.monotonic()+40
    receipts = report.setdefault("fixture_shutdown", {})
    for name, proc in processes.items():
        running = proc.poll() is None
        receipts[name] = {"pid":proc.pid,"running_before_stop":running}
        if running:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
    for name, proc in processes.items():
        row = receipts[name]
        try:
            proc.wait(timeout=max(0,deadline-time.monotonic()))
        except subprocess.TimeoutExpired:
            row["forced_kill"] = True
            proc.kill()
            proc.wait(timeout=5)
        row["returncode"] = proc.returncode
    if any(not receipts[n]["running_before_stop"] or receipts[n]["returncode"] != 0
           or receipts[n].get("forced_kill") for n in processes):
        raise RuntimeError("fixture subprocess shutdown failed: "+str(
            {n:receipts[n] for n in processes if receipts[n]["returncode"] != 0
             or not receipts[n]["running_before_stop"]}))


def start_signed_fixtures(root, plane, names, callers=(IDENTITY,)):
    """The rule of each host names one of the callers, in turn."""
    # These identities exist only inside this temporary fixture; signing and
    # response MAC verification use the actual Agent and management code.
    import frp_mgmt_auth as auth
    registry = []
    roots = []
    for i, name in enumerate(names):
        agent_root = root / name
        state = agent_root / "etc/frp"
        state.mkdir(parents=True)
        machine = ("%032x" % (i + 1))
        key = state / "client-identity.key"
        pub = state / "client-identity.pub"
        auth.generate_keypair(key, pub)
        key.chmod(0o600)
        mac = auth.new_mac_key()
        macfile = state / "client-identity.mac"
        macfile.write_text(mac)
        macfile.chmod(0o600)
        (state / "client-state.json").write_text(json.dumps(
            {"machine_id":machine,"hostname":name,"label":name}))
        plane.upsert_client(machine, label=name, hostname=name)
        work = agent_root / "workspace"
        work.mkdir()
        v24.set_ai_access_rule(plane, "perf-managed-"+str(i), mode="whitelist",
                              source=callers[i % len(callers)], destination=name,
                              permission="perf-read-only", paths=[str(work)+"/**"],
                              enabled=True, oneshot=True)
        registry.append([machine, pub.read_text(), mac, name])
        roots.append(agent_root)
    record = root / "fixture-enrollment.json"
    record.write_text(json.dumps(registry))
    record.chmod(0o600)
    return roots, record


class RpcResponseFailure(RuntimeError):
    def __init__(self, details):
        super().__init__("MCP correlation or result contract failure")
        self.details = details


def require_rpc_result(raw, expected_id, latency):
    try:
        message = json.loads(raw)
    except (ValueError, UnicodeError):
        raise RpcResponseFailure({"reason": "invalid_json", "latency": latency}) from None
    if (not isinstance(message, dict) or message.get("id") != expected_id
            or not isinstance(message.get("result"), dict) or "error" in message):
        reply = message if isinstance(message, dict) else {}
        error = reply.get("error")
        details = {"reason": "rpc_error" if isinstance(error, dict) else "contract",
                   "id_matches": reply.get("id") == expected_id,
                   "latency": latency}
        if isinstance(error, dict):
            # Record the protocol error code only; do not copy arbitrary
            # response data or credentials to benchmark evidence.
            code = error.get("code")
            if type(code) is int:
                details["rpc_code"] = code
        raise RpcResponseFailure(details)
    return message["result"]


def authenticated_machine_ids(root, management_path):
    if management_path == "allocator_tls":
        store, journal = root / "mgmt-nonces.json", root / "mgmt-nonces.journal"
        admitted = json.loads(store.read_text())["nonces"] if store.exists() else {}
        added = journal.read_text().splitlines() if journal.exists() else []
        return {key.split(":", 1)[0] for key in (*admitted, *added)}
    return {p.name for p in (root / "signed-ready").iterdir()}


def launch_signed_fixtures(root, roots, record, env, stack, names, groups, hold_ms, report,
                           management_path="allocator_tls"):
    # Separate processes allow MCP, management and Agent CPU accounting.
    management_code = 'import sys\nsys.path.append(%r)\nimport product_fixtures' % str(Path(__file__).resolve().parent) + '''
import json, signal, sys, threading
from pathlib import Path
from drlink_control_plane import ControlPlane
import drlink_mgmt_sync as mgmt
root, record = map(Path, sys.argv[1:])
stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
plane = ControlPlane(str(root))
class ObservedVerifier(mgmt.InMemoryMgmtVerifier):
    def commit_nonce(self, machine_id, nonce, now):
        error = super().commit_nonce(machine_id, nonce, now)
        if error is None:
            marker = root / "signed-ready" / machine_id
            if not marker.exists():
                marker.touch()
        return error
(root / "signed-ready").mkdir()
verifier = ObservedVerifier()
for machine, pub, mac, name in json.loads(record.read_text()):
    verifier.enroll(machine, pub, mac_key=mac, hostname=name)
server, url, thread = mgmt.start_mgmt_server(plane, verifier=verifier)
try:
    (root / "management-ready").write_text(url)
    stop.wait()
finally:
    mgmt.stop_mgmt_server(server)
    thread.join(timeout=5)
    plane.close()
'''
    agent_code = '''
import json, os, signal, sys, threading, time
from pathlib import Path
import drlink_ai_agent as agent
from drlink_ai_agent import AgentLoop
stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
hold_ms = int(sys.argv[1])
timeline_root = os.environ.get("DRLINK_NRA_JOB_TIMELINE")
if timeline_root:
    root = Path(timeline_root).resolve()
    if (os.geteuid()==0 or root.parent != Path("/tmp").resolve()
            or not root.name.startswith("drlink-nra-mcp-")
            or root.stat().st_uid != os.geteuid()
            or os.environ.get("DRLINK_TEST_ROOT") != str(root)):
        raise RuntimeError("job timeline requires private nonroot fixture")
    timeline = {}
    lock = threading.Lock()
    local = threading.local()
    original_execute = agent.execute_local
    def execute(*args, **kwargs):
        start = time.perf_counter_ns()
        try:
            return original_execute(*args, **kwargs)
        finally:
            local.execution = (start, time.perf_counter_ns())
    agent.execute_local = execute
    class ObservedAgentLoop(AgentLoop):
        def _claim(self):
            jobs = super()._claim()
            end = time.perf_counter_ns()
            with lock:
                for job in jobs:
                    timeline[job["id"]] = {"agent_claim_verified": end}
            return jobs
        def _complete(self, job_id, result, **kwargs):
            start = time.perf_counter_ns()
            execution = getattr(local, "execution", None)
            if execution is None:
                raise RuntimeError("missing fixture execution timing")
            with lock:
                timeline[job_id].update(execute_start=execution[0], execute_return=execution[1],
                                        completion_client_start=start)
            super()._complete(job_id, result, **kwargs)
            with lock:
                timeline[job_id]["completion_client_ack"] = time.perf_counter_ns()
            local.execution = None
    AgentLoop = ObservedAgentLoop
workers = []
for agent_root in sys.argv[2:]:
    worker = threading.Thread(target=AgentLoop(agent_root=agent_root, stop_event=stop, wait_ms=hold_ms).run)
    worker.start()
    workers.append(worker)
    if stop.wait(.08):
        break
stop.wait()
for worker in workers:
    worker.join(timeout=35)
if any(worker.is_alive() for worker in workers):
    raise RuntimeError("Agent worker shutdown failed")
if timeline_root:
    (root / ("job-timeline-agent-%d.json" % os.getpid())).write_text(json.dumps(timeline))
'''
    child_env = dict(env, PYTHONPATH=str(ROOT / "lib"),
                     NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost")
    def launch(name, code, args):
        log = stack.enter_context((root / (name+".log")).open("wb"))
        proc = subprocess.Popen([sys.executable,"-B","-c",code,*map(str,args)],
                                cwd=ROOT,env=child_env,stdin=subprocess.DEVNULL,
                                stdout=log,stderr=log)
        return proc
    if management_path == "allocator_tls":
        management_code = ("import runpy; runpy.run_path(" +
                           repr(str(ROOT / "tests/nra-allocator-tls-fixture.py")) +
                           ",run_name='__main__')")
    management = launch("management",management_code,[root,record])
    if management_path == "allocator_tls" and env.get("DRLINK_NRA_ALLOCATOR_PROFILE") == "1":
        def capture_allocator_profile():
            path = root / "allocator-profile.json"
            if path.is_file():
                report["allocator_profile"] = {
                    k:v for k,v in json.loads(path.read_text()).items() if k!="job_timeline"}
            else:
                report["allocator_profile"] = {"status": "MISSING"}
        # ExitStack runs in reverse order: stop the child before reading.
        stack.callback(capture_allocator_profile)
    stack.callback(stop_processes,{"management":management},report)
    ready = root / "management-ready"
    scheme = "https" if management_path == "allocator_tls" else "http"
    for _ in range(200):
        if management.poll() is not None:
            raise RuntimeError("fixture management startup failed")
        if ready.exists() and ready.read_text().startswith(scheme+"://127.0.0.1:"):
            break
        time.sleep(.05)
    else:
        raise RuntimeError("fixture management readiness timeout")
    url = ready.read_text()
    for agent_root in roots:
        if management_path == "allocator_tls":
            (agent_root/"etc/frp/allocator-ca.crt").write_bytes(
                (root/"pki/ca.crt").read_bytes())
        (agent_root/"etc/frp/server-endpoint.json").write_text(json.dumps({"mgmt_url":url}))
    agents = {}
    stack.callback(stop_processes,agents,report)
    # Start bounded groups, distributing the first 30 target identities evenly.
    # Stop all groups before waiting for their held claims to drain.
    for i in range(groups):
        name = f"agent-group-{i+1:02d}"
        agents[name] = launch(name,agent_code,[hold_ms,*roots[i::groups]])
        time.sleep(.15)
    expected_machines = {"%032x" % (i+1) for i in range(len(names))}
    def signed_ready():
        return expected_machines <= authenticated_machine_ids(root, management_path)
    for _ in range(600):
        if management.poll() is not None or any(proc.poll() is not None for proc in agents.values()):
            raise RuntimeError("signed management or Agent group exited before readiness")
        if signed_ready():
            break
        time.sleep(.1)
    else:
        raise RuntimeError("not all enrolled identities sent authenticated management requests")
    return {"management":management, **agents}



def percentile(values, p):
    ordered = sorted(values)
    index = (len(ordered) - 1) * p
    low = int(index)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (index-low), 3)


def summarize_job_timeline(control, allocator, agents, expected):
    # perf_counter_ns shares the same monotonic clock across these Linux
    # processes. Each ID is a synthetic fixture-only join key, never exported.
    if (len(control)!=expected or set(control)!=set(allocator)
            or set(control)!=set(agents)):
        raise RuntimeError("incomplete or unmatched fixture job timeline")
    segments = {
        "control_before_enqueue": ("control_start","enqueue_start"),
        "enqueue": ("enqueue_start","enqueue_return"),
        "enqueue_return_to_claim_return": ("enqueue_return","claim_return"),
        "claim_operation": ("claim_start","claim_return"),
        "claim_delivery": ("claim_return","agent_claim_verified"),
        "agent_dispatch": ("agent_claim_verified","execute_start"),
        "local_execution": ("execute_start","execute_return"),
        "agent_prepare_completion": ("execute_return","completion_client_start"),
        "completion_to_server": ("completion_client_start","completion_server_start"),
        "completion_server": ("completion_server_start","completion_server_return"),
        "completion_ack": ("completion_server_return","completion_client_ack"),
        "completion_return_to_consume_start": ("completion_server_return","consume_start"),
        "result_consume": ("consume_start","consume_return"),
        "post_consume_control": ("consume_return","control_return"),
        "control_total": ("control_start","control_return"),
    }
    values = {key:[] for key in segments}
    overlap = {"enqueue_return_to_claim_return","completion_return_to_consume_start"}
    for key in control:
        row = {**control[key], **allocator[key], **agents[key]}
        for label,(start,end) in segments.items():
            delta = (row[end]-row[start])/1e6
            # Durable commit can wake the next consumer before the previous
            # method returns. Keep signed intervals rather than clamp or
            # silently misattribute those overlaps.
            if delta < 0 and label not in overlap:
                raise RuntimeError("invalid monotonic job timeline order: "+label)
            values[label].append(delta)
    return {"count":expected,"clock":"same-host perf_counter_ns",
            "segments_ms":{key:{"p50":percentile(v,.5),"p95":percentile(v,.95),
                                "max":round(max(v),3),"negative_overlap_count":sum(x<0 for x in v)}
                           for key,v in values.items()}}


def capture_job_timeline(root, report, expected):
    control = {}
    for line in (root/"control-profile.jsonl").read_text().splitlines():
        row = json.loads(line).get("job_timeline")
        if row is not None:
            key = row.pop("id")
            if key in control:
                raise RuntimeError("duplicate fixture control job timeline")
            control[key] = row
    allocator = json.loads((root/"allocator-profile.json").read_text())["job_timeline"]
    agents = {}
    for path in root.glob("job-timeline-agent-*.json"):
        records = json.loads(path.read_text())
        if set(agents).intersection(records):
            raise RuntimeError("duplicate fixture agent job timeline")
        agents.update(records)
    report["job_timeline"] = summarize_job_timeline(control, allocator, agents, expected)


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


def host_pressure():
    """Host-wide diagnostic counters, not attribution to this fixture."""
    result = {}
    for resource in ("cpu", "io", "memory"):
        path = Path("/proc/pressure") / resource
        if not path.is_file():
            continue
        for line in path.read_text().splitlines():
            fields = line.split()
            total = next((x for x in fields[1:] if x.startswith("total=")), None)
            if total:
                result[resource+"_"+fields[0]] = int(total.split("=",1)[1])
    return result


def start_mixed_egress(root, database, address, env, stack, report):
    log = stack.enter_context((root/"mixed-egress.log").open("wb"))
    fixture = ROOT/"tests/nra-mixed-egress-fixture.py"
    proc = subprocess.Popen([sys.executable,"-B",str(fixture),str(root),address],
                            cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
    stack.callback(stop_processes,{"mixed-egress":proc},report)
    ready = root/"mixed-egress-ready.json"
    for _ in range(300):
        if proc.poll() is not None:
            report["mixed_egress_log_tail"] = (root/"mixed-egress.log").read_text(errors="replace")[-4000:]
            raise RuntimeError("mixed Egress startup failed")
        if ready.is_file():
            value = json.loads(ready.read_text())
            st = Path(database).stat()
            if (value["db_main"] != database or value["db_identity"] != [st.st_dev,st.st_ino]
                    or not value["native_worker"]):
                raise RuntimeError("mixed fixture DB or native worker mismatch")
            report["mixed_egress_topology"] = value
            report["mixed_egress_fixture_sha256"] = hashlib.sha256(fixture.read_bytes()).hexdigest()
            return proc,value
        time.sleep(.05)
    raise RuntimeError("mixed Egress readiness timeout")


def mixed_client_material():
    # Load the identical fixture data before the measured wave, not in the
    # concurrent clients.
    import importlib.util
    spec = importlib.util.spec_from_file_location("mixed_egress_client", ROOT/"tests/nra-mixed-egress-fixture.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    bench = fixture.load("mixed_egress_hello",ROOT/"tests/run-egress-benchmark-worker.py")
    return (fixture.HOST,fixture.DENIED,bench.build_client_hello(fixture.HOST)+fixture.PAYLOAD,fixture.ACK)


def mixed_connect(ready, material, denied=False):
    allowed_host,denied_host,payload,ack = material
    host = denied_host if denied else allowed_host
    port = ready["origin_port"]
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1",ready["proxy_port"]),timeout=15) as sock:
        sock.settimeout(15)
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
        header = bytearray()
        while not header.endswith(b"\r\n\r\n") and len(header)<8192:
            part=sock.recv(1)
            if not part:
                break
            header.extend(part)
        if denied:
            return {"denied":header.startswith(b"HTTP/1.1 403 "), "latency_ms":(time.monotonic()-start)*1000}
        if not header.startswith(b"HTTP/1.1 200 "):
            return {"ack":False,"status":bytes(header).splitlines()[0].decode(errors="replace") if header else "EOF"}
        sock.sendall(payload)
        receipt = bytearray()
        while len(receipt)<len(ack):
            part=sock.recv(len(ack)-len(receipt))
            if not part:
                break
            receipt.extend(part)
        return {"ack":bytes(receipt)==ack,"latency_ms":(time.monotonic()-start)*1000}


def run(output, operation, report, agent_count=2, groups=2, hold_ms=1000, profile=False, endpoint_samples=False, legacy_http_driver=False, management_path="allocator_tls", mixed_origin_ip=None, admission_schedule="flock", init_limit=None, resume_workers=None, idle_probe_reuse=None, full_db_reuse=False, priority_init=False, pipeline_init=False, idle_classifier=False, deadline_policy='native', local_runtime_build=False):
    if not sys.platform.startswith("linux") or os.uname().machine != "x86_64" or os.geteuid() == 0:
        raise RuntimeError("requires nonroot x86_64 native Linux")
    native = ROOT / "lib/native" / TARGET
    binary = native / "drlink-mcp-server"
    library = (ROOT/"native/drlink-mcp-runtime/target"/TARGET/"release/libdrlink_mcp_runtime.so"
               if local_runtime_build else native / "libdrlink_mcp_runtime.so")
    if local_runtime_build and (operation!="managed_read_file" or management_path!="allocator_tls"
                                or deadline_policy!="native"):
        raise RuntimeError("local build comparison requires actual signed TLS and native queue")
    for path in (binary, library):
        if not path.is_file() or path.is_symlink():
            raise RuntimeError("missing regular canonical native asset")
    if (admission_schedule not in ("flock", "fifo") or init_limit not in (None, 1, 2, 4)
            or resume_workers not in (None, 4, 8)
            or deadline_policy not in ("native","deadline-model","notify-fair")
            or (priority_init and init_limit is not None)
            or (pipeline_init and (priority_init or full_db_reuse or init_limit is not None))
            or ((admission_schedule != "flock" or init_limit is not None or resume_workers is not None or idle_probe_reuse is not None or full_db_reuse or priority_init or pipeline_init or idle_classifier or deadline_policy!="native")
                and (operation != "managed_read_file" or management_path != "allocator_tls"))):
        raise RuntimeError("fixture scheduling requires signed Allocator TLS")
    report.update({"admission_schedule":admission_schedule,"init_limit":init_limit,"resume_workers":resume_workers,"idle_probe_reuse":idle_probe_reuse,"full_db_reuse":full_db_reuse,"priority_init":priority_init,"pipeline_init":pipeline_init,"idle_classifier":idle_classifier,"deadline_policy":deadline_policy,"local_runtime_build":local_runtime_build,"head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "source_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()),
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "operation": operation,
              "profile_enabled": profile,
              "http_driver": "legacy_urllib" if legacy_http_driver else "direct_http_connection",
              "sampling_mode": "endpoints_only" if endpoint_samples else "periodic_20ms",
              "host_logical_cpus": os.cpu_count(),
              "assets_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in (binary, library)},
              "scope": "isolated native MCP server:self HTTP read-only policy fixture",
              "release_qualified": False, "real_user_e2e": "NOT_RUN", "waves": []})
    managed = operation == "managed_read_file"
    names = managed_names(agent_count)
    target_count = min(30,agent_count)
    if managed:
        report["agent_count"] = agent_count
        report["agent_process_groups"] = groups
        report["active_target_count"] = target_count
        report["claim_hold_ms"] = hold_ms
        report["scope"] = "native MCP plus signed management Agent dispatch, same-host isolated fixture"
        report["management_path"] = management_path
        report["management_verifier"] = (
            "actual Allocator registry, durable nonce store, pinned TLS, native ingress/deferred claims"
            if management_path == "allocator_tls" else
            "test-only enrolled identity store; actual signature, nonce and response MAC")
        if management_path == "allocator_tls":
            report["management_fixture_sha256"] = hashlib.sha256(
                (ROOT/"tests/nra-allocator-tls-fixture.py").read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="drlink-nra-mcp-") as tmp, contextlib.ExitStack() as stack:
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
            if managed:
                # One configuration revision instead of rebuilding a snapshot
                # for every enrolled fixture identity.
                with plane.batch():
                    agent_roots, enrollment = start_signed_fixtures(root,plane,names)
                paths = []
                for i in range(30):
                    data = hashlib.sha256(f"managed-fixture-{i}".encode()).digest()*2048
                    path = agent_roots[i%target_count]/"workspace"/f"payload-{i}.bin"
                    path.write_bytes(data)
                    paths.append((path,base64.b64encode(data).decode()))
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
        env["DRLINK_NRA_ADMISSION_SCHEDULE"] = admission_schedule
        if init_limit is not None:
            env["DRLINK_NRA_INIT_LIMIT"] = str(init_limit)
        if resume_workers is not None:
            env["DRLINK_NRA_RESUME_WORKERS"] = str(resume_workers)
        if idle_probe_reuse is not None:
            env["DRLINK_NRA_IDLE_PROBE_REUSE"] = "1" if idle_probe_reuse else "0"
        if full_db_reuse:
            env["DRLINK_NRA_FULL_DB_REUSE"] = "1"
        if priority_init:
            env["DRLINK_NRA_PRIORITY_INIT"] = "1"
        if pipeline_init:
            env["DRLINK_NRA_PIPELINE_INIT"] = "1"
        if idle_classifier:
            env["DRLINK_NRA_IDLE_CLASSIFIER"] = "1"
        if deadline_policy!="native":
            env["DRLINK_NRA_DEADLINE_POLICY"] = deadline_policy
            report["management_verifier"] += "; fixture-only modeled readiness queue"
            report["native_queue_qualified"] = False
        if profile:
            if managed and management_path == "allocator_tls":
                env["DRLINK_NRA_ALLOCATOR_PROFILE"] = "1"
                env["DRLINK_NRA_JOB_TIMELINE"] = str(root)
                stack.callback(capture_job_timeline, root, report, 82)
            env["DRLINK_MCP_CONTROL_PROGRAM"] = str(ROOT/"tests/nra-mcp-profile-adapter.py")
            report["profile_sources_sha256"] = {
                name: hashlib.sha256((ROOT / "lib" / name).read_bytes()).hexdigest()
                for name in ("drlink_mcp_bridge.py", "drlink_mcp_control.py",
                             "drlink_control_plane.py", "drlink_v24.py", "drlink_control_db.py")
            }
            report["profile_wrapper_sha256"] = hashlib.sha256(
                Path(env["DRLINK_MCP_CONTROL_PROGRAM"]).read_bytes()).hexdigest()
        base = f"http://127.0.0.1:{port}"
        def request(path, data=None, headers=None):
            # Historical comparison only. Building an opener per call also
            # constructs an unused HTTPSHandler and loads system trust roots.
            if legacy_http_driver:
                req = urllib.request.Request(base+path, data=data, headers=headers or {})
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(req, timeout=15) as response:
                        return response.status, response.read()
                except urllib.error.HTTPError as exc:
                    return exc.code, exc.read()
            # The fixture is strictly loopback HTTP, never public TLS. Preserve
            # a fresh connection per call, request body, bearer and timeout.
            # Do not follow redirects or inherit environment proxies.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request("POST" if data is not None else "GET", path, body=data,
                             headers={**(headers or {}), "Connection": "close"})
                with conn.getresponse() as response:
                    return response.status, response.read()
            finally:
                conn.close()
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
            return status, require_rpc_result(raw, i, latency), latency
        mixed = bool(mixed_origin_ip)
        mixed_proc = mixed_ready = None
        if mixed:
            mixed_material = mixed_client_material()
            mixed_proc,mixed_ready = start_mixed_egress(root,database,mixed_origin_ip,env,stack,report)
            report["scope"] = "native MCP, actual signed Allocator TLS and native Egress, same local SQLite DB; synthetic origin and two-name DNS fixture"
        extra = launch_signed_fixtures(root,agent_roots,enrollment,env,stack,names,groups,hold_ms,report,management_path) if managed else {}
        if managed:
            report["authenticated_agent_count"] = len(authenticated_machine_ids(root, management_path))
            if report["authenticated_agent_count"] != len(names):
                raise RuntimeError("authenticated Agent count mismatch")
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
                if managed:
                    # Wrong enrolled endpoint must deny without dispatching.
                    code, result, _ = call(3,"read_file",{"endpoint":names[1],"path":str(paths[0][0])})
                    if code != 200 or not result.get("isError"):
                        raise RuntimeError("managed endpoint path isolation failed")
                def measure():
                    if any(p.poll() is not None for p in extra.values()):
                        raise RuntimeError("signed fixture process exited")
                    return sample(proc.pid,database)
                expected_jobs = 90 if mixed else 82
                mixed_denials = []
                mixed_egress_results = []
                for repeat in ((1,2,3) if mixed else (1,2)):
                    for count in ((30,) if mixed else (1,10,30)):
                        egress_count = 21 if mixed and repeat == 1 else 0
                        negative_count = int(mixed)
                        barrier = threading.Barrier(count+negative_count+egress_count+1)
                        stop = threading.Event()
                        samples = []
                        sample_errors = []
                        def collect():
                            try:
                                while not stop.is_set():
                                    samples.append(measure())
                                    stop.wait(.02)
                            except Exception as exc:
                                sample_errors.append(type(exc).__name__)
                        def one(i):
                            barrier.wait(timeout=10)
                            path, expected = paths[i]
                            args = {"path":str(path)} if operation == "server_read_file" else {}
                            name = operation
                            if managed:
                                name = "read_file"
                                args = {"endpoint":names[i%target_count],"path":str(path)}
                            try:
                                code, result, latency = call(repeat*1000+count*40+i, name, args)
                            except RpcResponseFailure as exc:
                                return {"http": 200, "failure": str(exc), "index": i,
                                        **exc.details}
                            except (OSError, http.client.HTTPException) as exc:
                                return {"http": None, "failure": type(exc).__name__,
                                        "index": i, "latency": None}
                            payload = result.get("structuredContent",{})
                            valid = (payload.get("content_b64") == expected if operation in ("server_read_file","managed_read_file")
                                     else payload.get("target") == "server:self")
                            if code != 200 or result.get("isError") or not valid:
                                # Only disposable fixture responses, never real host content.
                                detail = str((result.get("content") or [{}])[0].get("text",""))[:300] if result.get("isError") else "unexpected payload"
                                return {"latency":latency,"http":code,"failure":detail,"index":i}
                            return {"latency":latency,"http":code,"failure":None,"index":i}
                        def denied_call():
                            barrier.wait(timeout=10)
                            code,result,_ = call(8000+repeat,"read_file",
                                {"endpoint":names[1],"path":str(paths[0][0])})
                            return code==200 and bool(result.get("isError"))
                        def egress_call(i):
                            barrier.wait(timeout=10)
                            return mixed_connect(mixed_ready,mixed_material,denied=i==20)
                        before = measure()
                        extra_before = {k:sample(p.pid,database) for k,p in extra.items()}
                        if mixed:
                            extra_before["mixed-egress"] = sample(mixed_proc.pid,database)
                        watcher = None
                        if not endpoint_samples:
                            watcher = threading.Thread(target=collect)
                            watcher.start()
                        pressure_before = host_pressure()
                        driver_cpu_before = time.process_time()
                        try:
                            with concurrent.futures.ThreadPoolExecutor(max_workers=count+negative_count+egress_count) as pool:
                                futures = [pool.submit(one,i) for i in range(count)]
                                negatives = [pool.submit(denied_call)] if mixed else []
                                egress = [pool.submit(egress_call,i) for i in range(egress_count)]
                                start = time.monotonic()
                                barrier.wait(timeout=10)
                                outcomes = [f.result(timeout=25) for f in futures]
                                values = [v["latency"] for v in outcomes if v["failure"] is None]
                                elapsed = time.monotonic()-start
                                mixed_denials.extend(f.result(timeout=25) for f in negatives)
                                mixed_egress_results.extend(f.result(timeout=25) for f in egress)
                        finally:
                            driver_cpu = time.process_time()-driver_cpu_before
                            pressure_after = host_pressure()
                            stop.set()
                            if watcher is not None:
                                watcher.join(timeout=5)
                        after = measure()
                        extra_after = {k:sample(p.pid,database) for k,p in extra.items()}
                        if mixed:
                            extra_after["mixed-egress"] = sample(mixed_proc.pid,database)
                        if ((watcher is not None and (watcher.is_alive() or not samples))
                                or sample_errors or before["processes"] < 2 or after["processes"] < 2):
                            raise RuntimeError("incomplete process-tree resource measurement")
                        failures = [v for v in outcomes if v["failure"] is not None]
                        if failures:
                            report["failed_wave"] = {"repeat":repeat,"concurrency":count,"success":len(values),"failures":failures}
                            import sqlite3
                            with contextlib.closing(sqlite3.connect("file:"+database+"?mode=ro",uri=True)) as db:
                                report["job_states_on_failure"] = db.execute("SELECT client_id,status,output_state,count(*) FROM ai_jobs GROUP BY client_id,status,output_state").fetchall()
                                report["audit_states_on_failure"] = db.execute("SELECT capability,result,count(*) FROM ai_activity GROUP BY capability,result").fetchall()
                            report["fixture_log_tails"] = {f.name:f.read_text(errors="replace")[-4000:] for f in root.glob("*.log")}
                            print(json.dumps(report["failed_wave"]),flush=True)
                            raise RuntimeError("managed fixture wave failed")
                        row = {"operation":operation,"repeat":repeat,"concurrency":count,"success":len(values),
                               "payload_bytes":len(values)*65536 if operation in ("server_read_file","managed_read_file") else None,
                               "p50_ms":percentile(values,.5),"p95_ms":percentile(values,.95),
                               "p99_ms":percentile(values,.99),"wall_s":round(elapsed,4),
                               "calls_per_second":round(count/elapsed,2),
                               "service_cpu_s":round(after["cpu_seconds"]-before["cpu_seconds"],4),
                               "driver_cpu_s":round(driver_cpu,4),
                               "host_pressure_delta_us":{k:pressure_after[k]-v for k,v in pressure_before.items()
                                                         if k in pressure_after},
                               "sampling_mode":"endpoints_only" if endpoint_samples else "periodic_20ms",
                               "before":before,"after":after,
                               "peak_sample":None if endpoint_samples else {
                                   k:max(s[k] for s in [before,after,*samples])
                                   for k in ("pss_kib","threads","fds","processes","sqlite_fds")},
                               "resource_samples":len(samples)}
                        if managed:
                            row["signed_workers"] = {
                                k:{"cpu_s":round(extra_after[k]["cpu_seconds"]-b["cpu_seconds"],4),
                                   "before":b,"after":extra_after[k]} for k,b in extra_before.items()}
                        report["waves"].append(row)
                        print(json.dumps(row,sort_keys=True),flush=True)
                if mixed:
                    report["mixed_denied_mcp"] = sum(mixed_denials)
                    report["mixed_egress_results"] = mixed_egress_results
                    deadline = time.monotonic()+10
                    receipt_path = root/"mixed-egress-receipt.json"
                    while not receipt_path.exists() and time.monotonic()<deadline and mixed_proc.poll() is None:
                        time.sleep(.05)
                    receipt = json.loads(receipt_path.read_text()) if receipt_path.exists() else {}
                    audit_path = root/"egress-mixed-audit.jsonl"
                    audits = [json.loads(line) for line in audit_path.read_text().splitlines()] if audit_path.exists() else []
                    unique = {row["connection_id"] for row in audits if row.get("connection_id")}
                    denied = [row for row in audits if row.get("hostname")=="nra-mixed-denied.test"]
                    report["mixed_egress_receipt"] = receipt
                    report["mixed_egress_audit"] = {"unique_connections":len(unique),
                        "denied":len(denied),"denied_upstream_connections":sum(r.get("decision")=="ALLOW" for r in denied)}
                    native = receipt.get("native",{})
                    origin = receipt.get("origin",{})
                    if (mixed_denials != [True]*3 or len(mixed_egress_results)!=21
                            or sum(bool(r.get("ack")) for r in mixed_egress_results)!=20
                            or sum(bool(r.get("denied")) for r in mixed_egress_results)!=1
                            or origin.get("accepted")!=20 or origin.get("acknowledged")!=20
                            or origin.get("invalid")!=0 or origin.get("nonlocal")!=0
                            or native.get("handoff_admitted")!=20 or native.get("terminal_receipts")!=20
                            or native.get("terminal_missing")!=0 or native.get("native_connect_calls")!=20
                            or len(unique)!=21 or len(denied)!=1 or denied[0].get("decision")!="DENY"
                            or receipt.get("db_identity")!=mixed_ready["db_identity"]):
                        raise RuntimeError("mixed Egress or concurrent deny receipt mismatch")
                    report["mixed_load_ceiling_evaluated"] = True
                    # The first wave opens the load on new services; the others are normal operation.
                    # The contract itself is measured by run-mcp-acceptance.py.
                    limits = json.loads((ROOT/"tests/mcp-performance-acceptance.json").read_text())
                    mixed_limits = limits["mixed_load"]
                    report["mixed_load_release_limit_met"] = all(
                        w["p95_ms"] <= mixed_limits["initial_phase_p95_ms" if w["repeat"] == 1 else "normal_phase_p95_ms"]
                        for w in report["waves"])
                    report["long_term_objective_met"] = all(
                        w["p95_ms"] <= limits["long_term_objective_p95_ms"] for w in report["waves"])
                plane = ControlPlane(str(root))
                try:
                    rows = plane.conn.execute("SELECT capability,result,count(*) FROM ai_activity WHERE principal_name=? GROUP BY capability,result", (IDENTITY,)).fetchall()
                    report["audit_counts"] = [list(row) for row in rows]
                    actual = {(r[0],r[1]):r[2] for r in rows}
                    expected = {("get_server","ALLOW"): 83 if operation == "get_server" else 1,
                                ("server_read_file","DENY"): 1}
                    if operation == "server_read_file":
                        expected[("server_read_file","ALLOW")] = 82
                    if managed:
                        expected.update({("read_file","DISPATCHING"):expected_jobs,("read_file","ALLOW"):expected_jobs,("read_file","DENY"):4 if mixed else 1})
                        jobs = plane.conn.execute(
                            "SELECT status,output_state,client_id,queue_ms,run_ms,total_ms FROM ai_jobs"
                        ).fetchall()
                        # Capture durable state counts even when the final assertion
                        # fails. No file contents, tokens or job identifiers.
                        job_states = {}
                        for job in jobs:
                            key = (job["status"], job["output_state"])
                            job_states[key] = job_states.get(key, 0) + 1
                        report["managed_job_states"] = [
                            {"status": status, "output_state": output_state, "count": count}
                            for (status, output_state), count in sorted(job_states.items(),
                                key=lambda item: repr(item[0]))]
                        if len(jobs)!=expected_jobs or any(j["status"]!="done" or j["output_state"]!="consumed" for j in jobs):
                            raise RuntimeError("managed job durable completion mismatch")
                        counts = {client:sum(j["client_id"]==client for j in jobs) for client in
                                  ("%032x"%(i+1) for i in range(agent_count))}
                        expected_counts = {"%032x"%(i+1):sum(1 for _ in range(3 if mixed else 2)
                                           for wave in ((30,) if mixed else (1,10,30)) for j in range(wave)
                                           if j%target_count == i) for i in range(agent_count)}
                        if counts != expected_counts:
                            raise RuntimeError("managed endpoint job count mismatch")
                        report["managed_job_counts"] = counts
                        report["standalone_500ms_reached"] = all(  # for comparison, no release limit
                            w["p95_ms"] <= 500 for w in report["waves"] if w["concurrency"]==30)
                        report.setdefault("mixed_load_ceiling_evaluated", False)
                        completed_durations = [r[0] for r in plane.conn.execute(
                            "SELECT duration_ms FROM ai_activity WHERE principal_name=? AND capability='read_file' AND result='ALLOW'",(IDENTITY,))]
                        if len(completed_durations)!=expected_jobs or any(v is None for v in completed_durations):
                            raise RuntimeError("missing managed completion duration")
                        report["managed_completion_audit_ms"] = {
                            "p50":percentile(completed_durations,.5),"p95":percentile(completed_durations,.95)}
                        report["managed_job_ms"] = {k:{"p50":percentile([j[k] for j in jobs],.5),
                                                       "p95":percentile([j[k] for j in jobs],.95)}
                                                    for k in ("queue_ms","run_ms","total_ms")}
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
                if profile:
                    profile_path = root/"control-profile.jsonl"
                    report["control_profile"] = [
                        {k:v for k,v in json.loads(line).items() if k!="job_timeline"}
                        for line in profile_path.read_text().splitlines()]
    report["functional_receipts_passed"] = True
    report["status"] = ("FAILED_PERFORMANCE" if mixed_origin_ip and
                        not report.get("mixed_load_release_limit_met") else "PASS_LOCAL")
    print("NRA_MCP_PERFORMANCE="+report["status"]+" report="+str(output),flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--operation", choices=("get_server", "server_read_file", "managed_read_file"), default="server_read_file")
    parser.add_argument("--agents",type=int,choices=(2,30,100),default=2)
    parser.add_argument("--agent-groups",type=int,default=None)
    parser.add_argument("--claim-hold-ms",type=int,choices=(1000,25000),default=1000)
    parser.add_argument("--management-path", choices=("allocator_tls","legacy_http"),
                        default="allocator_tls",
                        help="actual Allocator TLS path (default) or historical in-memory HTTP fixture")
    parser.add_argument("--profile",action="store_true",help="fixture-only control and Allocator stage timings")
    parser.add_argument("--endpoint-samples",action="store_true",
                        help="no periodic /proc sampler during measured waves; no peak claim")
    parser.add_argument("--legacy-http-driver",action="store_true",
                        help="historical urllib opener construction for comparison only")
    parser.add_argument("--mixed-origin-ip",help="existing globally scoped IPv4 with a local kernel route; native Egress mixed wave")
    parser.add_argument("--admission-schedule",choices=("flock","fifo"),default="flock",help="fixture-only FIFO scheduling experiment; registry lock retained")
    parser.add_argument("--init-limit",type=int,choices=(1,2,4),default=None,help="fixture-only override of product initialization concurrency; full checks retained")
    parser.add_argument("--resume-workers",type=int,choices=(4,8),default=None,help="fixture-only bounded continuation worker experiment")
    idle_group = parser.add_mutually_exclusive_group()
    idle_group.add_argument("--idle-probe-reuse",dest="idle_probe_reuse",action="store_true",default=None,help="explicit fixture check of product reader")
    idle_group.add_argument("--idle-probe-fresh",dest="idle_probe_reuse",action="store_false",help="fixture-only historical fresh-connection comparison")
    parser.add_argument("--full-db-reuse",action="store_true",help="fixture-only raw connection reuse with full validation on every checkout")
    parser.add_argument("--priority-init",action="store_true",help="fixture-only fair priority for authenticated deferred non-idle wakes")
    parser.add_argument("--pipeline-init",action="store_true",help="fixture-only bounded two-stage full database initialization")
    parser.add_argument("--idle-classifier",action="store_true",help="fixture-only read-only idle classification before continuation admission")
    parser.add_argument("--deadline-policy",choices=("native","deadline-model","notify-fair"),default="native",help="fixture-only readiness scheduling policy comparison")
    parser.add_argument("--local-runtime-build",action="store_true",help="diagnostic only: locally compiled native runtime, not packaged provenance")
    args = parser.parse_args()
    if args.mixed_origin_ip and (args.operation!="managed_read_file" or args.agents!=100
            or args.management_path!="allocator_tls" or args.claim_hold_ms!=25000
            or args.profile or args.legacy_http_driver or not args.endpoint_samples):
        parser.error("mixed requires 100 signed TLS Agents, 25s hold, unprofiled endpoint sampling")
    groups = args.agent_groups or min(8,args.agents)
    if not 1 <= groups <= min(8,args.agents):
        parser.error("agent groups must be bounded to 1..8 and not exceed identity count")
    if args.operation != "managed_read_file" and args.agents != 2:
        parser.error("agent scale applies only to managed_read_file")
    # Exclusive output preserves previous evidence and partial failed results.
    with args.output.open("x") as output:
        report = {"status": "FAILED"}
        try:
            run(args.output, args.operation, report,args.agents,groups,args.claim_hold_ms,args.profile,args.endpoint_samples,args.legacy_http_driver,args.management_path,args.mixed_origin_ip,args.admission_schedule,args.init_limit,args.resume_workers,args.idle_probe_reuse,args.full_db_reuse,args.priority_init,args.pipeline_init,args.idle_classifier,args.deadline_policy,args.local_runtime_build)
        except Exception as exc:
            report["status"] = "FAILED"
            report["error_class"] = type(exc).__name__
            raise
        finally:
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
    if report["status"] == "FAILED_PERFORMANCE":
        raise SystemExit(1)
