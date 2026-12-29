#!/usr/bin/env python3
"""MCP response times under the approved acceptance contract (mcp-performance-acceptance.json).

    run-mcp-acceptance.py --address IPv4 --output FILE [--agents 30|100] [--soak SECONDS]

One disposable Server on this host: the packaged Rust MCP server with its control service, the
management service with TLS and signed requests of every Agent, and the HTTP and Fixed TCP Egress
gateways, all on one Control DB with authentication, AI Access and audit in force. Nothing that is
installed on the host is used or changed.

What counts is fixed here and in docs/performance/MCP_ACCEPTANCE.md, before a run:

- The initial phase is every call SENT in the first `initial_phase_seconds` after the first call
  of the mixed load, on services that have just started. Every later call is normal operation,
  the calls right after an overload included.
- No measured call is left out. A call that failed or got no answer keeps the time that it took
  and fails its phase. A refusal with a retry time is an answer only while the overload lasts.
- The callers are several AI Identities at different addresses, as the frontend reports them. One
  AI Identity may send 600 requests a minute; that limit stays in force and is checked at the end.
- The time that a command itself runs, and the transfer of large files, are measured apart from
  the overhead of MCP and have no fixed limit.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
import pwd
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
CONTRACT = json.loads((ROOT / "tests/mcp-performance-acceptance.json").read_text(encoding="utf-8"))
PROTOCOL = "2026-07-28"
CLIENT_TIMEOUT = 60.0
LIGHT_BYTES = 1024
LARGE_BYTES = 1024 * 1024  # the largest file that a tool reads
SLOW_SECONDS = 2
REFUSED = ("refused_busy", "refused_rate")
IDENTITY_LIMIT_PER_MINUTE = 600
CALLERS = 10


def _runner():
    spec = importlib.util.spec_from_file_location("nra_mcp_runner", ROOT / "tests/run-nra-mcp-performance.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def percentile(values, p):
    ordered = sorted(values)
    place = (len(ordered) - 1) * p
    low = int(place)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (place - low), 1)


def summarize(calls, seconds=None):
    """Every call counts. `calls` are dicts with ms, ok and error."""
    if not calls:
        return {"calls": 0, "failed": 0}
    values = [call["ms"] for call in calls]
    errors = {}
    for call in calls:
        if not call["ok"]:
            errors[call["error"]] = errors.get(call["error"], 0) + 1
    row = {"calls": len(calls), "failed": sum(not call["ok"] for call in calls), "errors": errors,
           "p50_ms": percentile(values, .5), "p95_ms": percentile(values, .95),
           "p99_ms": percentile(values, .99), "max_ms": round(max(values), 1)}
    if seconds:
        row["calls_per_second"] = round(len(calls) / seconds, 1)
    return row


def host_cpu():
    with open("/proc/stat", encoding="ascii") as stat:
        return [int(value) for value in stat.readline().split()[1:9]]


def split_phases(calls, first_sent, initial_seconds):
    """By the moment a call was SENT, never by how long it took."""
    edge = first_sent + initial_seconds
    return ([c for c in calls if c["sent"] < edge], [c for c in calls if c["sent"] >= edge])


def verdicts(phases, contract=CONTRACT, agents=None):
    """{phase: PASS|FAIL} for the phases with a limit. A phase without calls is no PASS."""
    mixed = contract["mixed_load"]
    limits = {"single_command": contract["single_light_command_p95_ms"],
              "initial": mixed["initial_phase_p95_ms"], "normal": mixed["normal_phase_p95_ms"],
              "sustained": mixed["normal_phase_p95_ms"], "same_host": mixed["normal_phase_p95_ms"],
              "recovery": mixed["normal_phase_p95_ms"], "soak": mixed["normal_phase_p95_ms"]}
    result = {}
    for name, row in phases.items():
        if name in limits:
            result[name] = ("PASS" if row["calls"] and not row["failed"] and row["p95_ms"] <= limits[name]
                            else "FAIL")
        elif row.get("must_not_fail"):
            result[name] = "PASS" if row["calls"] and not row["failed"] else "FAIL"
    return result


def acceptance_verdicts(phases, *, tree_clean, soak_requested, samples_count, contract=CONTRACT):
    """Apply source and soak evidence requirements to the ordinary phase verdicts."""
    result = verdicts(phases)
    result["source_clean"] = "PASS" if tree_clean else "FAIL"
    if soak_requested:
        soak = phases.get("soak", {})
        required = contract["soak_seconds"]
        duration = soak.get("duration_seconds", 0)
        result["soak_contract"] = ("PASS" if duration >= required and samples_count >= 10 else "FAIL")
    return result


class Fixture:
    def __init__(self, stack, address, agents, report):
        self.run = _runner()
        self.report = report
        self.address = address
        self.root = Path(tempfile.mkdtemp(prefix="drlink-mcp-acceptance-", dir="/tmp")).resolve()
        stack.callback(shutil.rmtree, self.root, True)
        self.names = self.run.managed_names(agents)
        self.hosts = self.names[:30]
        self.processes = {}
        self.samples = []
        self.writes = []
        self._ids = iter(range(10, 10 ** 9))
        self._id_lock = threading.Lock()
        self._start(stack)

    def _start(self, stack):
        from drlink_control_plane import ControlPlane
        import product_fixtures  # noqa: E402,F401
        import drlink_v24 as v24
        run, root = self.run, self.root
        native = ROOT / "lib/native" / run.TARGET
        plane = ControlPlane(str(root))
        try:
            self.database = str(Path(plane.db_file).resolve())
            callers = [run.IDENTITY] + ["%s-%d" % (run.IDENTITY, i) for i in range(1, CALLERS)]
            self.limited = (run.IDENTITY + "-limited", run.IDENTITY + "-neighbour")
            for name in (*callers, *self.limited):
                plane.set_ai_principal(name, enabled=True)
                plane.conn.execute("UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name=?",
                                   (name,))
            plane.conn.commit()
            v24.set_permission_object(plane, "perf-read-only",
                                      permissions=["host-info", "file-read", "command-exec"], oneshot=True)
            tokens = {name: plane.rotate_ai_credential(name)["token"] for name in (*callers, *self.limited)}
            # Every host has the caller whose rule names it.
            self.tokens = {name: tokens[callers[i % CALLERS]] for i, name in enumerate(self.names)}
            self.limited = [tokens[name] for name in self.limited]
            with plane.batch():
                roots, record = run.start_signed_fixtures(root, plane, self.names, callers)
        finally:
            plane.close()
        self.files, self.large = {}, {}
        for i, name in enumerate(self.hosts):
            for store, size in ((self.files, LIGHT_BYTES), (self.large, LARGE_BYTES)):
                data = (hashlib.sha256(("%s-%d" % (name, size)).encode()).digest() * (size // 32 + 1))[:size]
                path = roots[i] / "workspace" / ("payload-%d.bin" % size)
                path.write_bytes(data)
                store[name] = (str(path), hashlib.sha256(data).hexdigest())
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        control = root / "control.sock"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DRLINK_", "FRP_"))}
        env.update(DRLINK_TEST_ROOT=str(root), DRLINK_MCP_ROOT=str(root), DRLINK_MCP_LISTEN="127.0.0.1",
                   DRLINK_MCP_PORT=str(self.port), DRLINK_MCP_CONTROL_SOCKET=str(control),
                   DRLINK_MCP_CONTROL_PROGRAM=str(ROOT / "lib/drlink_mcp_control.py"),
                   DRLINK_MCP_NATIVE_PUBLIC_URL="https://mcp-acceptance.example.invalid/mcp",
                   DRLINK_MCP_RUNTIME="rust",
                   DRLINK_MCP_NATIVE_LIBRARY=str(native / "libdrlink_mcp_runtime.so"),
                   DRLINK_MCP_SERVER_EXEC_USER=pwd.getpwuid(os.geteuid()).pw_name,
                   PYTHONDONTWRITEBYTECODE="1")
        fixture = str(ROOT / "tests/mcp-acceptance-egress-fixture.py")
        for kind in ("http", "tcp"):
            self._spawn(stack, "egress-" + kind, [sys.executable, "-B", fixture, "gateway", kind,
                                                  str(root), self.address], env)
            self._await(root / ("egress-%s-ready.json" % kind), "egress-" + kind)
        groups = 8 if len(self.names) > 30 else 4
        started = run.launch_signed_fixtures(root, roots, record, env, stack, self.names, groups, 25000,
                                             self.report)
        self.agents = {k: v for k, v in started.items() if k != "management"}
        self.processes["management"] = started["management"]
        self.env = env
        self.fixture = fixture
        # The MCP service starts last: its first request is the first of the mixed load, except
        # for the two that show that the fixture is authorized and that a denial is a denial.
        self._spawn(stack, "mcp", [str(native / "drlink-mcp-server")], env)
        for _ in range(200):
            if self.processes["mcp"].poll() is not None:
                raise RuntimeError("the MCP server did not start: " + self._tail("mcp"))
            with contextlib.suppress(OSError):
                if self._http("GET", "/healthz")[0] == 200:
                    break
            time.sleep(.05)
        else:
            raise RuntimeError("the MCP server is not ready")

    def _tail(self, name):
        return (self.root / (name + ".log")).read_text(errors="replace")[-2000:]

    def _spawn(self, stack, name, argv, env):
        log = stack.enter_context((self.root / (name + ".log")).open("wb"))
        proc = subprocess.Popen(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        self.processes[name] = proc
        stack.callback(self._stop, name)
        return proc

    def _stop(self, name):
        if name in self.report.get("processes_at_the_end", {}):
            return  # stopped by the measurement itself; that is its end
        proc = self.processes[name]
        alive = proc.poll() is None
        if alive:
            proc.terminate()
        try:
            proc.wait(timeout=40)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            alive = False
        self.report.setdefault("processes_at_the_end", {})[name] = (
            "running until stopped" if alive else "ENDED OR KILLED")

    def _await(self, path, name):
        for _ in range(600):
            if self.processes[name].poll() is not None:
                raise RuntimeError("%s did not start: %s" % (name, self._tail(name)))
            if path.is_file():
                return
            time.sleep(.05)
        raise RuntimeError("%s is not ready" % name)

    def _http(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=CLIENT_TIMEOUT)
        try:
            conn.request(method, path, body=body, headers={**(headers or {}), "Connection": "close"})
            with conn.getresponse() as response:
                return response.status, response.read()
        finally:
            conn.close()

    def call(self, name, arguments, check, source=None, token=None):
        """One tools/call on a connection of its own; {sent, ms, ok, error}."""
        with self._id_lock:
            number = next(self._ids)
        source = source or "198.18.%d.%d" % (number % 4, number % 61 + 1)
        body = json.dumps({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {
            "name": name, "arguments": arguments,
            "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL,
                      "io.modelcontextprotocol/clientCapabilities": {}}}}).encode()
        sent = time.monotonic()
        error = None
        try:
            status, raw = self._http("POST", "/mcp", body, {
                "Content-Type": "application/json", "Authorization": "Bearer " + (token or self.tokens[arguments["endpoint"]]),
                "MCP-Protocol-Version": PROTOCOL, "Mcp-Method": "tools/call", "Mcp-Name": name,
                "X-Forwarded-For": source})
            ended = time.monotonic()
            reply = json.loads(raw) if raw else {}
            if status == 429:
                error = "refused_rate"
            elif (reply.get("error") or {}).get("code") == -32001:
                error = "refused_busy"
            elif status != 200:
                error = "http_%d" % status
            elif reply.get("id") != number or "error" in reply:
                error = "rpc_%s" % (reply.get("error") or {}).get("code", "answer")
            else:
                error = check(reply["result"])
        except (OSError, http.client.HTTPException, ValueError) as exc:
            ended = time.monotonic()
            error = type(exc).__name__
        return {"sent": sent, "ms": (ended - sent) * 1000, "ok": error is None, "error": error}

    def read(self, host, store=None):
        path, digest = (self.files if store is None else store)[host]

        def check(result):
            import base64
            content = (result.get("structuredContent") or {}).get("content_b64")
            if result.get("isError") or not content:
                return "tool_error"
            return None if hashlib.sha256(base64.b64decode(content)).hexdigest() == digest else "wrong_content"
        return self.call("read_file", {"endpoint": host, "path": path}, check)

    def execute(self, host, command):
        def check(result):
            if result.get("isError"):
                return "tool_error"
            return None if "mcp-acceptance" in json.dumps(result.get("content")) else "wrong_output"
        return self.call("exec", {"endpoint": host, "command": command + " echo mcp-acceptance"}, check)

    def one_identity(self):
        """More requests of one AI Identity than it may send in a minute, next to another one at the same addresses."""
        def check(result):
            # A refusal of any other kind is no success of a neighbour that nobody refused for its rate.
            return "tool_error" if result.get("isError") else None

        def one(i, token):
            return self.call("get_host", {"endpoint": self.hosts[0]}, check, "198.51.100.%d" % (7 + i % 2), token)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            rows = list(pool.map(lambda i: one(i, self.limited[0]), range(IDENTITY_LIMIT_PER_MINUTE)))
        after = [one(i, self.limited[0]) for i in range(10)]
        neighbour = [one(i, self.limited[1]) for i in range(150)]
        refused = [sum(r["error"] == "refused_rate" for r in part) for part in (rows, after, neighbour)]
        return {"sent": len(rows) + len(after), "refused_before_the_limit": refused[0], "refused": refused[1],
                "answered_before_the_limit": sum(r["ok"] for r in rows), "limit": len(rows), "sent_after": len(after),
                "neighbour_sent": len(neighbour), "neighbour_refused": refused[2],
                "neighbour_answered": sum(r["ok"] for r in neighbour),
                "neighbour_errors": sorted({r["error"] for r in neighbour if r["error"]})}

    def denied(self):
        """A path of another host: denied during the load as well."""
        def check(result):
            return None if result.get("isError") else "NOT_DENIED"
        return self.call("read_file", {"endpoint": self.names[1], "path": self.files[self.names[0]][0]}, check)

    # --- load ---------------------------------------------------------------
    def start_egress_load(self, stack):
        self._spawn(stack, "egress-load", [sys.executable, "-B", self.fixture, "load", str(self.root), "-"],
                    self.env)
        self._await(self.root / "egress-load-ready.json", "egress-load")

    def waves(self, seconds, hosts=None, every=None, until_calls=None):
        """Waves of 30 calls sent at the same moment, one denied call in each."""
        mixed, hosts = CONTRACT["mixed_load"]["concurrent_ai_commands"], hosts or self.hosts
        calls, refused = [], []
        end = time.monotonic() + seconds
        with concurrent.futures.ThreadPoolExecutor(max_workers=mixed + 1) as pool:
            while time.monotonic() < end:
                began = time.monotonic()
                barrier = threading.Barrier(mixed + 1)

                def one(i):
                    barrier.wait(timeout=30)
                    return self.denied() if i == mixed else self.read(hosts[i % len(hosts)])
                rows = list(pool.map(one, range(mixed + 1)))
                calls.extend(rows[:mixed])
                refused.append(rows[mixed])
                if every:
                    time.sleep(max(0.0, every - (time.monotonic() - began)))
        return calls, refused

    def closed_loop(self, clients, seconds):
        """`clients` callers without a pause between their calls."""
        calls, lock = [], threading.Lock()
        end = time.monotonic() + seconds

        def client(i):
            turn = i
            while time.monotonic() < end:
                row = self.read(self.hosts[turn % len(self.hosts)])
                turn += 7
                with lock:
                    calls.append(row)
                if row["error"] in REFUSED:
                    time.sleep(1.0)  # as the refusal asks
        threads = [threading.Thread(target=client, args=(i,)) for i in range(clients)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return calls

    # --- resources ----------------------------------------------------------
    def measure(self):
        row = {"at": round(time.monotonic(), 1)}
        for name in ("mcp", "management", "egress-http", "egress-tcp"):
            value = self.run.sample(self.processes[name].pid, self.database)
            row[name] = {k: value[k] for k in ("cpu_seconds", "pss_kib", "threads", "fds")}
        self.samples.append(row)
        return row

    def sampler(self, stack, interval):
        stop = threading.Event()

        def loop():
            while not stop.wait(interval):
                with contextlib.suppress(OSError, StopIteration):
                    self.measure()
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        stack.callback(lambda: (stop.set(), thread.join(timeout=30)))

    def watch_host(self, stack):
        """The disk and processor of the host, apart from the product.

        A small write of its own, ten times a second, on the file system of the database. When it takes long, the
        storage of the host stood still for everybody. It explains a result and never changes one.
        """
        stop = threading.Event()

        def loop():
            with (self.root / "host-probe").open("wb", buffering=0) as probe:
                while not stop.wait(.1):
                    began = time.monotonic()
                    probe.write(b"x" * 4096)
                    os.fdatasync(probe.fileno())
                    self.writes.append((began, (time.monotonic() - began) * 1000))
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        stack.callback(lambda: (stop.set(), thread.join(timeout=30)))

    def host_since(self, began, before):
        times = [ms for at, ms in self.writes if at >= began]
        spent = [b - a for a, b in zip(before, host_cpu())]
        total = max(1, sum(spent))
        return {"write_p50_ms": percentile(times, .5) if times else None,
                "write_max_ms": round(max(times), 1) if times else None,
                "writes_over_500_ms": sum(ms > 500 for ms in times),
                "slow_writes_at_s": [[round(at - began, 1), round(ms)] for at, ms in self.writes
                                     if at >= began and ms > 500][:200],
                "cpu_percent": round(100 * (total - spent[3] - spent[4]) / total, 1),
                "waiting_for_disk_percent": round(100 * spent[4] / total, 1)}

    def queue_times(self):
        with contextlib.closing(sqlite3.connect("file:%s?mode=ro" % self.database, uri=True)) as db:
            rows = db.execute("SELECT queue_ms, run_ms, total_ms, status FROM ai_jobs").fetchall()
            unfinished = db.execute("SELECT created_at, claimed_at, updated_at, status, queue_ms, run_ms FROM ai_jobs "
                                    "WHERE status <> 'done' ORDER BY created_at LIMIT 100").fetchall()
            states = dict(db.execute("SELECT status, count(*) FROM ai_jobs GROUP BY status").fetchall())
            audit = dict(db.execute("SELECT result, count(*) FROM ai_activity GROUP BY result").fetchall())
        done = [r for r in rows if r[3] == "done"]
        return {"jobs": states, "audit_rows": audit, "unfinished": unfinished, **{
            name: {"p50_ms": percentile([r[i] or 0 for r in done], .5),
                   "p95_ms": percentile([r[i] or 0 for r in done], .95),
                   "p99_ms": percentile([r[i] or 0 for r in done], .99)}
            for i, name in enumerate(("waiting_for_the_agent", "claimed_until_answered", "queued_until_answered"))}}


def phase(report, fixture, name, calls, began, extra=None):
    before, after = report.setdefault("_marks", {}).get(name), fixture.measure()
    duration_seconds = time.monotonic() - began
    row = summarize(calls, duration_seconds)
    row["duration_seconds"] = round(duration_seconds, 1)
    if before:
        row["cpu_seconds"] = {k: round(after[k]["cpu_seconds"] - before[k]["cpu_seconds"], 2)
                              for k in after if k != "at"}
        row["pss_mib"] = {k: round(after[k]["pss_kib"] / 1024, 1) for k in after if k != "at"}
    row.update(extra or {})
    # When each call failed or was slow, to tell one moment of the host from a fault of the product.
    row["failed_or_slow_at_s"] = [[round(c["sent"] - began, 1), round(c["ms"]), c["error"]] for c in calls
                                  if c["ms"] > 3000 or not (c["ok"] or c["error"] in REFUSED)][:200]
    row["host"] = fixture.host_since(began, report["_cpu"].get(name) or host_cpu())
    report["phases"][name] = row
    print("%-15s %s" % (name, json.dumps({k: row.get(k) for k in (
        "calls", "failed", "errors", "p50_ms", "p95_ms", "p99_ms", "max_ms", "calls_per_second", "host")
        if row.get(k) not in (None, {})})), flush=True)
    return row


def mark(report, fixture, name):
    report.setdefault("_marks", {})[name] = fixture.measure()
    report.setdefault("_cpu", {})[name] = host_cpu()
    return time.monotonic()


def resources(samples):
    """First and last fifth of the run, to see growth."""
    if len(samples) < 10:
        return {}
    fifth = max(2, len(samples) // 5)
    out = {}
    for name in ("mcp", "management", "egress-http", "egress-tcp"):
        for key in ("pss_kib", "fds", "threads"):
            values = [row[name][key] for row in samples]
            early, late = (sorted(part)[len(part) // 2] for part in (values[fifth:2 * fifth], values[-fifth:]))
            out.setdefault(name, {})[key] = {"early": early, "late": late, "max": max(values)}
        took = samples[-1]["at"] - samples[0]["at"]
        out[name]["cpu_percent"] = round(100 * (samples[-1][name]["cpu_seconds"]
                                                - samples[0][name]["cpu_seconds"]) / took, 1)
    return out


def grew(usage):
    """Services whose memory or descriptors kept growing over the run."""
    return sorted("%s %s %d -> %d" % (name, key, row[key]["early"], row[key]["late"])
                  for name, row in usage.items() for key, slack in (("pss_kib", 20480), ("fds", 20))
                  if row[key]["late"] > row[key]["early"] * 1.25 + slack)


def measure(args, report):
    report.update(contract=CONTRACT, agents=args.agents, phases={},
                  head=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                  tree_clean=not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip(),
                  requested_soak_seconds=args.soak, requested_sustained_seconds=args.sustained,
                  host={"cpus": os.cpu_count(), "load_before": os.getloadavg(),
                        "cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo")
                                     if l.startswith("model name")), "")})
    initial_seconds = CONTRACT["mixed_load"]["initial_phase_seconds"]
    with contextlib.ExitStack() as stack:
        fixture = Fixture(stack, args.address, args.agents, report)
        fixture.start_egress_load(stack)
        fixture.sampler(stack, 10 if args.soak else 5)
        fixture.watch_host(stack)
        denied = []

        # Services just started: the mixed load begins.
        first = began = mark(report, fixture, "initial")
        calls, refused = fixture.waves(initial_seconds)
        denied += refused
        first = min(c["sent"] for c in calls)
        initial, late = split_phases(calls, first, initial_seconds)
        phase(report, fixture, "initial", initial, began)

        if args.soak:
            began = mark(report, fixture, "soak")
            calls, refused = fixture.waves(args.soak, every=5.0)
            denied += refused
            phase(report, fixture, "soak", late + calls, began)
        else:
            began = mark(report, fixture, "normal")
            calls, refused = fixture.waves(60)
            denied += refused
            phase(report, fixture, "normal", late + calls, began)

            began = mark(report, fixture, "sustained")
            phase(report, fixture, "sustained", fixture.closed_loop(30, args.sustained), began)

            began = mark(report, fixture, "same_host")
            calls, refused = fixture.waves(30, hosts=fixture.hosts[3:4])
            denied += refused
            phase(report, fixture, "same_host", calls, began)

            # More callers than the Server admits. It may refuse with a retry time, nothing else.
            began = mark(report, fixture, "overload")
            calls = fixture.closed_loop(200, 20)
            busy = sum(c["error"] in REFUSED for c in calls)
            other = [c for c in calls if not c["ok"] and c["error"] not in REFUSED]
            phase(report, fixture, "overload", calls, began,
                  {"refused_with_retry_time": busy, "failed_otherwise": len(other)})

            began = mark(report, fixture, "recovery")
            calls, refused = fixture.waves(30)
            denied += refused
            phase(report, fixture, "recovery", calls, began)
        fixture._stop("egress-load")

        if not args.soak:
            # One at a time, with all Agents connected.
            began = mark(report, fixture, "single_command")
            calls = [fixture.read(fixture.hosts[i % 30]) for i in range(60)]
            phase(report, fixture, "single_command", calls, began)

            # The command's own time is not overhead of MCP.
            began = mark(report, fixture, "slow_command")
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                calls = list(pool.map(lambda i: fixture.execute(fixture.hosts[i], "sleep %d;" % SLOW_SECONDS),
                                      range(20)))
            row = phase(report, fixture, "slow_command", calls, began, {"must_not_fail": True})
            row["command_ms"] = SLOW_SECONDS * 1000
            row["overhead_ms"] = {k: percentile([c["ms"] - SLOW_SECONDS * 1000 for c in calls], p)
                                  for k, p in (("p50", .5), ("p95", .95), ("p99", .99))}

            began = mark(report, fixture, "file_transfer")
            calls = [fixture.read(fixture.hosts[i % 30], fixture.large) for i in range(20)]
            row = phase(report, fixture, "file_transfer", calls, began, {"must_not_fail": True})
            row["bytes_each"] = LARGE_BYTES

        report["one_identity"] = fixture.one_identity()
        report["denied_during_load"] = {"calls": len(denied), "denied": sum(c["ok"] for c in denied)}
        rows = json.loads((fixture.root / "egress-load.json").read_text())
        report["egress"] = {kind: summarize([{"ms": r[2], "ok": r[3] is None, "error": r[3]}
                                             for r in rows if r[1] == kind])
                            for kind in ("http", "tcp", "http-denied")}
        print("egress          " + json.dumps(report["egress"]), flush=True)
        report["jobs"] = fixture.queue_times()
        report["resources"] = resources(fixture.samples)
        report["growing"] = grew(report["resources"])
        report["errors_in_logs"] = {
            name: sum(word in line for line in (fixture.root / (name + ".log")).read_text(errors="replace").splitlines()
                      for word in ("Traceback", "internal error", "dispatched job error"))
            for name in ("mcp", "management", "egress-http", "egress-tcp")}
    report.pop("_marks", None)
    report.pop("_cpu", None)
    report["host"]["load_after"] = os.getloadavg()
    result = acceptance_verdicts(report["phases"], tree_clean=report["tree_clean"],
                                 soak_requested=args.soak, samples_count=len(fixture.samples))
    result["denials"] = ("PASS" if report["denied_during_load"]["calls"]
                         and report["denied_during_load"]["calls"] == report["denied_during_load"]["denied"] else "FAIL")
    result["egress"] = "PASS" if all(r["calls"] and not r["failed"] for r in report["egress"].values()) else "FAIL"
    if "overload" in report["phases"]:
        result["overload"] = "FAIL" if report["phases"]["overload"]["failed_otherwise"] else "PASS"
    one = report["one_identity"]
    result["identity_limit"] = identity_limit_verdict(one)
    if args.soak:
        # Only an even load shows a leak. The phases of a run differ (overload, large files); there it is a figure.
        result["resources"] = "FAIL" if report["growing"] else "PASS"
    result["services"] = ("PASS" if all(v == "running until stopped"
                                        for v in report["processes_at_the_end"].values()) else "FAIL")
    result["logs"] = "FAIL" if any(report["errors_in_logs"].values()) else "PASS"
    report["not_measured"] = {"100 Agents that each publish SSH": "NOT_RUN: the Agents of this load have an identity and "
                              "AI Access, no published port. tests/test-allocator.py covers an exhausted range only."}
    report["verdicts"] = result
    report["result"] = "PASS" if all(v == "PASS" for v in result.values()) else "FAIL"
    objective = CONTRACT["long_term_objective_p95_ms"]
    report["long_term_objective_met"] = {k: v["p95_ms"] <= objective for k, v in report["phases"].items()
                                         if k in ("initial", "normal", "soak")}


def identity_limit_verdict(one):
    """The identity at its limit is refused for its rate only, and every call of its neighbour is really answered."""
    return ("PASS" if one["answered_before_the_limit"] == one["limit"] and 0 < one["refused"] <= one["sent_after"]
            and one["neighbour_sent"] and one["neighbour_answered"] == one["neighbour_sent"] else "FAIL")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--address", required=True, help="an IPv4 address that this host has, for the local origin")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--agents", type=int, choices=(30, 100), default=CONTRACT["mixed_load"]["connected_agents"])
    parser.add_argument("--sustained", type=int, default=180, help="seconds with 30 callers without a pause")
    parser.add_argument("--soak", type=int, default=0, help="seconds of mixed load in place of the phases")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("%s exists; a measurement is never overwritten" % args.output)
    report = {"result": "ABORTED"}
    try:
        measure(args, report)
    finally:
        report.pop("_marks", None)
        report.pop("_cpu", None)
        args.output.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print("verdicts        " + json.dumps(report["verdicts"]), flush=True)
    print("MCP_ACCEPTANCE=%s head=%s agents=%d" % (report["result"], report["head"][:12], report["agents"]))
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
