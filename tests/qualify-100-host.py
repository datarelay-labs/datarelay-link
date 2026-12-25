#!/usr/bin/env python3
"""Measure the management plane at 1, 10, 50 and 100 Managed Hosts.

Everything runs on loopback in a temporary directory: the real MCP Bridge, the
real Web service and the real Agent job loop, each in its own process, against
one SQLite database. The Hosts are virtual, so this proves state scale and
saturation, not real Agent platforms or real traffic.

    python3 tests/qualify-100-host.py --out result.json
    python3 tests/qualify-100-host.py --hosts 100 --seconds 60 --out result.json

The database starts with a history of 200000 audit events (--history), because a cost
that grows with the history does not show in an empty one.

It exits non-zero when any request fails, an answer comes from the wrong Host,
a configuration change or audit event is lost, or the database is damaged.
Latency and CPU are reported, not judged: the roadmap freezes limits only from
measurements on the reference hardware.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_mcp_accounts as MCP  # noqa: E402
import drlink_runtime_policy as RP  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_db import db_path  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_mcp_bridge import MCP_CALLS_PER_MINUTE  # noqa: E402
from drlink_v30_audit import (  # noqa: E402
    AuditIngestor, DurableAuditSpool, build_access_decision_event, default_access_spool_root,
)

MCP_USERS = 4
WEB_SESSIONS = 4
AUDIT_EVENTS_PER_SECOND = 50
MCP_PACE_SECONDS = 60.0 / MCP_CALLS_PER_MINUTE * 1.05
PASSWORD = "Qualify-Only-1"


# -- server roles -----------------------------------------------------------


def _announce(**fields) -> None:
    print(json.dumps(fields), flush=True)


def role_bridge(root: str) -> None:
    import drlink_mcp_bridge as bridge_module

    bridge = bridge_module.MCPBridge(root=root, auto_agents=False)
    server = bridge_module.ThreadingHTTPServer(("127.0.0.1", 0), bridge_module.make_handler(bridge))
    bridge.listen_port = server.server_address[1]
    _announce(port=bridge.listen_port, resource=bridge.canonical_resource())
    server.serve_forever()


def role_web(root: str) -> None:
    from drlink_web_service import create_server

    server = create_server(root=root, listen="127.0.0.1", port=0, static_root=str(ROOT / "web/dist"))
    _announce(port=int(server.server_address[1]))
    server.serve_forever()


def role_agents(url: str) -> None:
    from drlink_ai_agent import AgentLoop

    tokens = json.loads(sys.stdin.readline())
    for index, token in enumerate(tokens):
        # Real Hosts do not poll in step with each other.
        def run(token=token, delay=2.0 * index / max(1, len(tokens))):
            time.sleep(delay)
            AgentLoop(url, token).run()

        threading.Thread(target=run, daemon=True).start()
    _announce(started=len(tokens))
    threading.Event().wait()


class Process:
    def __init__(self, name: str, *args: str, stdin: str = ""):
        self.name = name
        self.proc = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--role", name, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL if name == "web" else None,
            text=True,
        )
        if stdin:
            self.proc.stdin.write(stdin + "\n")
            self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("%s did not start" % name)
        self.info = json.loads(line)

    def cpu_seconds(self) -> float:
        fields = Path("/proc/%d/stat" % self.proc.pid).read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")

    def rss_mib(self) -> float:
        for line in Path("/proc/%d/status" % self.proc.pid).read_text().splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
        return 0.0

    def stop(self) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


# -- measurement ------------------------------------------------------------


class Samples:
    def __init__(self):
        self.lock = threading.Lock()
        self.ms = defaultdict(list)
        self.errors = defaultdict(list)

    def run(self, name, call):
        start = time.perf_counter()
        try:
            call()
        except Exception as exc:  # every failure is a result here
            with self.lock:
                self.errors[name].append("%s: %s" % (type(exc).__name__, str(exc)[:200]))
            return
        with self.lock:
            self.ms[name].append((time.perf_counter() - start) * 1000)

    def report(self):
        out = {}
        for name in sorted(set(self.ms) | set(self.errors)):
            values = sorted(self.ms[name])

            def at(share):
                return round(values[min(len(values) - 1, int(len(values) * share))], 1) if values else None

            out[name] = {
                "ok": len(values),
                "failed": len(self.errors[name]),
                "p50_ms": at(0.50),
                "p95_ms": at(0.95),
                "max_ms": at(1.0),
            }
            if self.errors[name]:
                out[name]["errors"] = sorted(set(self.errors[name]))[:5]
        return out


def seed(root: str, hosts: int) -> list[str]:
    from drlink_web_auth import WebAuthService

    with WebAuthService(root) as auth:
        auth.create_first_admin(username="admin", password=PASSWORD)
    plane = ControlPlane(root)
    try:
        names = ["host-%03d" % index for index in range(hosts)]
        for name in names:
            plane.upsert_client("client-%s" % name, label=name)
        v24.set_permission_object(plane, "operate", permissions=["host-info", "command-exec"], oneshot=True)
        v24.set_network_group(plane, "all-hosts", members=names, oneshot=True)
        for index in range(MCP_USERS):
            user = "user-%d" % index
            MCP.create_account(plane, user)
            v24.set_ai_access_rule(
                plane, "%s-operate" % user, mode="whitelist", source=user, destination="all-hosts",
                permission="operate", enabled=True, oneshot=True,
            )
        # A representative rule set: one Remote Access rule for each Host.
        v24.set_network_object(plane, "office", type="ip", value="10.0.0.5", oneshot=True)
        v24.set_service_object(plane, "ssh", type="tcp", port=22, oneshot=True)
        for name in names:
            v24.set_access_rule(
                plane, "remote", "ssh-%s" % name, mode="whitelist", source="office",
                destination=name, service="ssh", enabled=True, oneshot=True,
            )
        return names
    finally:
        plane.close()


def seed_history(root: str, events: int) -> None:
    """Copy real events until the audit history has the given size."""
    if not events:
        return
    spool = DurableAuditSpool(default_access_spool_root("remote", root), "remote-access")
    spool.enqueue(build_access_decision_event(
        source="remote-access", event_type="remote.connect", result="ALLOW",
        resource_type="managed-host", resource_id="host-000",
        source_meta={"ip": "10.0.0.5"}, destination_meta={"host": "host-000", "port": 22},
    ))
    plane = ControlPlane(root)
    try:
        AuditIngestor(plane.conn, spool).ingest()
        columns = [row[1] for row in plane.conn.execute("PRAGMA table_info(audit_events)") if row[1] != "id"]
        changed = {
            "event_id": "'history-' || n",
            "source_sequence": "NULL",
            "occurred_at": "strftime('%Y-%m-%dT%H:%M:%SZ', '2026-01-01', '+' || n || ' minutes')",
            "timestamp": "strftime('%Y-%m-%dT%H:%M:%SZ', '2026-01-01', '+' || n || ' minutes')",
        }
        plane.conn.execute(
            "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < ?) "
            "INSERT INTO audit_events(%s) SELECT %s FROM c, "
            "(SELECT * FROM audit_events WHERE event_type = 'remote.connect' LIMIT 1)" % (
                ",".join(columns), ",".join(changed.get(name, name) for name in columns)),
            (events - 1,),
        )
        plane.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        plane.close()


def sign_in(root: str, resource: str) -> list[str]:
    plane = ControlPlane(root)
    try:
        plane.conn.execute("UPDATE ai_principals SET credential_status = 'verified' WHERE kind = 'mcp-account'")
        return [
            plane.issue_oauth_access_token(
                principal_id=plane.get_principal("user-%d" % index)["id"], client_id="qualify", resource=resource
            )["access_token"]
            for index in range(MCP_USERS)
        ]
    finally:
        plane.close()


def http_json(port: int, method: str, path: str, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        raw = None if body is None else json.dumps(body).encode()
        base = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        conn.request(method, path, body=raw, headers={**base, **(headers or {})})
        response = conn.getresponse()
        payload = response.read()
        if response.status != 200:
            raise RuntimeError("HTTP %d %s" % (response.status, payload[:160]))
        return json.loads(payload), dict(response.getheaders())
    finally:
        conn.close()


def call_tool(port: int, token: str, name: str, arguments: dict) -> str:
    version = "2026-07-28"
    body = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": name, "arguments": arguments,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    }
    headers = {
        "Authorization": "Bearer " + token, "MCP-Protocol-Version": version,
        "Mcp-Method": "tools/call", "Mcp-Name": name,
    }
    payload, _ = http_json(port, "POST", "/mcp", body, headers)
    if "result" not in payload or payload["result"].get("isError"):
        raise RuntimeError(json.dumps(payload)[:200])
    return payload["result"]["content"][0]["text"]


def measure(hosts: int, seconds: float, history: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="drlink-qualify-") as root:
        names = seed(root, hosts)
        seed_history(root, history)
        plane = ControlPlane(root)
        tokens = [plane.issue_agent_credential(row["id"], rotate=True) for row in plane.connected_clients()]
        plane.close()
        if len(tokens) != hosts or not all(tokens):
            raise RuntimeError("not every virtual Host got an Agent credential")
        started = []
        try:
            started.append(bridge := Process("bridge", "--root", root))
            started.append(web := Process("web", "--root", root))
            agents = Process(
                "agents", "--url", "http://127.0.0.1:%d" % bridge.info["port"], stdin=json.dumps(tokens)
            )
            started.append(agents)
            return run_load(root, names, bridge, web, agents, seconds, history)
        finally:
            for process in reversed(started):
                process.stop()


def run_load(root, names, bridge, web, agents, seconds, history) -> dict:
    users = sign_in(root, bridge.info["resource"])
    sessions = []
    for _ in range(WEB_SESSIONS):
        _, headers = http_json(
            web.info["port"], "POST", "/api/v1/auth/login", {"username": "admin", "password": PASSWORD}
        )
        sessions.append({"Cookie": headers["Set-Cookie"].split(";", 1)[0]})
    time.sleep(3)
    idle = min(10.0, seconds)
    before = bridge.cpu_seconds()
    time.sleep(idle)
    idle_cpu = round((bridge.cpu_seconds() - before) / idle * 100, 1)

    samples = Samples()
    stop = threading.Event()
    counts = {"writes": 0, "audit": 0, "reconnects": 0}

    def mcp_user(index):
        """As fast as one connection may call: the budget, not the machine, sets the pace."""
        rng = random.Random(index)
        turn = 0
        while not stop.is_set():
            stop.wait(MCP_PACE_SECONDS)
            turn += 1
            host = rng.choice(names)
            if turn % 10 == 0:
                def listing():
                    rows = json.loads(call_tool(bridge.info["port"], users[index], "list_hosts", {}))
                    if len(rows) != len(names):
                        raise RuntimeError("list_hosts returned %d Hosts" % len(rows))
                samples.run("mcp.list_hosts", listing)
            elif turn % 2:
                def info():
                    text = call_tool(bridge.info["port"], users[index], "get_host", {"endpoint": host})
                    if json.loads(text)["name"] != host:
                        raise RuntimeError("answer from another Host")
                samples.run("mcp.get_host", info)
            else:
                nonce = "n-%d-%d-%s" % (index, turn, host)
                def execute():
                    text = call_tool(
                        bridge.info["port"], users[index], "exec",
                        {"endpoint": host, "command": "echo %s" % nonce},
                    )
                    if nonce not in text:
                        raise RuntimeError("answer of another call")
                samples.run("mcp.exec", execute)

    def web_user(index):
        port, headers = web.info["port"], sessions[index]
        pages = (
            ("web.overview", "/api/v1/overview"),
            ("web.inventory", "/api/v1/inventory?resource_type=managed-host&limit=50"),
            ("web.search", "/api/v1/search?q=%s" % names[-1]),
            ("web.audit", "/api/v1/audit?category=ACCESS_DECISION"),
            ("web.policies", "/api/v1/policies"),
            ("web.ai_accounts", "/api/v1/ai-accounts"),
        )
        turn = index
        while not stop.is_set():
            name, path = pages[turn % len(pages)]
            turn += 1
            samples.run(name, lambda: http_json(port, "GET", path, None, headers))
            # A person reads a page before opening the next one.
            stop.wait(0.2)

    def writer():
        plane = ControlPlane(root)
        try:
            while not stop.is_set():
                index = counts["writes"]
                samples.run("config.write", lambda: v24.set_network_object(
                    plane, "load-%d" % index, type="ip", value="10.9.%d.%d" % (index // 250, index % 250 + 1),
                    oneshot=True,
                ))
                counts["writes"] += 1
                stop.wait(1.0)
        finally:
            plane.close()

    def decisions():
        """What the gateway and the access plugin do for each connection, and one command."""
        config = Path(root) / "etc/drlink/config.json"
        if not config.exists():
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text(json.dumps({"control_db_file": str(db_path(root))}))
        cache = RP.ControlPlaneCache(config)

        def decide():
            isolated, error, _cfg = cache.open_isolated()
            if isolated is None:
                raise RuntimeError(error)
            try:
                RP.generation_status(isolated, "internet")
            finally:
                isolated.close()

        while not stop.is_set():
            for _ in range(10):
                samples.run("access.decide", decide)
            samples.run("core.open", lambda: ControlPlane(root).close())
            stop.wait(1.0)

    spool = DurableAuditSpool(default_access_spool_root("remote", root), "remote-access")

    def audit_source():
        while not stop.is_set():
            host = names[counts["audit"] % len(names)]
            samples.run("audit.enqueue", lambda: spool.enqueue(build_access_decision_event(
                source="remote-access", event_type="remote.connect", result="ALLOW",
                resource_type="managed-host", resource_id=host,
                source_meta={"ip": "10.0.0.5"}, destination_meta={"host": host, "port": 22},
            )))
            counts["audit"] += 1
            stop.wait(1.0 / AUDIT_EVENTS_PER_SECOND)

    def ingest():
        plane = ControlPlane(root)
        try:
            while True:
                last = stop.is_set()
                samples.run("audit.ingest", lambda: AuditIngestor(plane.conn, spool).ingest())
                if last:
                    break
                stop.wait(1.0)
        finally:
            plane.close()

    def reconnects():
        """Every Host drops and returns at once, twice."""
        plane = ControlPlane(root)
        try:
            for _ in range(2):
                if stop.wait(seconds / 3):
                    return
                for name in names:
                    def flap(name=name):
                        plane.refresh_agent_lifecycle("client-" + name, "disconnected")
                        plane.refresh_agent_lifecycle(
                            "client-" + name, "connected", agent_platform="linux", agent_version="3.0.0"
                        )
                    samples.run("host.reconnect", flap)
                    counts["reconnects"] += 1
        finally:
            plane.close()

    plane = ControlPlane(root)
    revision = plane.current_revision()
    earlier = plane.conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'remote.connect'").fetchone()[0]
    plane.close()
    cpu = {process.name: process.cpu_seconds() for process in (bridge, web, agents)}
    sources = [threading.Thread(target=target, args=args) for target, args in (
        *((mcp_user, (index,)) for index in range(MCP_USERS)),
        *((web_user, (index,)) for index in range(WEB_SESSIONS)),
        (writer, ()), (audit_source, ()), (reconnects, ()), (decisions, ()),
    )]
    collector = threading.Thread(target=ingest)
    start = time.monotonic()
    for thread in (*sources, collector):
        thread.start()
    time.sleep(seconds)
    stop.set()
    for thread in sources:
        thread.join(120)
    collector.join(120)
    elapsed = time.monotonic() - start
    resources = {
        process.name: {
            "cpu_percent_of_one_core": round((process.cpu_seconds() - cpu[process.name]) / elapsed * 100, 1),
            "rss_mib": process.rss_mib(),
        }
        for process in (bridge, web, agents)
    }
    plane = ControlPlane(root)
    try:
        AuditIngestor(plane.conn, spool).ingest()
        stored = plane.conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type = 'remote.connect'"
        ).fetchone()[0]
        calls = plane.conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type = 'ai.tool'").fetchone()[0]
        advanced = plane.current_revision() - revision
        integrity = plane.conn.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        plane.close()
    report = samples.report()
    asked = sum(row["ok"] + row["failed"] for name, row in report.items() if name.startswith("mcp."))
    checks = {
        "no_request_failed": not any(row["failed"] for row in report.values()),
        "every_audit_event_stored": stored - earlier == counts["audit"],
        "every_mcp_call_audited": calls == asked,
        "every_configuration_write_kept": advanced == counts["writes"],
        "database_intact": integrity == "ok",
        "processes_alive": all(process.proc.poll() is None for process in (bridge, web, agents)),
    }
    return {
        "hosts": len(names),
        "seconds": round(elapsed, 1),
        "history_events": history,
        "bridge_idle_cpu_percent": idle_cpu,
        "resources": resources,
        "volume": {**counts, "mcp_calls": asked},
        "operations": report,
        "checks": checks,
        "passed": all(checks.values()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hosts", default="1,10,50,100")
    parser.add_argument("--seconds", type=float, default=30.0)
    parser.add_argument("--history", type=int, default=200000)
    parser.add_argument("--out")
    parser.add_argument("--role", choices=("bridge", "web", "agents"), help=argparse.SUPPRESS)
    parser.add_argument("--root", help=argparse.SUPPRESS)
    parser.add_argument("--url", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.role == "bridge":
        role_bridge(args.root)
    elif args.role == "web":
        role_web(args.root)
    elif args.role == "agents":
        role_agents(args.url)
    if args.role:
        return 0
    head = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    ).stdout.strip()
    result = {
        "head": head or "UNKNOWN",
        "python": platform.python_version(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "load_before": os.getloadavg()[0],
        "virtual_hosts": True,
        "profiles": [],
    }
    for hosts in [int(item) for item in args.hosts.split(",")]:
        profile = measure(hosts, args.seconds, args.history)
        result["profiles"].append(profile)
        print("%3d hosts: %s" % (hosts, "PASS" if profile["passed"] else "FAIL"), flush=True)
        for name, row in profile["operations"].items():
            print("    %-16s ok=%-6d failed=%-4d p50=%s ms p95=%s ms max=%s ms %s" % (
                name, row["ok"], row["failed"], row["p50_ms"], row["p95_ms"], row["max_ms"],
                "; ".join(row.get("errors", []))[:300],
            ))
        print("    checks %s" % json.dumps(profile["checks"]))
        print("    bridge idle %s%%; under load %s" % (
            profile["bridge_idle_cpu_percent"], json.dumps(profile["resources"])))
    result["passed"] = all(profile["passed"] for profile in result["profiles"])
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    print("QUALIFY_100_HOST=%s" % ("PASS" if result["passed"] else "FAIL"))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
