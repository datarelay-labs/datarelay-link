#!/usr/bin/env python3
"""Fixture-only timing wrapper around the real private MCP control adapter."""
import functools
import json
import os
from pathlib import Path
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_control as adapter
from drlink_control_plane import ControlPlane
from drlink_mcp_bridge import MCPBridge
from drlink_control_db import MarkableConnection
import drlink_v24 as v24

local = threading.local()
write_lock = threading.Lock()


def record(name, wall_ns, cpu_ns):
    row = local.spans.setdefault(name, {"count": 0, "wall_ns": 0, "cpu_ns": 0})
    row["count"] += 1
    row["wall_ns"] += wall_ns
    row["cpu_ns"] += cpu_ns


class ObservedLock:
    """Measure the real lock without changing its admission or release."""
    def __init__(self, lock):
        self.lock = lock

    def __enter__(self):
        active = hasattr(local, "spans")
        start = time.perf_counter_ns()
        cpu = time.thread_time_ns()
        result = self.lock.__enter__()
        if active:
            record("bridge_lock_wait_" + getattr(local, "stage", "other"),
                   time.perf_counter_ns() - start, time.thread_time_ns() - cpu)
        return result

    def __exit__(self, *args):
        return self.lock.__exit__(*args)


def observe(owner, name):
    original = getattr(owner, name)

    @functools.wraps(original)
    def measured(*args, **kwargs):
        if not hasattr(local, "spans"):
            return original(*args, **kwargs)
        start = time.perf_counter_ns()
        cpu = time.thread_time_ns()
        previous = getattr(local, "stage", "other")
        local.stage = name
        try:
            result = original(*args, **kwargs)
            if name == "enqueue_ai_job":
                local.job = {"id": result, "enqueue_start": start,
                             "enqueue_return": time.perf_counter_ns()}
            elif name == "consume_ai_job_result" and getattr(local, "job", None) is not None:
                local.job.update(consume_start=start, consume_return=time.perf_counter_ns())
            return result
        finally:
            record(name, time.perf_counter_ns()-start, time.thread_time_ns()-cpu)
            local.stage = previous

    setattr(owner, name, measured)


def main():
    if len(sys.argv)!=5 or sys.argv[1]!="--socket" or sys.argv[3]!="--root":
        raise SystemExit("fixture arguments required")
    root = Path(sys.argv[4]).resolve()
    if (os.geteuid()==0 or not root.name.startswith("drlink-nra-mcp-")
            or root.parent != Path("/tmp").resolve()
            or root.stat().st_uid != os.geteuid()
            or os.environ.get("DRLINK_TEST_ROOT") != str(root)
            or Path(sys.argv[2]).parent != root):
        raise SystemExit("profile adapter requires its private disposable fixture")
    with (root/"control-profile.jsonl").open("x", buffering=1) as output:
        for owner, names in (
            (MCPBridge, ("authenticate","_authorize","_dispatch_endpoint","_await_job_result","call_tool")),
            (ControlPlane, ("authenticate_principal","_touch_principal","enqueue_ai_job",
                            "get_ai_job","consume_ai_job_result","record_ai_activity")),
        ):
            for name in names:
                observe(owner,name)
        for name in ("authorize_ai_capability_v24", "evaluate_ai_access_v24",
                     "_ai_rule_permissions", "_matched_ai_rule_rows", "_path_scopes_for_rules",
                     "ai_authorization_references", "ai_authorization_valid_until"):
            observe(v24, name)
        execute = MarkableConnection.execute

        def observed_execute(conn, sql, *args, **kwargs):
            if not hasattr(local, "spans"):
                return execute(conn, sql, *args, **kwargs)
            stage = getattr(local, "stage", "other")
            verb = sql.lstrip().split(None, 1)[0].upper() if sql.strip() else "OTHER"
            if verb not in ("SELECT", "UPDATE", "INSERT", "DELETE", "BEGIN",
                            "COMMIT", "ROLLBACK", "PRAGMA"):
                verb = "OTHER"
            start = time.perf_counter_ns()
            cpu = time.thread_time_ns()
            try:
                return execute(conn, sql, *args, **kwargs)
            finally:
                record("sql_" + stage + "_" + verb,
                       time.perf_counter_ns()-start, time.thread_time_ns()-cpu)

        MarkableConnection.execute = observed_execute
        init = MCPBridge.__init__

        @functools.wraps(init)
        def observed_init(bridge, *args, **kwargs):
            init(bridge, *args, **kwargs)
            bridge._lock = ObservedLock(bridge._lock)

        MCPBridge.__init__ = observed_init
        original = adapter._dispatch

        def dispatch(bridge, request):
            local.spans = {}
            local.job = None
            start = time.perf_counter_ns()
            cpu = time.thread_time_ns()
            try:
                return original(bridge,request)
            finally:
                row = {"op":request.get("op"),"wall_ns":time.perf_counter_ns()-start,
                       "cpu_ns":time.thread_time_ns()-cpu,"spans":local.spans}
                if local.job is not None:
                    row["job_timeline"] = {**local.job, "control_start": start,
                                           "control_return": time.perf_counter_ns()}
                del local.spans, local.job
                # Job IDs are private synthetic join keys, stripped by the
                # driver before export. No credentials, operands or payload.
                with write_lock:
                    output.write(json.dumps(row,separators=(",",":"))+"\n")

        adapter._dispatch = dispatch
        return adapter.main()


if __name__ == "__main__":
    raise SystemExit(main())
