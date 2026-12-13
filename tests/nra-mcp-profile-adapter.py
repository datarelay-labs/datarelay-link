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

local = threading.local()
write_lock = threading.Lock()


def observe(owner, name):
    original = getattr(owner, name)

    @functools.wraps(original)
    def measured(*args, **kwargs):
        if not hasattr(local, "spans"):
            return original(*args, **kwargs)
        start = time.perf_counter_ns()
        cpu = time.thread_time_ns()
        try:
            return original(*args, **kwargs)
        finally:
            row = local.spans.setdefault(name, {"count":0,"wall_ns":0,"cpu_ns":0})
            row["count"] += 1
            row["wall_ns"] += time.perf_counter_ns()-start
            row["cpu_ns"] += time.thread_time_ns()-cpu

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
        original = adapter._dispatch

        def dispatch(bridge, request):
            local.spans = {}
            start = time.perf_counter_ns()
            cpu = time.thread_time_ns()
            try:
                return original(bridge,request)
            finally:
                row = {"op":request.get("op"),"wall_ns":time.perf_counter_ns()-start,
                       "cpu_ns":time.thread_time_ns()-cpu,"spans":local.spans}
                del local.spans
                # No token, principal, paths, arguments or response content.
                with write_lock:
                    output.write(json.dumps(row,separators=(",",":"))+"\n")

        adapter._dispatch = dispatch
        return adapter.main()


if __name__ == "__main__":
    raise SystemExit(main())
