#!/usr/bin/env python3
"""LPERF local Egress benchmark runner. No installed services are modified.

The former Python MCP listener benchmark was retired with the Rust Native MCP
replacement. Current MCP performance receipts are collected against Rust
separately; this runner measures isolated Egress behavior only.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EGRESS = ROOT / "tests" / "run-egress-benchmark.py"


def _integers(text: str, maximum: int) -> list[int]:
    try:
        values = [int(x) for x in text.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected comma-separated integers") from exc
    if not values or len(values) > 9 or any(x < 1 or x > maximum for x in values):
        raise argparse.ArgumentTypeError("each value must be 1..%d (up to 9 entries)" % maximum)
    return values


def _git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=10
    )
    return result.stdout.strip() if result.returncode == 0 else "UNKNOWN"


def _mem_total_kib() -> int | None:
    try:
        match = re.search(r"^MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)
        return int(match.group(1)) if match else None
    except OSError:
        return None


def _execute(name: str, command: list[str], env: dict[str, str], dest: Path, timeout: int) -> dict:
    start = time.monotonic()
    outcome = {"name": name, "argv": command, "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        proc = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)
        stdout, stderr, rc = proc.stdout, proc.stderr, proc.returncode
        outcome["returncode"] = rc
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        outcome["returncode"] = 124
        outcome["timed_out"] = True
    outcome["elapsed_s"] = round(time.monotonic() - start, 3)
    (dest / (name + ".stdout.log")).write_text(stdout)
    (dest / (name + ".stderr.log")).write_text(stderr)
    output = stdout + "\n" + stderr
    outcome["metrics"] = dict(re.findall(r"^([A-Z0-9_]+)=(.+)$", output, re.M))
    outcome["status"] = "PASS_LOCAL" if outcome["returncode"] == 0 and "PERFORMANCE_BENCHMARK=PASS" in output else "FAILED"
    outcome["topology"] = "disposable loopback gateway+origin; stub DNS/connect"
    return outcome


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("egress",), default="egress")
    parser.add_argument("--egress-connections", type=lambda x: _integers(x, 100), default=[10, 50, 100])
    parser.add_argument("--egress-protocols", choices=("connect", "http", "both"), default="both")
    parser.add_argument("--transfer-kib", type=int, default=128)
    parser.add_argument("--negative-during-load", action="store_true", help="include a denied Egress request during load")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if not (0 <= args.transfer_kib <= 8192 and 10 <= args.timeout <= 900):
        parser.error("transfer/timeout outside bounded safety range")
    dest = args.output_dir.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        parser.error("output directory must be empty, to preserve raw prior evidence")
    report = {
        "source_head": _git("rev-parse", "HEAD"),
        "source_dirty": bool(_git("status", "--porcelain")),
        "source_branch": _git("branch", "--show-current"),
        "host": platform.node(),
        "logical_cpus": os.cpu_count(),
        "mem_total_kib": _mem_total_kib(),
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": args.mode,
        "release_qualified": False,
        "real_user_e2e": "NOT_RUN",
        "results": [],
    }
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    def make_egress(conns: int, protocol: str) -> tuple[list[str], dict[str, str]]:
        cmd = [sys.executable, str(EGRESS), "--concurrency", str(conns),
               "--transfer-kib", str(args.transfer_kib), "--hold-ms", "200",
               "--protocol", protocol]
        if args.negative_during_load:
            cmd.append("--negative-during-load")
        return cmd, env
    protocols = ("connect", "http") if args.egress_protocols == "both" else (args.egress_protocols,)
    for protocol in protocols:
        for n in args.egress_connections:
            cmd, runenv = make_egress(n, protocol)
            report["results"].append(
                _execute("egress_%s_%03d" % (protocol, n), cmd, runenv, dest, args.timeout)
            )
    report["all_local_tests_passed"] = all(x["status"] == "PASS_LOCAL" for x in report["results"])
    report_path = dest / "report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    for x in report["results"]:
        print("%s %s p95=%s elapsed_s=%s" % (
            x["name"], x["status"],
            x["metrics"].get("p95_ms", x["metrics"].get("CONNECT_P95_MS", "n/a")),
            x["elapsed_s"]), flush=True)
    print("LPERF_REPORT=%s" % report_path)
    return 0 if report["all_local_tests_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
