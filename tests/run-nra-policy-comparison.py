#!/usr/bin/env python3
"""Isolated canonical SQLite policy evaluator benchmark, no external I/O.

Runs on a disposable native-host DB, with a pinned read transaction per
evaluation. Counts SQL statements and wall/CPU times. Not gateway throughput.
"""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rules", type=int, default=12)
    parser.add_argument("--iterations", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.rules <= 50 or not 1 <= args.iterations <= 500:
        parser.error("bounded fixture")
    with tempfile.TemporaryDirectory(prefix="nra-policy-") as root:
        plane = ControlPlane(root)
        try:
            v24.set_network_object(plane, "src", type="ip", value="127.0.0.1", oneshot=True)
            v24.set_network_object(plane, "fqdn", type="fqdn", value="allowed.test", oneshot=True)
            v24.set_network_object(plane, "ip", type="ip", value="8.8.4.4", oneshot=True)
            v24.set_service_object(plane, "web", type="tcp", port=443, oneshot=True)
            for i in range(args.rules):
                v24.set_access_rule(plane, "internet", "rule-%02d" % i,
                    mode="whitelist", source="src", destination="fqdn" if i % 2 else "ip",
                    service="web", enabled=True, oneshot=True)
            plane.compile_runtime()
        finally:
            plane.close()
        plane = ControlPlane(root, read_only=True)
        try:
            candidates = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
            expected = candidates if args.rules > 1 else ["8.8.4.4"]
            def evaluate():
                result = plane.evaluate_internet_access(
                    "127.0.0.1", "allowed.test", 443, "https", candidate_ips=candidates)
                assert result["authorized_candidates"] == expected
                assert result["action"] == "ALLOW"
            plane.conn.execute("BEGIN")
            evaluate()
            plane.conn.rollback()
            count = 0
            def trace(_):
                nonlocal count
                count += 1
            plane.conn.set_trace_callback(trace)
            start, cpu = time.perf_counter(), time.process_time()
            for _ in range(args.iterations):
                plane.conn.execute("BEGIN")
                evaluate()
                plane.conn.rollback()
            print(json.dumps(dict(rules=args.rules, candidates=len(candidates),
                evaluations=args.iterations, sql_per_evaluation=count/args.iterations,
                wall_ms_per_evaluation=(time.perf_counter()-start)*1000/args.iterations,
                cpu_ms_per_evaluation=(time.process_time()-cpu)*1000/args.iterations)))
        finally:
            plane.close()

if __name__ == "__main__":
    main()
