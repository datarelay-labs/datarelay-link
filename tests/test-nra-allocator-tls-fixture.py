#!/usr/bin/env python3
"""Focused smoke of actual and historical signed management load fixtures."""
import contextlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "nra_fixture_driver", ROOT / "tests/run-nra-mcp-performance.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class SignedManagementFixtureTests(unittest.TestCase):
    def test_rpc_failure_receipt_preserves_code_without_response_data(self):
        self.assertEqual(driver.require_rpc_result(b'{"id": 7, "result": {}}', 7, 1.0), {})
        for raw, expected in (
            (b'{"id":7,"error":{"code":-32001,"data":{"private":"not logged"}}}', -32001),
            (b'{"id":8,"result":{}}', None),
            (b'invalid JSON', None),
        ):
            with self.subTest(raw=raw), self.assertRaises(driver.RpcResponseFailure) as caught:
                driver.require_rpc_result(raw, 7, 2.0)
            self.assertEqual(caught.exception.details.get("rpc_code"), expected)
            self.assertNotIn("data", caught.exception.details)
            self.assertNotIn("private", str(caught.exception.details))

    def test_signed_tls_and_legacy_fixture_start_and_shutdown(self):
        from drlink_mcp_runtime import open_native_deadline_queue
        queue = open_native_deadline_queue(1)
        if queue is None:
            self.skipTest("new native runtime unavailable")
        queue.stop()
        queue.close()
        for mode in ("allocator_tls", "legacy_http"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(
                    prefix="drlink-nra-tls-smoke-") as tmp:
                root = Path(tmp)
                names = driver.managed_names(2)
                env = {k: v for k, v in os.environ.items()
                       if not k.startswith(("DRLINK_", "FRP_"))}
                if mode == "allocator_tls":
                    env["DRLINK_NRA_ALLOCATOR_PROFILE"] = "1"
                env["DRLINK_MCP_RUNTIME"] = "rust"
                env["DRLINK_MCP_NATIVE_LIBRARY"] = os.environ.get(
                    "DRLINK_MCP_NATIVE_LIBRARY",
                    str(ROOT / "lib/native" / driver.TARGET / "libdrlink_mcp_runtime.so"))
                plane = driver.ControlPlane(str(root))
                try:
                    plane.set_ai_principal(driver.IDENTITY, enabled=True)
                    plane.conn.execute(
                        "UPDATE ai_principals SET credential_status='active', enabled=1 WHERE name=?",
                        (driver.IDENTITY,))
                    plane.conn.commit()
                    driver.v24.set_permission_object(
                        plane, "perf-read-only", permissions=["host-info", "file-read"], oneshot=True)
                    with plane.batch():
                        roots, record = driver.start_signed_fixtures(root, plane, names)
                finally:
                    plane.close()
                report = {}
                with contextlib.ExitStack() as stack:
                    processes = driver.launch_signed_fixtures(
                        root, roots, record, env, stack, names, 2, 1000, report, mode)
                    self.assertEqual(len(processes), 3)
                    self.assertEqual(driver.authenticated_machine_ids(root, mode),
                                     {"%032x" % 1, "%032x" % 2})
                    ready = (root / "management-ready").read_text()
                    if mode == "allocator_tls":
                        self.assertTrue(ready.startswith("https://127.0.0.1:"))
                        nonces = json.loads((root / "mgmt-nonces.json").read_text())["nonces"]
                        self.assertEqual({key.split(":", 1)[0] for key in nonces},
                                         {"%032x" % 1, "%032x" % 2})
                        for agent_root in roots:
                            self.assertEqual(
                                (agent_root / "etc/frp/allocator-ca.crt").read_bytes(),
                                (root / "pki/ca.crt").read_bytes())
                    else:
                        self.assertTrue(ready.startswith("http://127.0.0.1:"))
                        self.assertEqual(len(list((root / "signed-ready").iterdir())), 2)
                if mode == "allocator_tls":
                    profile = report["allocator_profile"]
                    self.assertEqual(profile["schema"], 1)
                    self.assertEqual(profile["units"], "nanoseconds")
                    self.assertGreaterEqual(profile["stages"]["signed_admission"]["calls"], 2)
                    self.assertGreaterEqual(profile["stages"]["nonce_save"]["calls"], 2)
                    self.assertGreaterEqual(profile["stages"]["registry_lock_wait"]["calls"], 2)
                    self.assertEqual(profile["stages"]["spool_recovery"]["calls"], 1)
                    self.assertEqual(profile["stages"]["spool_sweep"]["calls"], 1)
                self.assertEqual(
                    {name: row["returncode"] for name, row in report["fixture_shutdown"].items()},
                    {"agent-group-01": 0, "agent-group-02": 0, "management": 0})


class AdmissionSchedulingTests(unittest.TestCase):
    def test_fifo_order_exclusion_and_error_release(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import time
        spec = importlib.util.spec_from_file_location(
            "allocator_fixture_schedule", ROOT / "tests/nra-allocator-tls-fixture.py")
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        gate = fixture.FifoAdmission()
        observed = []
        def work(n):
            with gate.admit():
                observed.append(n)
                if n == 1:
                    raise ValueError("fixture")
        with ThreadPoolExecutor(max_workers=3) as pool:
            with gate.admit():
                pending = []
                for n in (1,2,3):
                    pending.append(pool.submit(work,n))
                    deadline = time.monotonic()+5
                    while True:
                        with gate.lock:
                            if len(gate.pending) == n+1:
                                break
                        self.assertLess(time.monotonic(),deadline)
                        time.sleep(.001)
                self.assertEqual(observed,[])
            with self.assertRaisesRegex(ValueError,"fixture"):
                pending[0].result(timeout=5)
            for f in pending[1:]:
                f.result(timeout=5)
        self.assertEqual(observed,[1,2,3])
        self.assertFalse(gate.pending)


class EgressMeasurementTests(unittest.TestCase):
    def test_role_cpu_accounting(self):
        spec = importlib.util.spec_from_file_location(
            "egress_measurement", ROOT / "tests/run-nra-egress-policy-comparison.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        before = {
            "parent": dict(pid=10,start_ticks=100,self_cpu_s=1.,waited_cpu_s=3.),
            "worker": dict(pid=11,start_ticks=101,self_cpu_s=2.,waited_cpu_s=0.),
        }
        after = {k:dict(v) for k,v in before.items()}
        after["parent"]["self_cpu_s"] += .25
        after["worker"]["self_cpu_s"] += .5
        self.assertEqual(harness.cpu_split(before,after), {"parent":.25,"worker":.5})
        for role,key,value in (
            ("parent","waited_cpu_s",4.), ("worker","start_ticks",102),
            ("worker","self_cpu_s",1.),
        ):
            with self.subTest(role=role,key=key):
                bad = {k:dict(v) for k,v in after.items()}
                bad[role][key] = value
                with self.assertRaises(RuntimeError):
                    harness.cpu_split(before,bad)
        with self.assertRaises(RuntimeError):
            harness.cpu_split(before,{"parent":after["parent"]})

    def test_spans_preserve_results_and_exceptions(self):
        spec = importlib.util.spec_from_file_location(
            "egress_measurement", ROOT / "tests/run-nra-egress-policy-comparison.py")
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        class Target:
            def action(self, fail=False):
                if fail:
                    raise ValueError("original")
                return 42
        target = Target()
        spans = harness.Spans()
        spans.wrap(target,"action","test")
        self.assertEqual(target.action(),42)
        with self.assertRaisesRegex(ValueError,"original"):
            target.action(True)
        row = spans.snapshot()["test"]
        self.assertEqual(row["calls"],2)
        self.assertGreaterEqual(row["wall_ns"],0)
        self.assertGreaterEqual(row["thread_cpu_ns"],0)


if __name__ == "__main__":
    unittest.main()
