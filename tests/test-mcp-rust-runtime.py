#!/usr/bin/env python3
"""Focused Rust/Python bounded dispatch admission contract tests."""
from __future__ import annotations

import importlib.util
import base64
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
LIBRARY_NAME = "libdrlink_mcp_runtime.dylib" if sys.platform == "darwin" else "libdrlink_mcp_runtime.so"
EXPLICIT_LIBRARY = os.environ.get("DRLINK_MCP_NATIVE_LIBRARY")
LIBRARY = (Path(EXPLICIT_LIBRARY) if EXPLICIT_LIBRARY else
           ROOT / "native/drlink-mcp-runtime/target/release" / LIBRARY_NAME)
if EXPLICIT_LIBRARY and not LIBRARY.is_file():
    raise SystemExit("explicit native MCP test library does not exist")
sys.path.insert(0, str(ROOT / "lib"))
spec = importlib.util.spec_from_file_location("drlink_mcp_runtime_test", ROOT / "lib/drlink_mcp_runtime.py")
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class PythonDispatchBudgetTests(unittest.TestCase):
    def test_fallback_enforces_bound_and_releases(self):
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "python"}):
            budget = runtime.DispatchBudget(2)
        self.assertTrue(budget.try_acquire())
        self.assertTrue(budget.try_acquire())
        self.assertFalse(budget.try_acquire())
        budget.release()
        self.assertTrue(budget.try_acquire())
        self.assertEqual(budget.inflight, 2)


    def test_metrics_distinguish_explicit_and_auto_fallback(self):
        before = runtime.runtime_metrics_snapshot()
        with mock.patch.object(runtime, "_native_library_candidates", return_value=[]):
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "python"}):
                budget = runtime.DispatchBudget(1)
                self.assertTrue(budget.try_acquire())
                self.assertFalse(budget.try_acquire())
                self.assertIsNone(budget.new_signal())
                self.assertIsNone(runtime.native_output_new(32))
                self.assertIsNone(runtime.drain_process(None, on_stdout=None, on_stderr=None))
                budget.release()
                budget.close()
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "auto"}), \
                    mock.patch.object(runtime, "_native_process_drain", return_value=None), \
                    mock.patch.object(runtime, "_native_output_api", return_value=None):
                budget = runtime.DispatchBudget(1)
                self.assertTrue(budget.try_acquire())
                self.assertIsNone(budget.new_signal())
                self.assertIsNone(runtime.native_output_new(32))
                self.assertIsNone(runtime.drain_process(None, on_stdout=None, on_stderr=None))
                budget.release()
                budget.close()
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust"}):
                with self.assertRaises(RuntimeError):
                    runtime.DispatchBudget(1)
        after = runtime.runtime_metrics_snapshot()
        delta = {key: after[key] - before[key] for key in before}
        self.assertEqual(delta["dispatch_python_explicit"], 2)
        self.assertEqual(delta["dispatch_python_auto_fallback"], 1)
        self.assertEqual(delta["dispatch_rust_required_unavailable"], 1)
        for op in ("signal", "output", "drain"):
            self.assertEqual(delta[op+"_python_explicit"], 1)
            self.assertEqual(delta[op+"_python_auto_fallback"], 1)
        after["dispatch_rust"] = -1
        self.assertGreaterEqual(runtime.runtime_metrics_snapshot()["dispatch_rust"], 0)

    def test_new_helper_selection_records_explicit_missing_and_abi_reasons(self):
        before = runtime.runtime_metrics_snapshot()
        factories = (runtime.open_native_file_ops, runtime.open_native_framed_stream,
                     runtime.open_native_listener_accept,
                     lambda: runtime.open_native_deadline_queue(2))
        with mock.patch.object(runtime.sys, "platform", "linux"):
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "python"}):
                for factory in factories:
                    self.assertIsNone(factory())
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "auto"}), \
                    mock.patch.object(runtime, "_native_process_drain", return_value=None):
                for factory in factories:
                    self.assertIsNone(factory())
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "auto"}), \
                    mock.patch.object(runtime, "_native_process_drain", return_value=True), \
                    mock.patch.object(runtime, "_PROCESS_LIBRARY", object()):
                for factory in factories:
                    self.assertIsNone(factory())
            with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust"}), \
                    mock.patch.object(runtime, "_native_process_drain", return_value=True), \
                    mock.patch.object(runtime, "_PROCESS_LIBRARY", object()):
                for factory in factories:
                    with self.assertRaises(RuntimeError):
                        factory()
        after = runtime.runtime_metrics_snapshot()
        for operation in ("file", "framing", "listener", "deadline"):
            self.assertEqual(after[operation+"_python_explicit"]-before[operation+"_python_explicit"],1)
            self.assertEqual(after[operation+"_python_auto_fallback"]-before[operation+"_python_auto_fallback"],2)
            self.assertEqual(after[operation+"_library_unavailable"]-before[operation+"_library_unavailable"],1)
            self.assertEqual(after[operation+"_abi_unavailable"]-before[operation+"_abi_unavailable"],2)
            self.assertEqual(after[operation+"_rust_required_unavailable"]-before[operation+"_rust_required_unavailable"],1)

    def test_new_native_helper_calls_and_private_periodic_snapshot(self):
        import io
        import socket
        import tempfile
        from contextlib import redirect_stderr
        machine = __import__("platform").machine().lower()
        linux = sys.platform.startswith("linux")
        target = ({"x86_64":"x86_64-unknown-linux-gnu", "amd64":"x86_64-unknown-linux-gnu",
                   "aarch64":"aarch64-unknown-linux-gnu", "arm64":"aarch64-unknown-linux-gnu"}.get(machine)
                  if linux else "aarch64-apple-darwin" if sys.platform=="darwin"
                  and machine in ("arm64","aarch64") else None)
        if target is None:
            self.skipTest("supported native helper platform required")
        library = Path(EXPLICIT_LIBRARY) if EXPLICIT_LIBRARY else ROOT / "lib/native" / target / LIBRARY_NAME
        if not library.is_file():
            self.skipTest("packaged native helper not available")
        before = runtime.runtime_metrics_snapshot()
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME":"rust",
                                         "DRLINK_MCP_NATIVE_LIBRARY":str(library)}):
            with tempfile.TemporaryDirectory() as root:
                path = Path(root).resolve() / "data"
                path.write_bytes(b"fixture")
                self.assertEqual(runtime.open_native_file_ops().operate(1,path)[1],b"fixture")
            framed = runtime.open_native_framed_stream()
            self.assertEqual(framed.read(io.BytesIO(b"abc"),3),b"abc")
            local, remote = socket.socketpair()
            with local, remote:
                sink = io.BytesIO()
                framed.write(sink.write,b"def",local)
                self.assertEqual(sink.getvalue(),b"def")
            if linux:
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1",0))
                    listener.listen(1)
                    listener.setblocking(False)
                    with socket.create_connection(listener.getsockname()) as peer:
                        accepted,_ = runtime.open_native_listener_accept().accept(listener)
                        accepted.close()
            else:
                self.assertIsNone(runtime.open_native_listener_accept())
            queue = runtime.open_native_deadline_queue(2)
            try:
                token = queue.reserve()
                self.assertTrue(token)
                self.assertTrue(queue.arm(token,1))
                self.assertTrue(queue.notify(token))
                self.assertEqual(queue.take(),token)
                queue.remove(token)
            finally:
                queue.stop()
                queue.close()
        after = runtime.runtime_metrics_snapshot()
        for op in ("file","framing","listener","deadline"):
            self.assertEqual(after[op+"_rust"]-before[op+"_rust"],int(linux or op!="listener"))
        self.assertEqual(after["listener_platform_unsupported"]-before["listener_platform_unsupported"],int(not linux))
        for name in runtime._NATIVE_CALLS:
            self.assertEqual(after[name+"_calls"]-before[name+"_calls"],int(linux or name!="listener_accept"))
        stream = io.StringIO()
        with mock.patch.object(runtime,"_METRICS_NEXT",0.0), \
                mock.patch.object(runtime,"_METRICS_LAST",{}), redirect_stderr(stream):
            runtime.publish_runtime_metrics()
            runtime.publish_runtime_metrics()
        rows = stream.getvalue().splitlines()
        self.assertEqual(len(rows),1)
        self.assertEqual(__import__("json").loads(rows[0].split(" ",1)[1]),after)
        with mock.patch.object(runtime,"_METRICS_NEXT",0.0), \
                mock.patch.object(runtime,"_METRICS_LAST",{}), \
                mock.patch("builtins.print",side_effect=OSError("closed log")):
            self.assertFalse(runtime.publish_runtime_metrics())
        self.assertEqual(runtime.runtime_metrics_snapshot()["publish_failed"],after["publish_failed"]+1)

    def test_private_control_metrics_has_fixed_nonsecret_keys(self):
        from drlink_mcp_control import _dispatch
        reply = _dispatch(None, {"op": "runtime_metrics"})
        self.assertTrue(reply["ok"])
        self.assertEqual(set(reply["runtime_metrics"]), set(runtime.runtime_metrics_snapshot()))
        self.assertTrue(all(type(v) is int and v >= 0 for v in reply["runtime_metrics"].values()))

    def test_actual_native_dispatch_and_output_metrics(self):
        library = (LIBRARY if EXPLICIT_LIBRARY else
                   ROOT / "lib/native/x86_64-unknown-linux-gnu/libdrlink_mcp_runtime.so")
        if not library.is_file() or not sys.platform.startswith("linux") or __import__("platform").machine() != "x86_64":
            self.skipTest("packaged Linux x86_64 native helper not available")
        before = runtime.runtime_metrics_snapshot()
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust", "DRLINK_MCP_NATIVE_LIBRARY": str(library)}):
            budget = runtime.DispatchBudget(1)
            self.assertTrue(budget.try_acquire())
            signal = budget.new_signal()
            self.assertIsNotNone(signal)
            handle = runtime.native_output_new(32)
            self.assertTrue(handle)
            runtime.native_output_free(handle)
            process = subprocess.Popen([sys.executable, "-c", "print('fixture')"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                result = runtime.drain_process(process, on_stdout=lambda _: None,
                    on_stderr=lambda _: None, timeout_seconds=2)
                self.assertEqual(result, 0)
                self.assertEqual(process.wait(timeout=2), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=2)
                runtime.free_process_watch(process)
                process.stdout.close()
                process.stderr.close()
            signal.close()
            budget.release()
            budget.close()
        after = runtime.runtime_metrics_snapshot()
        for op in ("dispatch", "signal", "output", "drain"):
            self.assertEqual(after[op+"_rust"] - before[op+"_rust"], 1)

class AgentProcessListRuntimeTests(unittest.TestCase):
    def test_agent_process_list_uses_native_bounded_capture(self):
        import drlink_ai_agent as agent
        from drlink_mcp_runtime import runtime_metrics_snapshot, native_process_io_available
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust"}):
            if not native_process_io_available():
                self.fail("required native process runtime missing")
            before = runtime_metrics_snapshot()
            result = agent.execute_local("list_processes", {}, patterns=[], timeout=None)
            after = runtime_metrics_snapshot()
        self.assertGreater(result["count"], 0)
        self.assertEqual(result["count"], len(result["lines"]))
        self.assertLessEqual(result["count"], 200)
        self.assertEqual(after["capture_rust"] - before["capture_rust"], 1)

    def test_process_list_truncated_prefix_never_returns_partial_line(self):
        from drlink_ai_agent import process_list_result, ControlPlaneError
        data = b"PID USER COMMAND\n" + b"1 user command\n" * 199 + b"partial"
        self.assertEqual(process_list_result(data, True)["count"], 200)
        with self.assertRaises(ControlPlaneError):
            process_list_result(b"PID USER COMMAND\npartial", True)

    def test_explicit_python_process_list_rollback_retains_contract(self):
        import drlink_ai_agent as agent
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "python"}):
            result = agent.list_processes()
        self.assertGreater(result["count"], 0)
        self.assertEqual(result["count"], len(result["lines"]))
        self.assertLessEqual(result["count"], 200)

    def test_process_list_timeout_and_exit_are_errors(self):
        import drlink_ai_agent as agent
        from unittest import mock
        with mock.patch.object(agent.subprocess, "Popen") as launched:
            for timed_out, exit_status in ((True, 0), (False, 1)):
                with self.subTest(timed_out=timed_out, exit_status=exit_status), \
                        mock.patch.object(agent, "capture_process", return_value={
                            "stdout": b"PID USER COMMAND\n", "stdout_truncated": False,
                            "timed_out": timed_out, "exit_status": exit_status}):
                    with self.assertRaises(agent.ControlPlaneError):
                        agent.list_processes()
            self.assertEqual(launched.call_count, 2)

@unittest.skipUnless(LIBRARY.is_file(), "build the locked Rust MCP runtime library first")
class RustDispatchBudgetTests(unittest.TestCase):
    def test_rust_wait_signal_wakes_on_topic_change_and_times_out(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            budget = runtime.DispatchBudget(2)
            signal = budget.new_signal()
        self.assertIsNotNone(signal)
        try:
            observed = signal.snapshot()
            sender = threading.Thread(target=lambda: (time.sleep(0.03), signal.signal()))
            sender.start()
            self.assertTrue(signal.wait(observed, 1.0))
            sender.join(timeout=1)
            self.assertFalse(signal.wait(signal.snapshot(), 0.01))
        finally:
            signal.close()
            budget.close()

    def test_rust_wait_ticket_survives_subscription_close(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            budget = runtime.DispatchBudget(2)
            signal = budget.new_signal()
        observed = signal.snapshot()
        result = []
        waiter = threading.Thread(target=lambda: result.append(signal.wait(observed, 0.1)))
        waiter.start()
        time.sleep(0.02)
        signal.close()
        waiter.join(timeout=1)
        budget.close()
        self.assertEqual(result, [False])

    def test_rust_enforces_bound_and_release_restores_capacity(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            budget = runtime.DispatchBudget(3)
        self.assertTrue(budget.try_acquire())
        self.assertTrue(budget.try_acquire())
        self.assertTrue(budget.try_acquire())
        self.assertFalse(budget.try_acquire())
        budget.release()
        self.assertTrue(budget.try_acquire())
        self.assertEqual(budget.inflight, 3)
        while budget.inflight:
            budget.release()
        budget.close()

    def test_rust_atomic_admission_never_exceeds_limit_under_contention(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            budget = runtime.DispatchBudget(8)
        barrier = threading.Barrier(33)
        admitted = []
        lock = threading.Lock()

        def take_slot():
            barrier.wait()
            if budget.try_acquire():
                with lock:
                    admitted.append(True)

        threads = [threading.Thread(target=take_slot) for _ in range(32)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join()
        self.assertEqual(len(admitted), 8)
        self.assertEqual(budget.inflight, 8)
        for _ in admitted:
            budget.release()
        budget.close()

    def test_rust_bounded_output_matches_existing_cursor_contract(self):
        from drlink_mcp_full_control import Output, PAGE, WINDOW

        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            output = Output()
            output.append(b"A" * (WINDOW + 5))
            first = output.page(0)
            self.assertEqual(len(first["text"]), PAGE)
            self.assertEqual(first["total_bytes"], WINDOW + 5)
            self.assertEqual(first["truncated_before"], 5)
            self.assertTrue(first["cursor_was_evicted"])
            self.assertEqual(base64.b64decode(first["data_b64"]), b"A" * PAGE)
            output.close()

    def test_rust_drains_both_pipes_without_unbounded_python_capture(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            proc = subprocess.Popen(
                [sys.executable, "-c", (
                    "import sys; sys.stdout.buffer.write(b'A'*120000); "
                    "sys.stderr.buffer.write(b'B'*90000); sys.stdout.flush(); sys.stderr.flush()"
                )], stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            captured = {"stdout": bytearray(), "stderr": bytearray(), "total": [0, 0]}

            def append(name, index, chunk, limit):
                captured["total"][index] += len(chunk)
                captured[name].extend(chunk[:max(0, limit - len(captured[name]))])

            result = runtime.drain_process(
                proc,
                on_stdout=lambda chunk: append("stdout", 0, chunk, 4096),
                on_stderr=lambda chunk: append("stderr", 1, chunk, 2048),
                timeout_seconds=3,
            )
            self.assertEqual(result, 0)
            self.assertEqual(proc.wait(timeout=1), 0)
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(captured["total"], [120000, 90000])
        self.assertEqual(captured["stdout"], b"A" * 4096)
        self.assertEqual(captured["stderr"], b"B" * 2048)

    def test_rust_wait_timeout_leaves_child_waitable_for_python_cleanup(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(10)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            captured = bytearray()
            result = runtime.drain_process(
                proc, on_stdout=captured.extend, on_stderr=lambda _chunk: None,
                timeout_seconds=0.1,
            )
            self.assertEqual(result, 1)
            self.assertIn(b"ready", captured)
            os.killpg(proc.pid, signal.SIGKILL)
            try:
                self.assertEqual(runtime.drain_process(
                    proc, on_stdout=captured.extend, on_stderr=lambda _chunk: None,
                    timeout_seconds=3,
                ), 0)
                self.assertEqual(proc.wait(timeout=1), -signal.SIGKILL)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_rust_keeps_exit_watcher_when_descendant_holds_pipes_open(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            proc = subprocess.Popen(
                [sys.executable, "-c", (
                    "import subprocess,sys; "
                    "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(0.7)']); "
                    "print(child.pid, flush=True)"
                )], stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            captured = bytearray()
            try:
                first = runtime.drain_process(
                    proc, on_stdout=captured.extend, on_stderr=lambda _chunk: None,
                    timeout_seconds=3,
                )
                self.assertEqual(first, 9)
                self.assertTrue(captured.strip().isdigit())
                final = runtime.drain_process(
                    proc, on_stdout=captured.extend, on_stderr=lambda _chunk: None,
                    timeout_seconds=3, wait_for_eof=True,
                )
                self.assertEqual(final, 0)
                self.assertEqual(proc.wait(timeout=1), 0)
            finally:
                if proc.poll() is None:
                    proc.wait(timeout=3)
                proc.stdout.close()
                proc.stderr.close()

    def test_rust_bounds_post_exit_drain_for_continuously_writing_descendant(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            child_code = "import os; data=b'x'*8192\nwhile True: os.write(1,data)"
            parent_code = (
                "import subprocess,sys; "
                "child=subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
                "print(child.pid,flush=True)"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", parent_code, child_code],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            drain_returned = threading.Event()
            external_kill = []

            def kill_if_native_drain_stalls():
                time.sleep(1)
                if not drain_returned.is_set():
                    external_kill.append(True)
                    os.killpg(proc.pid, signal.SIGKILL)

            watchdog = threading.Thread(target=kill_if_native_drain_stalls, daemon=True)
            watchdog.start()
            try:
                first = runtime.drain_process(
                    proc, on_stdout=lambda _chunk: None, on_stderr=lambda _chunk: None,
                    timeout_seconds=0,
                )
                drain_returned.set()
                watchdog.join(timeout=2)
                self.assertFalse(external_kill, "post-exit drain spun while descendant kept the pipe readable")
                self.assertEqual(first, 9)
                os.killpg(proc.pid, signal.SIGKILL)
                final = runtime.drain_process(
                    proc, on_stdout=lambda _chunk: None, on_stderr=lambda _chunk: None,
                    timeout_seconds=3, wait_for_eof=True,
                )
                self.assertEqual(final, 0)
                self.assertEqual(proc.wait(timeout=1), 0)
            finally:
                drain_returned.set()
                watchdog.join(timeout=2)
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux pidfd")
    def test_native_pidfd_watches_child_after_pipes_close_without_reaping(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            proc = subprocess.Popen([sys.executable,"-c",
                "import os,time; os.close(1); os.close(2); time.sleep(.25)"],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            try:
                self.assertEqual(runtime.drain_process(proc,on_stdout=lambda _:None,
                    on_stderr=lambda _:None,timeout_seconds=.05),1)
                fd = proc._drlink_mcp_process_watch_fd
                if fd < 0:
                    self.skipTest("kernel pidfd unavailable")
                self.assertFalse(os.get_inheritable(fd))
                self.assertEqual(runtime.drain_process(proc,on_stdout=lambda _:None,
                    on_stderr=lambda _:None,timeout_seconds=2),0)
                self.assertIsNone(proc.returncode)
                self.assertEqual(proc.wait(timeout=1),0)
                self.assertFalse(hasattr(proc,"_drlink_mcp_process_watch_fd"))
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
                runtime.free_process_watch(proc)
                proc.stdout.close()
                proc.stderr.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux older-kernel fallback")
    def test_native_child_wait_without_pidfd_preserves_exit_observation(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME":"rust",
            "DRLINK_MCP_NATIVE_LIBRARY":str(LIBRARY),
        }):
            self.assertTrue(runtime.native_process_io_available())
            proc = subprocess.Popen([sys.executable,"-c","import os,time; os.close(1); os.close(2); time.sleep(.05)"],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            try:
                with mock.patch.object(runtime,"_PROCESS_WATCH_NEW",return_value=-1):
                    self.assertEqual(runtime.drain_process(proc,on_stdout=lambda _:None,
                        on_stderr=lambda _:None,timeout_seconds=2),0)
                self.assertIsNone(proc.returncode)
                self.assertEqual(proc.wait(timeout=1),0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
                runtime.free_process_watch(proc)
                proc.stdout.close()
                proc.stderr.close()

    def test_native_input_reports_partial_deadline_and_closed_pipe(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME":"rust",
            "DRLINK_MCP_NATIVE_LIBRARY":str(LIBRARY),
        }):
            read_fd, write_fd = os.pipe()
            try:
                os.set_blocking(write_fd,False)
                # Fill the actual pipe, then free exactly one atomic chunk.
                # Do not assume the host's default pipe capacity.
                filled = 0
                while True:
                    try:
                        filled += os.write(write_fd,b"F"*4096)
                    except BlockingIOError:
                        break
                self.assertGreaterEqual(filled,4096)
                self.assertEqual(os.read(read_fd,4096),b"F"*4096)
                payload = bytes(range(256))*256
                status, written = runtime.write_bounded_input(write_fd,payload,.05)
                self.assertEqual(status,1)
                self.assertGreater(written,0)
                self.assertLess(written,len(payload))
                remaining = filled-4096+written
                captured = bytearray()
                while len(captured)<remaining:
                    captured.extend(os.read(read_fd,remaining-len(captured)))
                self.assertEqual(captured,b"F"*(filled-4096)+payload[:written])
                os.close(read_fd)
                read_fd = -1
                self.assertEqual(runtime.write_bounded_input(write_fd,b"closed",.1),(3,0))
                self.assertFalse(os.get_blocking(write_fd))
            finally:
                if read_fd>=0:
                    os.close(read_fd)
                os.close(write_fd)

    def test_native_capture_pumps_large_input_and_both_outputs_without_writer_thread(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME":"rust",
            "DRLINK_MCP_NATIVE_LIBRARY":str(LIBRARY),
        }):
            self.assertTrue(runtime.native_process_io_available())
            if not hasattr(runtime._PROCESS_LIBRARY,"drlink_mcp_pump_child_v1"):
                self.skipTest("legacy native runtime")
            payload = bytes(range(256))*4096
            code = ("import sys; sys.stderr.buffer.write(b'E'*131072); "
                    "sys.stderr.buffer.flush(); "
                    "data=sys.stdin.buffer.read(); sys.stdout.buffer.write(data)")
            proc = subprocess.Popen([sys.executable,"-c",code],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
            try:
                with mock.patch.object(runtime.threading,"Thread",side_effect=AssertionError("Python stdin writer forbidden")):
                    result = runtime.capture_process(proc,input_data=payload,timeout_seconds=5,
                        stdout_limit=len(payload),stderr_limit=1024)
                self.assertEqual(result["stdout"],payload)
                self.assertEqual(result["stderr"],b"E"*1024)
                self.assertTrue(result["stderr_truncated"])
                self.assertFalse(result["input_error"])
                self.assertEqual(result["exit_status"],0)
                self.assertTrue(proc.stdin.closed)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
                for stream in (proc.stdin,proc.stdout,proc.stderr):
                    stream.close()

    def test_native_capture_input_timeout_closes_pipe_and_reaps_child(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME":"rust",
            "DRLINK_MCP_NATIVE_LIBRARY":str(LIBRARY),
        }):
            self.assertTrue(runtime.native_process_io_available())
            if not hasattr(runtime._PROCESS_LIBRARY,"drlink_mcp_pump_child_v1"):
                self.skipTest("legacy native runtime")
            proc = subprocess.Popen([sys.executable,"-c","import time; time.sleep(30)"],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                start_new_session=True)
            try:
                with mock.patch.object(runtime.threading,"Thread",side_effect=AssertionError("Python stdin writer forbidden")):
                    result = runtime.capture_process(proc,input_data=b"x"*1048576,timeout_seconds=.1,
                        stdout_limit=64,stderr_limit=64)
                self.assertTrue(result["timed_out"])
                self.assertTrue(result["input_error"])
                self.assertIsNotNone(proc.returncode)
                self.assertTrue(proc.stdin.closed)
                self.assertTrue(proc.stdout.closed)
                self.assertTrue(proc.stderr.closed)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
                for stream in (proc.stdin,proc.stdout,proc.stderr):
                    stream.close()

    def test_rust_capture_process_bounds_output_and_reaps_child(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }):
            proc = subprocess.Popen(
                [sys.executable, "-c", (
                    "import sys; sys.stdout.buffer.write(b'X'*120000); "
                    "sys.stderr.buffer.write(b'Y'*90000)"
                )], stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            try:
                result = runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=4096, stderr_limit=2048,
                )
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
        self.assertEqual(result["exit_status"], 0)
        self.assertFalse(result["timed_out"])
        self.assertEqual(result["stdout"], b"X" * 4096)
        self.assertEqual(result["stderr"], b"Y" * 2048)
        self.assertTrue(result["stdout_truncated"])
        self.assertTrue(result["stderr_truncated"])

    def test_native_runtime_selection_failure_reaps_started_child_and_closes_streams(self):
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust"}), \
                mock.patch.object(runtime, "native_process_io_available",
                                  side_effect=RuntimeError("native MCP runtime unavailable")), \
                mock.patch.object(runtime, "free_process_watch") as free_watch:
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            with self.assertRaisesRegex(RuntimeError, "native MCP runtime unavailable"):
                runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=128, stderr_limit=128,
                )
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
            free_watch.assert_called_once_with(proc)

    def test_final_pipe_drain_timeout_fails_capture_after_reaping(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }), mock.patch.object(runtime, "drain_process", side_effect=[9, 1]):
            proc = subprocess.Popen(
                [sys.executable, "-c", "pass"], stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            with self.assertRaisesRegex(OSError, "output capture did not reach EOF"):
                runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=128, stderr_limit=128,
                )
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)

    def test_final_pipe_timeout_releases_watcher_without_stdin_writer(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }), mock.patch.object(runtime, "drain_process", side_effect=[9, 1]), \
                mock.patch.object(runtime, "free_process_watch") as free_watch:
            proc = subprocess.Popen(
                [sys.executable, "-c", "pass"], stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            with self.assertRaisesRegex(OSError, "output capture did not reach EOF"):
                runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=128, stderr_limit=128,
                )
            self.assertIsNotNone(proc.returncode)
            free_watch.assert_called_once_with(proc)

    def test_final_pipe_drain_error_reaps_child_closes_streams_and_frees_watcher(self):
        drain_error = OSError("mock final drain I/O failure")
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }), mock.patch.object(runtime, "drain_process", side_effect=[9, drain_error]), \
                mock.patch.object(runtime, "free_process_watch") as free_watch:
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"], stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            with self.assertRaisesRegex(OSError, "mock final drain I/O failure"):
                runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=128, stderr_limit=128,
                )
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
            free_watch.assert_called_once_with(proc)

    def test_macos_vanished_process_group_permission_race_is_distinguished(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }), mock.patch.object(runtime, "drain_process", side_effect=[9, 0]), \
                mock.patch.object(runtime.os, "killpg", side_effect=[
                    PermissionError("transient macOS process-group race"),
                    ProcessLookupError("group vanished after reaping"),
                ]):
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            result = runtime.capture_process(
                proc, input_data=None, timeout_seconds=3,
                stdout_limit=128, stderr_limit=128,
            )
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
            self.assertLess(result["exit_status"], 0)

    def test_process_group_permission_denial_stays_fail_closed_if_group_remains(self):
        with mock.patch.dict(os.environ, {
            "DRLINK_MCP_RUNTIME": "rust",
            "DRLINK_MCP_NATIVE_LIBRARY": str(LIBRARY),
        }), mock.patch.object(runtime, "drain_process", side_effect=[9]), \
                mock.patch.object(runtime.os, "killpg", side_effect=[
                    PermissionError("process-group signal denied"), None,
                ]), mock.patch.object(runtime, "free_process_watch") as free_watch:
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
            with self.assertRaisesRegex(OSError, "process-group cleanup denied"):
                runtime.capture_process(
                    proc, input_data=None, timeout_seconds=3,
                    stdout_limit=128, stderr_limit=128,
                )
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(proc.stdout.closed)
            self.assertTrue(proc.stderr.closed)
            free_watch.assert_has_calls([mock.call(proc)])
            self.assertGreaterEqual(free_watch.call_count, 1)


if __name__ == "__main__":
    unittest.main()
