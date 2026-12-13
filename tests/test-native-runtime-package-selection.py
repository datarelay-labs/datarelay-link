#!/usr/bin/env python3
"""Verify default runtime discovery selects the shipped target-native assets."""
from __future__ import annotations

import importlib.util
import hashlib
import contextlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
machine = platform.machine().lower()
if sys.platform.startswith("linux") and machine in ("x86_64", "amd64"):
    TARGET, EXTENSION = "x86_64-unknown-linux-gnu", "so"
elif sys.platform.startswith("linux") and machine in ("aarch64", "arm64"):
    TARGET, EXTENSION = "aarch64-unknown-linux-gnu", "so"
elif sys.platform == "darwin" and machine in ("arm64", "aarch64"):
    TARGET, EXTENSION = "aarch64-apple-darwin", "dylib"
else:
    TARGET, EXTENSION = "", ""
NATIVE = ROOT / "lib/native" / TARGET if TARGET else ROOT / "lib/native/unsupported"
EGRESS_LIBRARY = NATIVE / ("libdrlink_egress." + EXTENSION)
MCP_LIBRARY = NATIVE / ("libdrlink_mcp_runtime." + EXTENSION)
SUPPORTED_RUNNER = bool(TARGET)


def load_runtime(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(SUPPORTED_RUNNER, "packaged native assets for this platform")
class PackagedRuntimeSelectionTests(unittest.TestCase):
    def test_default_egress_selector_loads_shipped_runtime(self):
        self.assertTrue(EGRESS_LIBRARY.is_file())
        runtime = load_runtime("packaged_egress_runtime_test", "lib/frp_egress_runtime.py")
        with mock.patch.dict(os.environ, {"DRLINK_EGRESS_RUNTIME": "rust"}, clear=False):
            os.environ.pop("DRLINK_EGRESS_NATIVE_LIBRARY", None)
            runtime._NATIVE_RELAY = None
            runtime._NATIVE_RELAY_CHECKED = False
            relay = runtime._native_relay()
        self.assertIsNotNone(relay)

    def test_build_record_matches_shipped_libraries_and_locked_toolchain(self):
        record_path = NATIVE / "runtime-build.json"
        self.assertTrue(record_path.is_file())
        record = json.loads(record_path.read_text(encoding="utf-8"))
        self.assertEqual(record["target"], TARGET)
        self.assertEqual(record["rustc"], "1.75.0")
        for name, expected in record["libraries"].items():
            actual = hashlib.sha256((NATIVE / name).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, name)

    def test_default_mcp_selector_loads_shipped_runtime(self):
        self.assertTrue(MCP_LIBRARY.is_file())
        runtime = load_runtime("packaged_mcp_runtime_test", "lib/drlink_mcp_runtime.py")
        with mock.patch.dict(os.environ, {"DRLINK_MCP_RUNTIME": "rust"}, clear=False):
            os.environ.pop("DRLINK_MCP_NATIVE_LIBRARY", None)
            runtime._PROCESS_CHECKED = False
            runtime._PROCESS_DRAIN = None
            drain = runtime._native_process_drain()
        self.assertIsNotNone(drain)

    def test_provenance_verifier_rejects_uncommitted_native_source(self):
        verifier, fixture, target = self._fresh_target_fixture()
        dirty_git = mock.Mock(side_effect=lambda *args: subprocess.CompletedProcess(
            [], 0, " M native/drlink-mcp-runtime/src/lib.rs\n", "")
            if args and args[0] == "status" else subprocess.CompletedProcess([], 0, "", ""))
        with mock.patch.object(verifier, "ROOT", fixture), \
                mock.patch.object(verifier, "git", dirty_git), \
                mock.patch.object(sys, "argv", ["verify-native-runtime-assets.py", "--target", target]):
            with self.assertRaisesRegex(SystemExit, "working-tree changes"):
                verifier.main()

    def _fresh_target_fixture(self):
        spec = importlib.util.spec_from_file_location(
            "native_runtime_verifier_fixture", ROOT / "scripts/verify-native-runtime-assets.py")
        verifier = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(verifier)
        temp = tempfile.TemporaryDirectory(prefix="native-target-provenance-")
        self.addCleanup(temp.cleanup)
        fixture = Path(temp.name)
        target = "x86_64-unknown-linux-gnu"
        target_dir = fixture / "lib/native" / target
        target_dir.mkdir(parents=True)
        files = {
            "scripts/build-native-runtime-assets.sh": b"build script",
            "native/drlink-egress/Cargo.lock": b"egress lock",
            "native/drlink-mcp-runtime/Cargo.lock": b"mcp lock",
        }
        for relative, content in files.items():
            path = fixture / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        libraries = {}
        for name, content in (("libdrlink_egress.so", b"egress library"),
                              ("libdrlink_mcp_runtime.so", b"mcp library")):
            (target_dir / name).write_bytes(content)
            libraries[name] = hashlib.sha256(content).hexdigest()
        worker = target_dir / "drlink-egress-worker"
        worker.write_bytes(b"worker fixture")
        worker.chmod(0o755)
        record = {
            "executables": {worker.name: hashlib.sha256(worker.read_bytes()).hexdigest()},
            "target": target,
            "source_head": "a" * 40,
            "cargo_locks": {
                "drlink-egress": hashlib.sha256(files["native/drlink-egress/Cargo.lock"]).hexdigest(),
                "drlink-mcp-runtime": hashlib.sha256(files["native/drlink-mcp-runtime/Cargo.lock"]).hexdigest(),
            },
            "build_script": hashlib.sha256(files["scripts/build-native-runtime-assets.sh"]).hexdigest(),
            "libraries": libraries,
        }
        (target_dir / "runtime-build.json").write_text(json.dumps(record), encoding="utf-8")
        return verifier, fixture, target

    def test_target_scoped_verifier_accepts_one_fresh_matrix_package(self):
        verifier, fixture, target = self._fresh_target_fixture()
        with mock.patch.object(verifier, "ROOT", fixture), \
                mock.patch.object(verifier, "git", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                mock.patch.object(sys, "argv", ["verify-native-runtime-assets.py", "--target", target]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(verifier.main(), 0)
        self.assertIn("mode=target", output.getvalue())


    def test_worker_package_integrity_and_mode(self):
        from drlink_egress_worker import packaged_worker
        verifier, fixture, target = self._fresh_target_fixture()
        directory = fixture / "lib/native" / target
        record = directory / "runtime-build.json"
        doc = json.loads(record.read_text())
        doc["rustc"] = "1.75.0"
        record.write_text(json.dumps(doc))
        worker = directory / "drlink-egress-worker"
        with mock.patch("platform.machine", return_value="x86_64"), \
                mock.patch.object(sys, "platform", "linux"):
            self.assertEqual(packaged_worker(fixture / "lib", expected_uid=os.geteuid()), worker)
            worker.chmod(0o777)
            with self.assertRaisesRegex(OSError, "untrusted"):
                packaged_worker(fixture / "lib", expected_uid=os.geteuid())
            worker.chmod(0o755)
            worker.write_bytes(b"tampered")
            with self.assertRaisesRegex(OSError, "integrity"):
                packaged_worker(fixture / "lib", expected_uid=os.geteuid())
            worker.unlink()
            worker.symlink_to("/bin/true")
            with self.assertRaisesRegex(OSError, "untrusted"):
                packaged_worker(fixture / "lib", expected_uid=os.geteuid())


    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "restricted-user fixture requires native Linux root test runner")
    def test_worker_runs_under_existing_restricted_service_identity(self):
        import pwd
        import shutil
        import textwrap
        try:
            account = pwd.getpwnam("drlink-egress")
        except KeyError:
            self.skipTest("existing service account unavailable")
        self.assertNotEqual(account.pw_uid, 0)
        if not (NATIVE / "drlink-egress-worker").is_file():
            self.skipTest("native worker artifact unavailable")
        with tempfile.TemporaryDirectory(prefix="nra-restricted-") as tmp:
            base = Path(tmp)
            base.chmod(0o711)
            lib = base / "lib"
            target = lib / "native" / TARGET
            target.mkdir(parents=True)
            for name in ("drlink_egress_handoff.py", "drlink_egress_broker.py", "drlink_egress_worker.py"):
                shutil.copyfile(ROOT / "lib" / name, lib / name)
                (lib / name).chmod(0o644)
            for name in ("runtime-build.json", "drlink-egress-worker"):
                shutil.copyfile(NATIVE / name, target / name)
                (target / name).chmod(0o755 if name.endswith("worker") else 0o644)
            for directory in (lib, lib / "native", target):
                os.chown(directory, 0, account.pw_gid)
                directory.chmod(0o710)
            runner = textwrap.dedent("""
                import importlib.util, os, queue, socket, sys
                from pathlib import Path
                lib = Path(sys.argv[1])
                assert os.geteuid() != 0
                assert not os.access(lib, os.R_OK)
                for name in ("drlink_egress_handoff", "drlink_egress_broker", "drlink_egress_worker"):
                    spec = importlib.util.spec_from_file_location(name, lib / (name + ".py"))
                    module = importlib.util.module_from_spec(spec)
                    sys.modules[name] = module
                    spec.loader.exec_module(module)
                from drlink_egress_worker import NativeWorker, packaged_worker
                def pair():
                    with socket.socket() as listener:
                        listener.bind(("127.0.0.1", 0))
                        listener.listen(1)
                        a = socket.create_connection(listener.getsockname(), timeout=3)
                        b, _ = listener.accept()
                        b.settimeout(3)
                        return a, b
                done = queue.Queue()
                with NativeWorker(packaged_worker(lib), max_sessions=1,
                                  setup_workers=1, policy_workers=1, completion_workers=1) as worker:
                    client, a = pair()
                    b, origin = pair()
                    with client, a, b, origin:
                        assert worker.broker.handoff(a, b, client_peer=a.getpeername(),
                            upstream_peer=b.getpeername(), revision=1,
                            authorize=lambda *args: args[-1], complete=done.put)
                        client.sendall(b"probe")
                        client.shutdown(socket.SHUT_WR)
                        assert origin.recv(5) == b"probe"
                        assert origin.recv(1) == b""
                        origin.sendall(b"ok")
                        origin.shutdown(socket.SHUT_WR)
                        assert client.recv(2) == b"ok"
                        assert client.recv(1) == b""
                        receipt = done.get(timeout=3)
                        assert receipt["upstream_bytes"] == 5 and receipt["downstream_bytes"] == 2
                assert not Path(worker.path).parent.exists()
                print("RESTRICTED_WORKER_FIXTURE=PASS")
            """)
            result = subprocess.run([sys.executable, "-I", "-B", "-c", runner, str(lib)],
                user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                env={"PATH": "/usr/bin:/bin", "LANG": "C"}, cwd=base,
                capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("RESTRICTED_WORKER_FIXTURE=PASS", result.stdout)

    def test_provenance_rejects_worker_tamper(self):
        verifier, fixture, target = self._fresh_target_fixture()
        worker = fixture / "lib/native" / target / "drlink-egress-worker"
        worker.write_bytes(b"changed")
        with mock.patch.object(verifier, "ROOT", fixture), \
                mock.patch.object(verifier, "git", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                mock.patch.object(sys, "argv", ["verify-native-runtime-assets.py", "--target", target]):
            with self.assertRaisesRegex(SystemExit, "executable checksum"):
                verifier.main()

    def test_explicit_worker_selection_has_no_fallback(self):
        for rel in ("server/frp-egress-gateway.py", "server/drlink-tcp-egress.py"):
            module = load_runtime("nra_mode_" + Path(rel).stem, rel)
            with mock.patch.object(module, "_load_module", side_effect=OSError("package unavailable")):
                self.assertIsNone(module._select_packaged_worker("legacy"))
                with self.assertRaisesRegex(OSError, "package unavailable"):
                    module._select_packaged_worker("worker")

    def test_full_provenance_verifier_still_requires_every_supported_target(self):
        spec = importlib.util.spec_from_file_location(
            "native_runtime_verifier_full_test", ROOT / "scripts/verify-native-runtime-assets.py")
        verifier = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory(prefix="native-full-provenance-") as temp, \
                mock.patch.object(verifier, "ROOT", Path(temp)), \
                mock.patch.object(sys, "argv", ["verify-native-runtime-assets.py"]), \
                contextlib.redirect_stderr(io.StringIO()) as error:
            self.assertEqual(verifier.main(), 1)
        self.assertIn("target(s) missing", error.getvalue())


if __name__ == "__main__":
    unittest.main()
