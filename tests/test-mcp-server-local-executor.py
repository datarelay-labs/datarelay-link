#!/usr/bin/env python3
"""Server-local MCP worker contract and privilege-boundary regressions."""
from __future__ import annotations

import errno
import os
import json
import shutil
import subprocess
from types import SimpleNamespace
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_mcp_server_executor import (
    ExecutorDenied, _allowed_roots, execute_as_unprivileged_user, worker_dispatch,
)
import drlink_mcp_server_executor as executor


class ServerLocalWorkerTests(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="drlink-v240-smcp-")
        self.path = Path(self.base)
        self.config = patch.dict(os.environ, {"DRLINK_MCP_SERVER_ALLOWED_ROOTS": self.base})
        self.config.start()

    def tearDown(self):
        self.config.stop()
        shutil.rmtree(self.base, ignore_errors=True)

    def run_worker(self, action, **kwargs):
        return worker_dispatch({"action": action, **kwargs})

    def test_path_root_relation_returns_none_for_nonmatching_root(self):
        self.assertIsNone(executor._relative_to_root(Path("/outside/file"), self.path))
        self.assertEqual(executor._relative_to_root(self.path / "inside.txt", self.path), Path("inside.txt"))

    def test_read_write_delete_regular_file(self):
        path = self.path / "test.txt"
        result = self.run_worker("write_file", path=str(path), content="safe test")
        self.assertEqual(result["bytes"], 9)
        result = self.run_worker("read_file", path=str(path))
        import base64
        self.assertEqual(base64.b64decode(result["content_b64"]), b"safe test")
        self.assertTrue(self.run_worker("delete_file", path=str(path))["deleted"])
        self.assertFalse(path.exists())

    def test_existing_file_mode_preserved_and_unsafe_replacements_denied(self):
        path = self.path / "editable.py"
        path.write_text("old")
        path.chmod(0o755)
        initial = path.stat()
        self.run_worker("write_file", path=str(path), content="new")
        final = path.stat()
        self.assertEqual(final.st_mode & 0o777, 0o755)
        self.assertEqual((final.st_uid, final.st_gid), (initial.st_uid, initial.st_gid))
        self.assertEqual(path.read_text(), "new")

        other = self.path / "another-name.py"
        os.link(path, other)
        with self.assertRaisesRegex(ExecutorDenied, "hard-link"):
            self.run_worker("write_file", path=str(path), content="bad")
        self.assertEqual(path.read_text(), "new")

        other.unlink()
        with patch("drlink_mcp_server_executor.os.geteuid", return_value=initial.st_uid + 1):
            with self.assertRaisesRegex(ExecutorDenied, "ownership"):
                self.run_worker("write_file", path=str(path), content="bad")
        self.assertEqual(path.read_text(), "new")

    def test_fail_closed_paths_symlink_special_and_secrets(self):
        (self.path / "good.txt").write_text("good")
        (self.path / "redirect").symlink_to(self.path)
        outside = tempfile.NamedTemporaryFile(prefix="drlink-outside-")
        self.addCleanup(outside.close)
        # Every file exists: only the rule that names its cause can refuse it.
        secrets = [self.path / name for name in (".ssh/id_rsa", ".git/config", ".env", "private.pem")]
        for path in secrets:
            path.parent.mkdir(exist_ok=True)
            path.write_text("secret")
        for path, reason in (
            *((path, "Protected or sensitive") for path in secrets),
            (self.path / "nested" / ".." / "good.txt", "non-traversing"),
            (outside.name, "outside server-local allowed roots"),
        ):
            for action, extra in (("read_file", {}), ("write_file", {"content": "x"}), ("delete_file", {})):
                with self.subTest(path=str(path), action=action), self.assertRaisesRegex(ExecutorDenied, "(?i)" + reason):
                    self.run_worker(action, path=str(path), **extra)
        for action, name, extra in (("read_file", "good.txt", {}), ("write_file", "escape.txt", {"content": "x"}),
                                    ("delete_file", "good.txt", {})):
            with self.subTest(action=action), self.assertRaises(OSError) as refused:  # the open itself follows no link
                self.run_worker(action, path=str(self.path / "redirect" / name), **extra)
            self.assertIn(refused.exception.errno, (errno.ELOOP, errno.ENOTDIR))
        self.assertEqual((self.path / "good.txt").read_text(), "good")
        self.assertEqual({path.read_text() for path in secrets}, {"secret"})
        self.assertTrue(Path(outside.name).exists())

    def test_read_only_git_argv_strict(self):
        subprocess.run(["git", "init", "-q", self.base], check=True, capture_output=True)
        for argv in (["git", "status", "--short"], ["git", "rev-parse", "--show-toplevel"],
                     ["git", "diff", "--check"]):
            ret = self.run_worker("run_git", argv=argv, cwd=self.base)
            self.assertEqual(ret["exit_status"], 0, (argv, ret))
        for argv in (
            ["git", "add", "test.txt"],
            ["git", "push", "origin", "main"],
            ["git", "-c", "alias.pwn=!id", "status"],
            ["sh", "-c", "id"],
            ["git", "status", ";", "id"],
        ):
            with self.assertRaises((ExecutorDenied, OSError), msg=str(argv)):
                self.run_worker("run_git", argv=argv, cwd=self.base)

    def test_developer_test_run_explicit_opt_in_and_argv_boundary(self):
        tests = self.path / "tests"
        tests.mkdir()
        example = tests / "test-example.py"
        example.write_text("print('DRLINK_MCP_DEV_TEST_OK')\\n".replace("\\n", "\n"))
        arg = {"cwd": self.base, "argv": ["python3", "tests/test-example.py"]}
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_DEV_TEST_ENABLED": "0"}):
            with self.assertRaisesRegex(ExecutorDenied, "disabled"):
                self.run_worker("run_dev_test", **arg)
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_DEV_TEST_ENABLED": "1"}):
            result = self.run_worker("run_dev_test", **arg)
            self.assertEqual(result["exit_status"], 0, result)
            self.assertIn("DRLINK_MCP_DEV_TEST_OK", result["stdout"])
            for blocked in (
                ["bash", "-c", "id"],
                ["python3", "-c", "print('no')"],
                ["git", "push", "origin", "main"],
                ["python3", "../test-example.py"],
                ["bash", "tests/../../tmp/evil.sh"],
                ["python3", "tests/test-example.py", "--random"],
                ["python3", "-m", "pip", "install", "requests"],
            ):
                with self.assertRaises((ExecutorDenied, OSError), msg=str(blocked)):
                    self.run_worker("run_dev_test", cwd=self.base, argv=blocked)
            symlink = tests / "test-symlink.py"
            symlink.symlink_to(example)
            with self.assertRaises((ExecutorDenied, OSError)):
                self.run_worker("run_dev_test", cwd=self.base,
                                argv=["python3", "tests/test-symlink.py"])
            with self.assertRaises((ExecutorDenied, OSError)):
                self.run_worker("run_dev_test", cwd="/etc", argv=["python3", "tests/test-shadow.py"])

    def test_external_unprivileged_executor_fail_closed(self):
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_EXEC_USER": ""}):
            with self.assertRaises(ExecutorDenied):
                execute_as_unprivileged_user({"action": "read_file", "path": str(self.path / "a")})
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_EXEC_USER": "root"}):
            with self.assertRaises(ExecutorDenied):
                execute_as_unprivileged_user({"action": "read_file", "path": str(self.path / "a")})
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_EXEC_USER": "isolated-worker"}):
            with patch("drlink_mcp_server_executor.pwd.getpwnam",
                       return_value=SimpleNamespace(pw_uid=7001, pw_gid=7002)):
                with patch("drlink_mcp_server_executor.grp.getgrgid",
                           return_value=SimpleNamespace(gr_name="docker")):
                    with self.assertRaisesRegex(ExecutorDenied, "primary group"):
                        execute_as_unprivileged_user({"action": "read_file", "path": str(self.path / "a")})
        with patch.dict(os.environ, {"DRLINK_MCP_SERVER_ALLOWED_ROOTS": ""}):
            with self.assertRaises(ExecutorDenied):
                _allowed_roots()

    def test_isolated_worker_loads_only_the_trusted_sibling_runtime_adapter(self):
        worker = Path(executor.__file__).resolve()
        proc = subprocess.run(
            [sys.executable, "-I", str(worker), "--worker"],
            input=b'{"action":"shell"}', cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"},
            capture_output=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        response = json.loads(proc.stdout)
        self.assertEqual(response.get("result"), "DENY")
        self.assertEqual(response.get("error"), "Unsupported Server-local operation")

    def test_release_manifest_includes_worker(self):
        manifest = (ROOT / "lib" / "server-project-files.manifest").read_text()
        self.assertIn("lib/drlink_mcp_server_executor.py python", manifest)
        installer = (ROOT / "install-server.sh").read_text()
        self.assertIn('"$BASE_DIR/lib/drlink_mcp_server_executor.py"', installer)
        updater = (ROOT / "lib" / "frp-server-upgrade.sh").read_text()
        self.assertIn("  drlink_mcp_server_executor.py", updater)

    def test_unknown_operations_denied(self):
        for action in ("exec", "bash", "sudo", "shell", "run_python", "run_test"):
            with self.assertRaises(ExecutorDenied):
                self.run_worker(action, path=str(self.path / "dummy"))


if __name__ == "__main__":
    unittest.main()
