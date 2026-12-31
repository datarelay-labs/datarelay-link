#!/usr/bin/env python3
"""File executor safety shared by the Agent and the Server-local executor.

IA-25 (hardlink alias read), IA-27 (a rejected write must not touch any file),
IA-35 (special files must not block, content must be real text/bytes).
Every test drives the real executor against real files in a temp directory.
"""
from __future__ import annotations

import base64
import errno
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_ai_agent as agent  # noqa: E402
import drlink_mcp_server_executor as server_exec  # noqa: E402
from drlink_control_plane import ControlPlaneError  # noqa: E402
from drlink_mcp_server_executor import ExecutorDenied, worker_dispatch  # noqa: E402


def _run_bounded(fn, seconds=3.0):
    """Run fn in a daemon thread; return (finished, value_or_exception)."""
    box: dict = {}

    def target():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - the test inspects it
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        return False, None
    return True, box.get("error", box.get("value"))


class _TempTree(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="drlink-file-safety-")).resolve()
        self.scope = self.base / "scope"
        self.outside = self.base / "outside"
        self.scope.mkdir()
        self.outside.mkdir()
        self.fifos: list[Path] = []

    def tearDown(self):
        # Unblock any reader that is still parked on a FIFO before cleanup.
        for fifo in self.fifos:
            try:
                fd = os.open(str(fifo), os.O_WRONLY | os.O_NONBLOCK)
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(self.base, ignore_errors=True)

    def make_fifo(self, path: Path) -> Path:
        os.mkfifo(str(path))
        self.fifos.append(path)
        return path


class AgentFileExecutorTests(_TempTree):
    def patterns(self):
        return [str(self.scope) + "/**"]

    def test_read_regular_single_link_file_still_works(self):
        target = self.scope / "ok.txt"
        target.write_text("hello")
        result = agent.read_file(str(target), self.patterns())
        self.assertEqual(base64.b64decode(result["content_b64"]), b"hello")

    def test_read_denies_in_scope_hardlink_to_out_of_scope_file(self):
        secret = self.outside / "secret.txt"
        secret.write_text("outside-data")
        alias = self.scope / "alias.txt"
        os.link(str(secret), str(alias))
        self.assertEqual(alias.stat().st_nlink, 2)
        with self.assertRaises(ControlPlaneError):
            agent.read_file(str(alias), self.patterns())

    def test_read_does_not_block_when_a_fifo_replaces_the_file(self):
        fifo = self.make_fifo(self.scope / "swapped.txt")
        # Simulate stale pathname metadata at the actual filesystem boundary,
        # independent of the Agent's precheck helper names. fstat on the opened
        # descriptor must still inspect the real FIFO, not the stale metadata.
        regular = self.scope / "regular.txt"
        regular.write_text("fixture")
        regular_info = regular.stat()
        real_stat = Path.stat
        real_lstat = Path.lstat
        real_isfile = os.path.isfile

        def stale_stat(path, *args, **kwargs):
            return regular_info if path == fifo else real_stat(path, *args, **kwargs)

        def stale_lstat(path, *args, **kwargs):
            return regular_info if path == fifo else real_lstat(path, *args, **kwargs)

        def stale_isfile(path):  # what Path.is_file asks from Python 3.14 on
            return True if os.fspath(path) == str(fifo) else real_isfile(path)

        with patch.object(Path, "stat", stale_stat), patch.object(Path, "lstat", stale_lstat), \
                patch.object(os.path, "isfile", stale_isfile):
            finished, outcome = _run_bounded(
                lambda: agent.read_file(str(fifo), self.patterns()))
        self.assertTrue(finished, "read_file blocked on a FIFO")
        self.assertIsInstance(outcome, ControlPlaneError)

    def test_rejected_write_leaves_existing_child_untouched(self):
        child = self.scope / "child.txt"
        child.write_text("original")
        # Exact-directory scope: the directory is allowed, its child is not.
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(child), b"replacement", [str(self.scope)])
        self.assertTrue(child.exists(), "rejected write removed the file")
        self.assertEqual(child.read_text(), "original")
        self.assertEqual(sorted(p.name for p in self.scope.iterdir()), ["child.txt"])

    def test_rejected_write_creates_no_file_or_directory(self):
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(self.scope / "new.txt"), b"x", [str(self.scope)])
        self.assertEqual(list(self.scope.iterdir()), [])
        nested = self.outside / "deep" / "dir" / "f.txt"
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(nested), b"x", self.patterns())
        self.assertFalse((self.outside / "deep").exists())

    def test_write_through_symlinked_parent_creates_nothing(self):
        (self.scope / "link").symlink_to(self.outside)
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(self.scope / "link" / "f.txt"), b"x", self.patterns())
        self.assertEqual(list(self.outside.iterdir()), [])

    def test_write_inside_scope_still_works_and_overwrites_single_link_file(self):
        target = self.scope / "new.txt"
        agent.write_file(str(target), b"first", self.patterns())
        agent.write_file(str(target), b"second", self.patterns())
        self.assertEqual(target.read_bytes(), b"second")
        self.assertEqual([p.name for p in self.scope.iterdir()], ["new.txt"])

    def test_write_denies_multiply_linked_destination(self):
        original = self.scope / "a.txt"
        original.write_text("keep")
        os.link(str(original), str(self.scope / "b.txt"))
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(original), b"new", self.patterns())
        self.assertEqual((self.scope / "b.txt").read_text(), "keep")
        self.assertEqual(original.read_text(), "keep")

    def test_write_content_must_be_text_or_bytes(self):
        target = self.scope / "typed.txt"
        for bad in ({"a": 1}, 123, ["x"], None):
            with self.subTest(content=bad):
                with self.assertRaises(ControlPlaneError):
                    agent.execute_local("write_file",
                                        {"path": str(target), "content": bad},
                                        patterns=self.patterns(), timeout=None)
                self.assertFalse(target.exists())

    def test_write_accepts_text_and_valid_base64_and_empty_text(self):
        target = self.scope / "ok.bin"
        agent.execute_local("write_file", {"path": str(target), "content": "text"},
                            patterns=self.patterns(), timeout=None)
        self.assertEqual(target.read_bytes(), b"text")
        agent.execute_local("write_file", {"path": str(target), "content": ""},
                            patterns=self.patterns(), timeout=None)
        self.assertEqual(target.read_bytes(), b"")
        encoded = base64.b64encode(b"\x00\x01").decode()
        agent.execute_local("write_file",
                            {"path": str(target), "content": encoded, "encoding": "base64"},
                            patterns=self.patterns(), timeout=None)
        self.assertEqual(target.read_bytes(), b"\x00\x01")

    def test_write_rejects_malformed_base64(self):
        target = self.scope / "bad.bin"
        with self.assertRaises(ControlPlaneError):
            agent.execute_local("write_file",
                                {"path": str(target), "content": "(FRP)not base64(FRP)",
                                 "encoding": "base64"},
                                patterns=self.patterns(), timeout=None)
        self.assertFalse(target.exists())


class NativeFileOpsTests(_TempTree):
    def setUp(self):
        super().setUp()
        from drlink_mcp_runtime import open_native_file_ops
        self.native = open_native_file_ops()
        if self.native is None:
            self.skipTest("native file ABI unavailable")

    def test_descriptor_boundary_rejects_aliases_and_never_removes_foreign_temp(self):
        outside=self.outside/"file"
        outside.write_bytes(b"outside")
        (self.scope/"link").symlink_to(self.outside)
        for op in (1,2,3):
            code,_,_=self.native.operate(op,self.scope/"link"/"file",b"new" if op==2 else b"")
            self.assertNotEqual(code,0)
        self.assertEqual(outside.read_bytes(),b"outside")
        target=self.scope/"file"
        temp=self.scope/".drlink-ai-file.tmp"
        temp.write_bytes(b"foreign temporary")
        # What an interrupted write left behind neither blocks the next one nor is touched by it.
        code,_,_=self.native.operate(2,target,b"content")
        self.assertEqual(code,0)
        self.assertEqual(target.read_bytes(),b"content")
        self.assertEqual(temp.read_bytes(),b"foreign temporary")

    def test_native_file_receipts_and_exact_limits(self):
        patterns=[str(self.scope)+"/**"]
        path=self.scope/"nested"/"file"
        content=b"x"*agent.MAX_FILE_BYTES
        result=agent.write_file(str(path),content,patterns)
        self.assertEqual(result,{"path":str(path),"bytes":len(content)})
        result=agent.read_file(str(path),patterns)
        self.assertEqual(base64.b64decode(result["content_b64"]),content)
        self.assertFalse(result["truncated"])
        with self.assertRaises(ControlPlaneError):
            agent.write_file(str(path),content+b"y",patterns)
        path.write_bytes(content+b"y")
        with self.assertRaises(ControlPlaneError):
            agent.read_file(str(path),patterns)
        self.assertEqual(agent.delete_file(str(path),patterns),{"path":str(path),"deleted":True})
        with self.assertRaises(agent.LocalFileNotFound):
            agent.read_file(str(path),patterns)
        with self.assertRaises(agent.LocalFileNotFound):
            agent.delete_file(str(path),patterns)
        self.assertFalse(path.exists())

class ServerLocalExecutorTests(_TempTree):
    def setUp(self):
        super().setUp()
        self.env = patch.dict(os.environ,
                              {"DRLINK_MCP_SERVER_ALLOWED_ROOTS": str(self.scope)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def run_worker(self, action, **kwargs):
        return worker_dispatch({"action": action, **kwargs})

    def test_read_denies_hardlink_to_file_outside_the_root(self):
        secret = self.outside / "secret.txt"
        secret.write_text("outside-data")
        alias = self.scope / "alias.txt"
        os.link(str(secret), str(alias))
        with self.assertRaises(ExecutorDenied):
            self.run_worker("read_file", path=str(alias))

    def test_read_single_link_file_still_works(self):
        target = self.scope / "ok.txt"
        target.write_text("hello")
        result = self.run_worker("read_file", path=str(target))
        self.assertEqual(base64.b64decode(result["content_b64"]), b"hello")

    def test_read_fifo_is_denied_without_blocking(self):
        fifo = self.make_fifo(self.scope / "pipe.txt")
        finished, outcome = _run_bounded(
            lambda: self.run_worker("read_file", path=str(fifo)))
        self.assertTrue(finished, "read_file blocked on a FIFO")
        self.assertIsInstance(outcome, ExecutorDenied)

    def test_write_over_fifo_is_denied_without_blocking(self):
        fifo = self.make_fifo(self.scope / "pipe.txt")
        finished, outcome = _run_bounded(
            lambda: self.run_worker("write_file", path=str(fifo), content="x"))
        self.assertTrue(finished, "write_file blocked on a FIFO")
        self.assertIsInstance(outcome, ExecutorDenied)

    def test_write_content_must_be_text(self):
        target = self.scope / "typed.txt"
        for bad in ({"a": 1}, 123, ["x"], None):
            with self.subTest(content=bad):
                with self.assertRaises(ExecutorDenied):
                    self.run_worker("write_file", path=str(target), content=bad)
                self.assertFalse(target.exists())

    def test_write_empty_text_still_creates_an_empty_file(self):
        target = self.scope / "empty.txt"
        self.run_worker("write_file", path=str(target), content="")
        self.assertEqual(target.read_bytes(), b"")


class ReplacedFileTests(_TempTree):
    """A write replaces the content. Who may read or run the file stays as it was."""

    def replace(self, name, mode):
        path = self.scope / name
        if mode is not None:
            path.write_text("old")
            path.chmod(mode)
        agent.write_file(str(path), b"new", [str(self.scope) + "/**"])
        self.assertEqual(path.read_bytes(), b"new")
        return path.stat()

    def test_permissions_stay_and_a_new_file_is_private(self):
        with patch.object(agent, "open_native_file_ops", return_value=None):
            self.assertEqual(self.replace("page", 0o644).st_mode & 0o7777, 0o644)
            self.assertEqual(self.replace("script", 0o755).st_mode & 0o7777, 0o755)
            self.assertEqual(self.replace("new", None).st_mode & 0o7777, 0o600)

    def test_a_cut_off_write_does_not_block_the_next_one(self):
        left = self.scope / ".drlink-ai-page.tmp"
        with patch.object(agent, "open_native_file_ops", return_value=None):
            left.write_text("half")
            with self.assertRaises(FileExistsError):  # another write may be at it
                self.replace("page", 0o644)
            self.assertEqual(left.read_text(), "half")
            os.utime(left, (time.time() - 90,) * 2)
            self.replace("page", 0o644)
            self.assertFalse(left.exists())
            # A name that leads to another file is not ours to remove.
            (self.scope / "other").write_text("kept")
            os.link(self.scope / "other", left)
            os.utime(left, (time.time() - 90,) * 2)
            with self.assertRaises(FileExistsError):
                self.replace("page", 0o644)
        self.assertEqual((self.scope / "other").read_text(), "kept")
        self.assertTrue(left.exists())

    def test_a_group_of_the_account_stays(self):
        others = [group for group in os.getgroups() if group != os.getegid()]
        if not others:
            self.skipTest("the account has one group")
        path = self.scope / "shared"
        path.write_text("old")
        os.chown(path, -1, others[0])
        with patch.object(agent, "open_native_file_ops", return_value=None):
            agent.write_file(str(path), b"new", [str(self.scope) + "/**"])
        self.assertEqual(path.stat().st_gid, others[0])

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX access lists")
    def test_an_access_list_stays_and_its_mask_is_not_given_to_the_group(self):
        path = self.scope / "listed"
        path.write_text("old")
        everyone = 0xffffffff
        acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in (
            (1, 6, everyone), (4, 0, everyone), (8, 6, 34567), (16, 6, everyone), (32, 0, everyone)))
        os.setxattr(path, "system.posix_acl_access", acl)
        with patch.object(agent, "open_native_file_ops", return_value=None):
            agent.write_file(str(path), b"new", [str(self.scope) + "/**"])
            self.assertEqual(path.read_bytes(), b"new")
            self.assertEqual(os.getxattr(path, "system.posix_acl_access"), acl)
            with patch.object(agent.os, "setxattr", side_effect=PermissionError), \
                    self.assertRaisesRegex(ControlPlaneError, "nothing was written"):
                agent.write_file(str(path), b"newer", [str(self.scope) + "/**"])
        self.assertEqual(path.read_bytes(), b"new")

    def test_an_owner_that_cannot_be_kept_refuses_the_write(self):
        path = self.scope / "theirs"
        path.write_text("old")
        real = os.stat

        def theirs(name, *args, **kwargs):
            info = real(name, *args, **kwargs)
            if name == "theirs":
                values = list(info)
                values[4] = info.st_uid + 1
                info = os.stat_result(values)
            return info

        with patch.object(agent, "open_native_file_ops", return_value=None), \
                patch.object(agent.os, "stat", theirs), \
                patch.object(agent.os, "fchown", side_effect=PermissionError):
            with self.assertRaisesRegex(ControlPlaneError, "nothing was written"):
                agent.write_file(str(path), b"new", [str(self.scope) + "/**"])
        self.assertEqual(path.read_text(), "old")
        self.assertEqual(sorted(p.name for p in self.scope.iterdir()), ["theirs"])


class ReplacedFileAttributeTests(unittest.TestCase):
    """The file of the Python way: used where the native library is not available."""

    def setUp(self):
        import drlink_ai_agent as agent
        self.agent = agent
        patch = mock.patch.object(agent, "open_native_file_ops", return_value=None)
        patch.start()
        self.addCleanup(patch.stop)
        folder = tempfile.TemporaryDirectory(prefix="drlink-attributes-")
        self.addCleanup(folder.cleanup)
        self.path = Path(os.path.realpath(folder.name)) / "page"
        self.path.write_text("old", encoding="utf-8")
        self.patterns = [str(self.path.parent) + "/**"]

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux extended attributes")
    def test_user_attributes_stay_also_on_a_read_only_file(self):
        try:
            os.setxattr(str(self.path), "user.drlink.origin", b"kept")
        except OSError as exc:
            self.skipTest("the temporary directory has no user attributes: %s" % exc)
        self.path.chmod(0o444)
        self.agent.write_file(str(self.path), b"new", self.patterns)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "new")
        self.assertEqual(os.getxattr(str(self.path), "user.drlink.origin"), b"kept")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o444)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux extended attributes")
    def test_a_label_is_kept_or_the_write_is_refused(self):
        label = "security.selinux"
        read, write, exists, given = os.getxattr, os.setxattr, os.path.exists, []
        def getxattr(path, name, **options):
            if name != label:
                return read(path, name, **options)
            return b"web_content" if isinstance(path, str) else b"default"
        for refusal in (None, PermissionError(errno.EACCES, "relabel")):
            def setxattr(target, name, value, **options):
                if name != label:
                    return write(target, name, value, **options)
                if refusal:
                    raise refusal
                given.append(value)
            self.path.write_text("old", encoding="utf-8")
            with mock.patch.object(os, "getxattr", getxattr), mock.patch.object(os, "setxattr", setxattr), \
                    mock.patch.object(os.path, "exists", lambda path: path == "/sys/fs/selinux/enforce" or exists(path)):
                if refusal is None:
                    self.agent.write_file(str(self.path), b"new", self.patterns)
                    self.assertEqual(given, [b"web_content"])
                    self.assertEqual(self.path.read_text(encoding="utf-8"), "new")
                else:
                    with self.assertRaisesRegex(self.agent.ControlPlaneError, "security label"):
                        self.agent.write_file(str(self.path), b"new", self.patterns)
                    self.assertEqual(self.path.read_text(encoding="utf-8"), "old")


if __name__ == "__main__":
    unittest.main(verbosity=2)
