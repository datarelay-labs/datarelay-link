#!/usr/bin/env python3
"""Egress connection-log rotation: append, threshold rotate, recreate, continue.

Proves rotation works when the service-specific ``egress/`` directory is
writable (rename/unlink/create), not merely append to a pre-existing inode.
"""
from __future__ import annotations

import importlib.util
import os
import stat
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
from egress_log_test_contract import assert_private_log


def _load(name: str, rel: str):
    path = ROOT / rel
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EG = _load("frp_egress_control_rot", "lib/frp_egress_control.py")


class EgressConnLogRotation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-egress-rot-")
        self.root = Path(self.tmp.name)
        # Root-run tests must never repair permissions on the installed Server.
        sandbox = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.root)})
        sandbox.start()
        self.addCleanup(sandbox.stop)
        self.parent = self.root / "var/log/drlink"
        self.egress_dir = self.parent / "egress"
        self.egress_dir.mkdir(parents=True)
        self.log_path = self.egress_dir / "connections.jsonl"
        # Shared parent traverse-oriented; service dir writable for rotation.
        os.chmod(self.parent, 0o711)
        os.chmod(self.egress_dir, 0o700)
        self._orig_max = EG.CONN_LOG_MAX_BYTES
        self._orig_keep = EG.CONN_LOG_KEEP
        EG.CONN_LOG_MAX_BYTES = 200
        EG.CONN_LOG_KEEP = 3

    def tearDown(self):
        EG.CONN_LOG_MAX_BYTES = self._orig_max
        EG.CONN_LOG_KEEP = self._orig_keep
        self.tmp.cleanup()

    def _emit(self, marker: str, pad: int = 80) -> None:
        EG.emit_conn_log(
            {
                "connection_id": marker,
                "source_ip": "203.0.113.9",
                "hostname": "rot.test",
                "port": 443,
                "protocol": "https",
                "decision": "ALLOW",
                "reason": marker,
                "outcome": "ok",
                "policy_generation": 1,
                "method": "x" * pad,
            },
            path=self.log_path,
        )

    def test_append_rotate_recreate_continue(self):
        # Start with no file — create via append (dir must be writable).
        self.assertFalse(self.log_path.exists())
        self._emit("first", pad=20)
        self.assertTrue(self.log_path.is_file())
        mode_before = stat.S_IMODE(self.log_path.stat().st_mode)
        assert_private_log(self, self.log_path)

        # Seed an over-threshold file, then emit once to force rename+recreate.
        # Directory write is required for os.replace → connections.jsonl.1.
        seed = "SEED-BEFORE-ROTATE\n" + ("z" * (EG.CONN_LOG_MAX_BYTES + 50))
        self.log_path.write_text(seed, encoding="utf-8")
        os.chmod(self.log_path, 0o600)
        self._emit("post-rotate", pad=10)

        rotated = Path(str(self.log_path) + ".1")
        self.assertTrue(rotated.is_file(), "threshold rotation must rename into .1")
        self.assertIn("SEED-BEFORE-ROTATE", rotated.read_text(encoding="utf-8"))
        # Active log was recreated empty then appended — not left as the seed blob.
        active = self.log_path.read_text(encoding="utf-8")
        self.assertNotIn("SEED-BEFORE-ROTATE", active)
        self.assertIn("post-rotate", active)
        self.assertLess(
            self.log_path.stat().st_size,
            len(seed),
            "active log must be recreated, not left as the over-threshold seed",
        )
        assert_private_log(self, self.log_path)

        # Continued append after rotation.
        before = self.log_path.stat().st_size
        self._emit("after-rotate", pad=10)
        self.assertGreater(self.log_path.stat().st_size, before)
        self.assertIn("after-rotate", self.log_path.read_text(encoding="utf-8"))

    def test_short_writes_preserve_complete_append_and_rotation(self):
        import json
        real_write = os.write
        def short_write(fd, data):
            return real_write(fd, data[:17])
        with mock.patch.object(EG.os, "write", side_effect=short_write):
            self._emit("first")
            original = self.log_path.read_bytes()
            self.assertEqual(json.loads(original)["connection_id"], "first")
            self._emit("second")
        self.assertEqual(Path(str(self.log_path) + ".1").read_bytes(), original)
        self.assertEqual(json.loads(self.log_path.read_bytes())["connection_id"], "second")

    def test_append_error_after_partial_write_preserves_existing_records(self):
        self._emit("before")
        original = self.log_path.read_bytes()
        EG.CONN_LOG_MAX_BYTES = 1024 * 1024
        real_write = os.write
        calls = 0
        def failed_write(fd, data):
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, data[:17])
            raise OSError("fixture write failure")
        with mock.patch.object(EG.os, "write", side_effect=failed_write), \
                mock.patch.object(EG, "_note_conn_log_failure") as failure:
            self._emit("incomplete")
            failure.assert_called_once()
        self.assertEqual(self.log_path.read_bytes(), original)
        self._emit("after")
        self.assertIn(b"after", self.log_path.read_bytes())

    def test_failed_rotation_copy_does_not_truncate_active_log(self):
        self._emit("before")
        original = self.log_path.read_bytes()
        real_write = os.write
        calls = 0
        def failed_copy(fd, data):
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, data[:17])
            if calls == 2:
                raise OSError("fixture copy failure")
            return real_write(fd, data)
        with mock.patch.object(EG.os, "write", side_effect=failed_copy), \
                mock.patch.object(EG, "_note_conn_log_failure") as failure:
            self._emit("after")
            failure.assert_called_once()
        active = self.log_path.read_bytes()
        self.assertTrue(active.startswith(original))
        self.assertIn(b"after", active)
        self.assertFalse(Path(str(self.log_path) + ".1").exists())

    def test_rotation_keeps_bound(self):
        for i in range(40):
            self._emit("k-%d" % i, pad=50)
        self.assertTrue(self.log_path.is_file())
        self.assertTrue(Path(str(self.log_path) + ".1").is_file())
        self.assertFalse(Path(str(self.log_path) + ".4").exists())


if __name__ == "__main__":
    unittest.main()
