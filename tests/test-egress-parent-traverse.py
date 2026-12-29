#!/usr/bin/env python3
"""Service-user traverse for /run/drlink and /var/log/drlink parents.

0700 on the parent blocks drlink-egress even when the child is writable.
Repair is group-execute 0710 (not world 0755) and must not open unrelated
directories. Connection-audit failures must be visible.
"""
from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "frp_egress_control_traverse", ROOT / "lib" / "frp_egress_control.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EG = _load()


def _sudo(*args, **kwargs):
    return subprocess.run(["sudo", "-n", *args], **kwargs)


def _sudo_works() -> bool:
    if shutil.which("sudo") is None:
        return False
    proc = _sudo("true", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if proc.returncode != 0:
        return False
    return _sudo(
        "id", "drlink-egress", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0


class ConnLogFailureVisible(unittest.TestCase):
    def test_untraversable_parent_is_diagnosed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log_dir = Path(tmp.name) / "var/log/drlink"
        egress = log_dir / "egress"
        egress.mkdir(parents=True)
        log_path = egress / "connections.jsonl"
        log_path.write_text("", encoding="utf-8")
        event = {
            "decision": "ALLOW",
            "hostname": "allowed.test",
            "port": 443,
            "source_ip": "127.0.0.1",
            "reason": "rule",
        }
        # root can bypass mode 000 (CAP_DAC_OVERRIDE). Exercise the same real
        # denied filesystem access in a disposable nonprivileged subprocess
        # when the full suite itself runs as root.
        if os.geteuid() == 0:
            import json
            import pwd

            account = pwd.getpwnam("nobody")
            os.chmod(tmp.name, 0o755)
            # The parent, not the file or leaf, must be the denial boundary.
            os.chmod(egress, 0o777)
            os.chmod(log_path, 0o666)
            module = Path(tmp.name) / "frp_egress_control.py"
            shutil.copyfile(ROOT / "lib/frp_egress_control.py", module)
            os.chmod(module, 0o644)
            os.chmod(log_dir, 0)

            def drop_privileges():
                os.setgroups([])
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)

            try:
                result = subprocess.run(
                    [sys.executable, "-B", "-c",
                     "import json, sys, frp_egress_control as eg; "
                     "eg.emit_conn_log(json.loads(sys.argv[1]), path=sys.argv[2])",
                     json.dumps(event), str(log_path)],
                    cwd=tmp.name, preexec_fn=drop_privileges,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    check=True,
                )
                text = result.stderr
            finally:
                os.chmod(log_dir, 0o755)
        else:
            os.chmod(log_dir, 0)
            buf = io.StringIO()
            try:
                with redirect_stderr(buf):
                    EG.emit_conn_log(event, path=log_path)
                text = buf.getvalue()
            finally:
                os.chmod(log_dir, 0o755)
        self.assertIn("connection audit unavailable", text)
        self.assertIn(str(log_path), text)
        self.assertEqual(log_path.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
