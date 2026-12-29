#!/usr/bin/env python3
"""An update never closes the state directories to the services without root.

They decide every new connection from the Control DB. A directory that was
closed at the start of an update and opened again near its end refused all new
connections of all Agents in between (11 to 50 seconds).
"""
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def mode(path):
    return stat.S_IMODE(os.stat(str(path)).st_mode)


class UpdateKeepsAccess(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-update-access-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "var/lib/drlink"

    def bash(self, script):
        env = {**os.environ, "FRP_SERVER_TEST_ROOT": str(self.root), "FRP_DEPLOY_TEST_ROOT": str(self.root)}
        done = subprocess.run(["bash", "-c", "set -e; . lib/frp-common.sh; " + script], cwd=str(ROOT), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout.decode())

    def test_the_update_record_leaves_an_open_state_directory_open(self):
        self.state.mkdir(parents=True)
        os.chmod(str(self.state), 0o710)
        self.bash("frp_txn_write project-update commit 2.4.0 2.4.0")
        self.assertEqual(mode(self.state), 0o710)
        self.assertTrue([p for p in self.state.iterdir() if "pending" in p.name])

    def test_a_state_directory_it_has_to_make_is_closed(self):
        self.bash("frp_txn_write project-update commit 2.4.0 2.4.0")
        self.assertEqual(mode(self.state), 0o700)

    def test_nothing_else_closes_them_while_services_run(self):
        upgrade = (ROOT / "lib/frp-server-upgrade.sh").read_text(encoding="utf-8")
        for line in upgrade.splitlines():
            if re.search(r'chmod 0?600 "\$db_file"', line):
                self.assertIn('"$created" != "1"', line)
        install = (ROOT / "install-server.sh").read_text(encoding="utf-8")
        frontend = install[install.index("write_frontend_config() {"):]
        frontend = frontend[:frontend.index("\n}\n")]
        for line in frontend.splitlines():
            if "chmod 700" in line and re.search(r"run_dir|log_dir|\$d\b", line):
                self.assertIn('[[ -d "$d" ]] ||', line)


if __name__ == "__main__":
    unittest.main()
