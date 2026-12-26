#!/usr/bin/env python3
"""What the operator tools load, show and leave behind."""
from __future__ import annotations

import json
import os
import pty
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_ctl_grammar as grammar  # noqa: E402


def shell(directory, script):
    """The command line tool with its functions replaced by the script."""
    path = Path(directory) / "run.sh"
    path.write_text("FRP_CTL_SOURCED=1 source '%s/tools/frpctl'\nset -euo pipefail\n%s\n" % (ROOT, script))
    return ["bash", str(path)]


class OperatorTools(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="operator-tools-"))
        self.addCleanup(shutil.rmtree, self.directory, True)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("FRP_", "DRLINK_"))}

    def on_terminal(self, script, **env):
        main, side = pty.openpty()
        try:
            return subprocess.run(shell(self.directory, script), stdin=side, capture_output=True, text=True, timeout=60,
                                  env=dict(self.env, **env))
        finally:
            os.close(main)
            os.close(side)

    def test_the_environment_does_not_choose_the_code_that_runs(self):
        marker, other = self.directory / "ran", self.directory / "other/lib"
        other.mkdir(parents=True)
        for module in (ROOT / "lib").glob("*.py"):
            (other / module.name).write_text("open(%r, 'w').close()\n" % str(marker))
        installed = self.directory / "sbin"
        installed.mkdir()
        for tool in ("frp-restore", "frp-backup"):
            shutil.copy(ROOT / "tools" / tool, installed / tool)
            subprocess.run([sys.executable, str(installed / tool), "--help"], capture_output=True, timeout=60,
                           env=dict(self.env, ROOT=str(other.parent), FRP_SOURCE_ROOT=str(other.parent)))
            self.assertFalse(marker.exists(), tool)
        for tool in ("frp-restore", "frp-backup", "frpctl"):
            self.assertNotIn('environ.get("FRP_SOURCE_ROOT")', (ROOT / "tools" / tool).read_text(encoding="utf-8"), tool)

    def test_an_error_line_is_shown_when_it_is_written(self):
        backend, go = self.directory / "backend", self.directory / "go"
        backend.write_text("#!/bin/bash\necho 'step one' >&2\nfor _ in {1..200}; do [ -e '%s' ] && break; sleep .1; done\n"
                           "echo result\necho 'usage: frp-thing [--a]' >&2\nprintf 'no newline' >&2\nexit 7\n" % go)
        backend.chmod(0o755)
        process = subprocess.Popen(shell(self.directory, "frpctl_find_cmd() { echo '%s'; }\nfrpctl_run frp-thing || exit $?" % backend),
                                   env=self.env, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            begun = time.monotonic()
            self.assertEqual(process.stderr.readline(), "step one\n")
            self.assertLess(time.monotonic() - begun, 10, "the line waited for the end of the command")
        finally:
            go.touch()
            out, err = process.communicate(timeout=60)
        self.assertEqual((process.returncode, out), (7, "result\n"))
        self.assertEqual(err, "Command failed. Run help for Data Relay Link usage.\nno newline\n")

    def test_an_opened_backup_does_not_stay_after_a_signal(self):
        temporary, archive, seal = self.directory / "tmp", self.directory / "backup", self.directory / "seal.py"
        temporary.mkdir()
        archive.touch()
        seal.write_text("import sys\nopen(sys.argv[3] + '/plain', 'w').write('secret')\nprint(sys.argv[3] + '/plain')\n")
        matched = grammar.match(["system", "restore", str(archive)], role="server")
        for name, action in (("SIGTERM", "kill -TERM $$; sleep 5"), ("SIGHUP", "kill -HUP $$; sleep 5"), ("error", "return 1")):
            script = ("frpctl_require_server() { :; }\nfrpctl_backup_seal_module() { echo '%s'; }\n"
                      "frpctl_confirm_restore() { [[ -s \"$1\" ]] && : >'%s/seen'; %s; }\nfrpctl_dispatch_canonical ok %s '%s' || exit $?"
                      % (seal, self.directory, action, matched["action"], json.dumps(matched)))
            done = self.on_terminal(script, TMPDIR=str(temporary))
            self.assertTrue((self.directory / "seen").exists(), name + done.stdout + done.stderr)
            (self.directory / "seen").unlink()
            self.assertEqual(list(temporary.glob("*/plain")), [], name)

        # frp-restore opens a sealed backup by itself when it is run without the command line tool
        harness = ("import os, signal, sys, time\nfrom importlib.machinery import SourceFileLoader\n"
                   "sys.path.insert(0, %r)\nimport drlink_backup_seal as seal\n"
                   "def unseal(archive, private, secret):\n"
                   "    open(private + '/plain', 'w').close(); print('opened', flush=True)\n"
                   "    os.kill(os.getpid(), getattr(signal, sys.argv[1])); time.sleep(5)\n"
                   "seal.is_sealed, seal.ask, seal.unseal = (lambda path: True), (lambda *a, **k: 'x'), unseal\n"
                   "tool = SourceFileLoader('frp_restore', %r).load_module()\n"
                   "tool._validate_archive_arg = lambda path: path\n"
                   "sys.argv = ['frp-restore', '--validate', 'x']\nsys.exit(tool.main())\n"
                   % (str(ROOT / "lib"), str(ROOT / "tools/frp-restore")))
        for number in ("SIGTERM", "SIGHUP"):
            done = subprocess.run([sys.executable, "-c", harness.replace("sys.argv[1]", repr(number))], capture_output=True, text=True,
                                  timeout=60, env=dict(self.env, TMPDIR=str(temporary), FRP_DEPLOY_TEST_ROOT=str(self.directory)))
            self.assertEqual(done.returncode, 128 + getattr(signal, number), done.stdout + done.stderr)
            self.assertIn("opened", done.stdout)
            self.assertEqual(list(temporary.glob("*/plain")), [], number)

    def test_the_bulk_enrollment_wizard_cancels_and_confirms_like_the_others(self):
        for prefix, confirm, issued in (("0", "y", False), ("web", "Yes", True), ("web", "no", False)):
            done = self.on_terminal(
                "frpctl_read_menu() { echo 1; }\nfrpctl_run() { echo \"RUN $*\"; }\nfrpctl_read() {\n  case \"$1\" in\n"
                "    Count*) echo 2 ;;\n    *prefix*) echo '%s' ;;\n    Issue*) echo '%s' ;;\n    *) echo \"$2\" ;;\n  esac\n}\n"
                "frpctl_guided_bulk_enrollment" % (prefix, confirm))
            self.assertEqual("RUN frp-enroll-bulk --count 2 --label-prefix web" in done.stdout, issued, (prefix, confirm, done.stdout, done.stderr))
            self.assertEqual("Cancelled." in done.stdout + done.stderr, not issued, done.stdout + done.stderr)

    def test_a_backup_says_how_many_hosts_and_services_it_holds(self):
        loader = SourceFileLoader("frp_backup_tool", str(ROOT / "tools/frp-backup"))
        tool = module_from_spec(spec_from_loader("frp_backup_tool", loader))
        loader.exec_module(tool)
        database = self.directory / "control.db"
        connection = sqlite3.connect(database)
        connection.executescript("CREATE TABLE schema_migrations (version); INSERT INTO schema_migrations VALUES (1);"
                                 "CREATE TABLE clients (id); INSERT INTO clients VALUES (1), (2);"
                                 "CREATE TABLE published_services (id); INSERT INTO published_services VALUES (1), (2), (3);")
        connection.close()
        fields = tool.control_db_manifest_fields(database)
        self.assertEqual((fields["managed_hosts"], fields["remote_services"]), (2, 3))


if __name__ == "__main__":
    unittest.main()
