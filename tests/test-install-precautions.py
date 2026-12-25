#!/usr/bin/env python3
"""What the installer and the updater check before they touch the system."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Precautions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def bash(self, script, **env):
        return subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=60,
                              env={**os.environ, "T": str(self.dir), **env})

    def installer(self, script, **env):
        """Functions of the installer with a systemctl of the test and no test mode."""
        return self.bash("""
set -uo pipefail
source ./install-server.sh
frp_server_test_mode() { return 1; }
frp_server_skip_systemd() { return 1; }
frp_server_fs() { printf '%s%s' "$T/root" "$1"; }
dpkg-query() { return 1; }
rpm() { return 1; }
""" + script, **env)

    def test_a_running_nginx_of_any_package_is_a_conflict(self):
        for state, refused in (("active", True), ("enabled", True), ("present", False), ("absent", False)):
            with self.subTest(state=state):
                done = self.installer("""
FRP_DEPLOYMENT_MODE=single443 EXISTING_DEPLOYMENT_MODE=direct
frp_mode_is_single443() { return 0; }
frp_server_systemctl() {
  echo "$*" >>"$T/calls"
  case "$1:$STATE" in
    is-active:active|is-enabled:active|is-enabled:enabled|cat:active|cat:enabled|cat:present) return 0 ;;
  esac
  return 1
}
rm -f "$T/calls"
frp_nginx_preflight || { echo REFUSED; exit 0; }
frp_nginx_reconcile_distro_unit
echo "OURS=$FRP_NGINX_PACKAGE_INSTALLED_BY_PROJECT"
""", STATE=state)
                self.assertEqual("REFUSED" in done.stdout, refused, done.stdout + done.stderr)
                calls = (self.dir / "calls").read_text()
                self.assertEqual("stop nginx.service" in calls, state == "absent", calls)
                if not refused:
                    self.assertIn("OURS=%d" % (state == "absent"), done.stdout)

    def test_the_frontend_is_stopped_while_its_unit_exists(self):
        unit = self.dir / "root/etc/systemd/system/drlink-frontend.service"
        unit.parent.mkdir(parents=True)
        for stops in (True, False):
            with self.subTest(stops=stops):
                unit.write_text("[Unit]\n")
                done = self.installer("""
running=1
frp_server_systemctl() {
  case "$1" in
    disable) [[ -f "$T/root/etc/systemd/system/drlink-frontend.service" ]] || return 1
             [[ "$STOPS" == 1 ]] && running=0; return 0 ;;
    is-active) [[ "$running" == 1 ]] ;;
  esac
}
frp_server_stop_frontend && echo STOPPED || echo RUNS
""", STOPS=str(int(stops)))
                self.assertEqual(done.stdout.strip(), "STOPPED" if stops else "RUNS", done.stderr)
        source = (ROOT / "install-server.sh").read_text()
        self.assertLess(source.index("if ! frp_server_stop_frontend"), source.index('rm -f "$unit_frontend" "$frontend_conf"'))

    def test_without_a_temporary_directory_nothing_is_written(self):
        done = self.bash('source lib/frp-common.sh; d="$(frp_secure_mktemp_dir)"; echo "rc=$? d=[$d]"',
                         TMPDIR=str(self.dir / "missing"))
        self.assertIn("rc=1 d=[]", done.stdout)
        self.assertIn("no temporary directory", done.stderr)

    def test_files_are_never_prepared_in_the_system_itself(self):
        done = self.bash("""
source lib/frp-common.sh; source lib/frp-server-upgrade.sh
install() { echo "install ${@: -1}" >>"$T/calls"; }
mkdir() { echo "mkdir ${@: -1}" >>"$T/calls"; }
for target in "" / relative; do frp_server_upgrade_stage "$PWD" "$target" && echo "WROTE [$target]"; done
[[ -e "$T/calls" ]] && cat "$T/calls"
echo END
""")
        self.assertEqual(done.stdout.strip(), "END", done.stderr)
        for path in ("lib/frp-server-upgrade.sh", "lib/frp-client-common.sh", "install-client.sh", "install-server.sh",
                     "tools/frp-update", "tools/frp-project-update"):
            for line in (ROOT / path).read_text().splitlines():
                if '="$(frp_secure_mktemp_dir)"' in line:
                    self.assertRegex(line, r"\|\| (return|exit) 1", path)


if __name__ == "__main__":
    unittest.main()
