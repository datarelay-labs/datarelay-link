#!/usr/bin/env python3
"""What the installer and the updater check before they touch the system, and that
an installation which did not do all of its work never calls itself complete."""
import json
import os
import re
import shutil
import sqlite3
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

    def test_a_reinstall_leaves_the_nginx_of_the_operator_alone(self):
        """A single443 Server never needs nginx.service off, unless its own package setup was cut off."""
        record = self.dir / "root/var/lib/drlink/nginx-ownership"
        record.parent.mkdir(parents=True)
        for name, mode, disabled, stopped in (
                ("operator", "single443", 1, False), ("no record", "single443", None, False),
                ("cut off while the package was added", "direct", 0, True)):
            with self.subTest(name):
                if disabled is None:
                    record.unlink()
                else:
                    record.write_text("NGINX_PACKAGE_INSTALLED_BY_PROJECT=1\n"
                                      "NGINX_DISTRO_DISABLED_BY_PROJECT=%d\n" % disabled)
                done = self.installer("""
FRP_DEPLOYMENT_MODE=single443 EXISTING_DEPLOYMENT_MODE=$MODE
running=1
frp_server_systemctl() {
  echo "$*" >>"$T/calls"
  case "$1" in
    stop) running=0 ;;
    is-active|is-enabled) [[ "$running" == 1 ]] ;;
  esac
}
rm -f "$T/calls"
frp_nginx_preflight && frp_nginx_reconcile_distro_unit && echo DONE
""", MODE=mode)
                self.assertIn("DONE", done.stdout, done.stderr)
                self.assertEqual("stop nginx.service" in (self.dir / "calls").read_text(), stopped)
                self.assertIn("stopped and disabled" if stopped else "stays as it is", done.stdout)
                self.assertIn("DISABLED_BY_PROJECT=%d" % (disabled is not None), record.read_text())

    def test_a_package_that_could_not_be_added_is_not_ours_later(self):
        """After a failed first run the operator installs nginx for a site of their own."""
        record = self.dir / "root/var/lib/drlink/nginx-ownership"
        record.parent.mkdir(parents=True)
        for part, kept in ((0, False), (1, True)):
            with self.subTest(part_of_the_package_is_there=bool(part)):
                record.unlink(missing_ok=True)
                self.check_failed_package(record, part, kept)

    def check_failed_package(self, record, part, kept):
        done = self.installer("""
FRP_DEPLOYMENT_MODE=single443 EXISTING_DEPLOYMENT_MODE=direct PACKAGE_MANAGER=apt
frp_mode_is_single443() { return 0; }
frp_server_test_mode() { return 1; }
frp_packages_for_missing() { PACKAGES=(nginx); }
added=0
install_dependencies_apt() { added=$PART; return 1; }
frp_nginx_bin() { :; }
frp_server_systemctl() { [[ "$1" == cat && "$added" == 1 ]]; }
frp_nginx_preflight || exit 3
if frp_ensure_nginx; then exit 4; fi
echo RAN
""", PART=str(part))
        self.assertIn("RAN", done.stdout, done.stderr)
        self.assertEqual(record.exists(), kept, record.exists() and record.read_text())

    def test_listen_ports_do_not_collide_with_the_product_itself(self):
        def resolve(**ports):
            values = {"FRP_CONTROL_PUBLIC_PORT": "443", "FRP_CONTROL_LISTEN_PORT": "7000",
                      "FRP_ALLOCATOR_LISTEN_PORT": "6099", **ports}
            return self.bash("""
source ./install-server.sh
export FRP_SERVER_TEST_ROOT="$T/none" FRP_PUBLIC_HOST=203.0.113.10 FRP_PUBLIC_HOSTNAME= FRP_INTERNAL_IP=10.0.0.1
frp_has_tty() { return 1; }
load_existing_server_config && resolve_server_settings && echo ACCEPTED
""", **values)
        self.assertIn("ACCEPTED", resolve().stdout, resolve().stderr)
        for ports in ({"FRP_ALLOCATOR_LISTEN_PORT": "6103"}, {"FRP_ALLOCATOR_LISTEN_PORT": "6200"},
                      {"FRP_CONTROL_LISTEN_PORT": "6101"}, {"FRP_CONTROL_LISTEN_PORT": "6250"},
                      {"FRP_DEPLOYMENT_MODE": "single443", "FRP_EGRESS_LISTEN_PORT": "443"}):
            with self.subTest(ports):
                done = resolve(**ports)
                self.assertNotIn("ACCEPTED", done.stdout)
                self.assertRegex(done.stderr, "ERROR: .* port %s " % list(ports.values())[-1], done.stdout)

    def test_without_a_package_of_pyyaml_the_installation_stops(self):
        for module, code in (("yaml", 1), ("cryptography", 0)):
            with self.subTest(module):
                done = self.bash("""
source lib/frp-common.sh
PACKAGE_MANAGER=dnf FRP_DEPENDENCY_ROLE=server MISSING_COMMANDS=()
frp_collect_missing_commands() { MISSING_COMMANDS=(); }
frp_amazon_linux_2() { return 1; }
frp_el8_family() { return 0; }
frp_target_python_mm() { echo 3.10; }
frp_prefer_newer_python() { return 0; }
frp_python_module_importable() { [[ "$1" != "$MODULE" ]]; }
ensure_dependencies || { echo "rc=$?"; exit 0; }
echo rc=0
""", MODULE=module)
                self.assertEqual(done.stdout.strip(), "rc=%d" % code, done.stderr)
                self.assertEqual("PyYAML is required" in done.stderr, code == 1, done.stderr)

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


class ServerInstallation(unittest.TestCase):
    """The installer itself, in a directory of the test."""

    @classmethod
    def setUpClass(cls):
        """One finished installation; every test works on a copy of it."""
        cls.shared = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.shared.cleanup)
        first = cls("install")
        first.setUp(Path(cls.shared.name))
        assert first.install().returncode == 0 and first.complete

    def setUp(self, base=None):
        if base is None:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            base = Path(tmp.name)
            shutil.copytree(str(Path(self.shared.name) / "server"), str(base / "server"), symlinks=True)
        self.root = base / "server"
        self.root.mkdir(exist_ok=True)
        frps = base / "frps"
        frps.write_text('#!/bin/sh\n[ "${1:-}" = --version ] && echo "frps version 0.72.1"\nexit 0\n')
        frps.chmod(0o755)
        self.state = self.root / "var/lib/drlink"
        self.inventory = self.state / "runtime/client-inventory.json"
        self.env = {**os.environ, "FRP_SERVER_TEST_ROOT": str(self.root), "FRP_PUBLIC_HOST": "203.0.113.10",
                    "FRP_PUBLIC_HOSTNAME": "", "FRP_INTERNAL_IP": "10.0.0.1", "FRP_INSTALL_HOOK_SKIP_SYSTEMD": "1",
                    "FRP_INSTALL_HOOK_NEW_BINARY": str(frps), "FRP_TEST_ARCH": "amd64"}

    # The slow parts that no test here is about: the packages for Agents and one Python per checksum.
    FASTER = """
frp_server_install_qualified_artifacts() { :; }
frp_file_sha256() { [[ ! -f "$1" ]] || sha256sum <"$1" | cut -c1-64 | tr -d '\\n'; }
"""

    def install(self, override=""):
        actions = self.state / "install-actions.log"
        if actions.exists():
            actions.unlink()
        done = subprocess.run(["bash", "-c", "source ./install-server.sh\nset -euo pipefail\n%s\n%s\n"
                               "frp_server_main || exit $?" % (self.FASTER, override)],
                              cwd=ROOT, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=300, env=self.env, start_new_session=True)
        text = actions.read_text() if actions.exists() else ""
        self.restarted = set(re.findall(r"^restart (\S+)$", text, re.M))
        self.complete = "installation complete" in done.stdout
        return done

    def test_a_step_that_fails_is_never_an_installation(self):
        for name, override in {
                "directories and accounts": "frp_server_ensure_sandbox_dirs() { return 1; }",
                "directories and accounts, second time": """
frp_server_ensure_sandbox_dirs() { [[ -z "${again:-}" ]] || return 1; again=1; }""",
                "frps.toml": "write_frps_toml() { return 1; }",
                "certificates": "frp_ensure_server_pki() { echo CA_FINGERPRINT=x; return 1; }",
                "existing configuration": "load_existing_server_config() { return 1; }",
                "version record": "frp_write_version_file() { return 1; }",
                "journal": "frp_txn_clear() { return 1; }"}.items():
            with self.subTest(name):
                done = self.install(override)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertFalse(self.complete)
                self.assertIn("ERROR", done.stderr) if "existing" not in name else None
        self.assertEqual(self.install().returncode, 0)

    def test_an_unusable_inventory_is_never_an_installation(self):
        self.inventory.write_text('{"schema_version": 1, "clients": []}')
        done = self.install()
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(self.complete)
        self.assertIn("drlink system restore", done.stderr)

    def test_a_lost_inventory_is_not_replaced_by_an_empty_one(self):
        db = sqlite3.connect(str(self.state / "drlink.db"))
        columns = [row for row in db.execute("PRAGMA table_info(clients)") if row[3] or row[5]]
        db.execute("INSERT INTO clients (%s) VALUES (%s)" % (
            ", ".join(row[1] for row in columns), ", ".join("?" for _ in columns)),
            ["a" * 32 if "id" in row[1] else 0 if "INT" in row[2].upper() else "x" for row in columns])
        db.commit()
        db.close()
        self.inventory.unlink()
        legacy = self.state / "registry.json"
        for old_file in (False, True):
            with self.subTest(old_file=old_file):
                if old_file:
                    legacy.write_text(json.dumps({"schema_version": 2, "reserved": [], "clients": {}}))
                done = self.install()
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("drlink system restore", done.stderr)
                self.assertIn("FAILURE_CLASS=RECOVERY_REQUIRED", done.stdout)
                self.assertFalse(self.inventory.exists())
                self.assertFalse(self.complete)

    SERVICES = {"drlink-server", "drlink-allocator", "drlink-access", "drlink-egress", "drlink-tcp-egress",
                "drlink-mcp-bridge"}

    def test_a_rerun_finishes_what_an_interrupted_one_left(self):
        self.assertEqual((self.install().returncode, self.restarted), (0, set()))
        # Cut off after the files are in place, before one service was started.
        cut = self.install("frp_server_prepare_mcp_executor() { kill -9 $$; }")
        self.assertNotEqual(cut.returncode, 0)
        self.assertTrue((self.state / "server-update-pending.json").exists())
        self.assertEqual((self.install().returncode, self.restarted), (0, self.SERVICES))
        self.assertTrue(self.complete)

    def test_a_rerun_starts_a_service_that_does_not_run(self):
        for down in ({"drlink-egress"}, self.SERVICES):
            with self.subTest(down):
                done = self.install("frp_server_unit_is_down() { [[ ' %s ' == *\" $1 \"* ]]; }" % " ".join(down))
                self.assertEqual((done.returncode, self.restarted), (0, down))
        checked = self.install("frp_server_health_access() { return 1; }")
        self.assertNotEqual(checked.returncode, 0)
        self.assertFalse(self.complete)

    def test_a_reinstall_keeps_the_access_of_running_services(self):
        shared = (self.state, self.state / "runtime", self.root / "etc/drlink")
        for path in shared:
            path.chmod(0o750)
        done = self.install("write_server_config() { stat -c %%a %s >&2; return 1; }"
                            % " ".join('"%s"' % path for path in shared))
        self.assertIn("750\n750\n750\n", done.stderr)


class AgentHost(unittest.TestCase):
    """The shell library of the Agent, in a directory of the test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "agent"
        self.scratch = Path(self.tmp.name) / "tmp"
        self.scratch.mkdir()
        for name in ("etc/frp", "etc/drlink", "var/lib/drlink"):
            (self.root / name).mkdir(parents=True)

    def agent(self, script, source="lib/frp-common.sh lib/frp-client-common.sh", **env):
        """No terminal: a session of its own and nothing on stdin."""
        load = "".join("source ./%s\n" % name for name in source.split())
        return subprocess.run(["bash", "-c", load + "set -uo pipefail\n" + script], cwd=ROOT, capture_output=True,
                              text=True, timeout=60, stdin=subprocess.DEVNULL, start_new_session=True,
                              env={**os.environ, "FRP_CLIENT_TEST_ROOT": str(self.root), "T": self.tmp.name,
                                   "TMPDIR": str(self.scratch), "FRP_SKIP_CONNECTIVITY_CHECK": "1", **env})

    def write(self, name, value, mode=0o600):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        path.chmod(mode)
        return path

    def test_the_end_of_the_input_is_not_an_answer(self):
        self.assertNotIn("CONFIRMED", self.agent("frp_confirm_yes && echo CONFIRMED").stdout)
        self.assertNotIn("CONFIRMED", self.agent("frp_confirm_yes && echo CONFIRMED", FRP_CLIENT_TEST_INPUT="").stdout)
        self.assertIn("CONFIRMED", self.agent("frp_confirm_yes && echo CONFIRMED", FRP_CLIENT_TEST_INPUT="\n").stdout)
        for given in (None, "", "1\n", "1\n1\n\n\n\n", "1\n1\n\n\n\n3\n"):
            with self.subTest(given=given):
                env = {} if given is None else {"FRP_CLIENT_TEST_INPUT": given}
                done = self.agent("SERVICES_FILE=\"$T/services.json\"; services_init; collect_services && echo COLLECTED || echo STOPPED", "install-client.sh",
                                  FRP_CLIENT_SOURCED="1", **env)
                self.assertIn("STOPPED", done.stdout, done.stderr)
                self.assertIn("set FRP_SERVICES_JSON", done.stderr)
                self.assertLess(len(done.stdout), 9000)

    def test_a_page_of_a_proxy_is_named_as_such(self):
        done = self.agent("""
frp_identity_public_fingerprint() { echo ab; }
frp_entry_claim_payload() { :; }
frp_allocator_curl() { echo '<html>502 Bad Gateway</html>'; }
frp_entry_registration_response https://server.example Abcdefgh machine host "$T/request" || echo "rc=$?"
""")
        self.assertIn("rc=1", done.stdout)
        self.assertNotIn("Traceback", done.stderr)
        self.assertRegex(done.stderr, "ERROR: the answer did not come from the DRLink Server.*run the same command again")

    def test_resume_repairs_an_unreadable_record(self):
        for text in ("{", "", json.dumps({"intent": "paused"})):
            with self.subTest(text):
                self.write("var/lib/drlink/agent-lifecycle.json", text)
                done = self.agent("frp_client_resume_cmd && ! frp_client_is_paused && echo RUNNING",
                                  FRP_CLIENT_TEST_RUNTIME="active", FRP_CLIENT_TEST_AUTOSTART="enabled")
                self.assertIn("RUNNING", done.stdout, done.stderr)
                self.assertIn("already active", done.stdout)

    def test_a_stopped_service_is_not_unknown(self):
        for said, code, shown in (("inactive", 3, "inactive"), ("failed", 3, "failed"), ("", 1, "unknown"),
                                  ("active", 0, "active")):
            done = self.agent("unset FRP_CLIENT_TEST_ROOT\nsystemctl() { printf '%%s' '%s'; return %d; }\n"
                              "frp_client_service_status" % (said, code))
            self.assertEqual(done.stdout, shown)

    def test_the_proxy_setting_is_used_wherever_the_file_is_rendered(self):
        services = self.write("services.json", [])
        render = 'render_frpc_toml "%s" 203.0.113.10 443 token host "%s" tcp && cat "%s"'
        work = self.scratch / "work/frpc.toml"
        self.assertNotIn("proxyURL", self.agent(render % (work, services, work)).stdout)
        self.write("etc/frp/agent-proxy.json", {"version": 1, "url": "http://proxy.example:3128"})
        for path in (work, self.root / "etc/frp/frpc.toml"):
            done = self.agent(render % (path, services, path))
            self.assertIn('transport.proxyURL = "http://proxy.example:3128"', done.stdout, done.stderr)

    def installed(self):
        done = self.agent('frp_client_install_management_files "$PWD" && frp_client_write_version_file')
        self.assertEqual(done.returncode, 0, done.stderr)
        return self.root / "usr/local/bin/frp-client"

    ONE_FILE_FAILS = """
%s() { [[ "${*: -1}" != *%s* ]] || { echo "No space left on device" >&2; return 1; }; command %s "$@"; }
"""

    def test_a_file_that_is_not_written_ends_the_installation_of_files(self):
        done = self.agent(self.ONE_FILE_FAILS % ("mv", "frp_health_check.py", "mv") +
                          'if frp_client_install_management_files "$PWD"; then echo COMPLETE; fi')
        self.assertNotIn("COMPLETE", done.stdout)
        self.assertEqual(done.stdout, "")

    def test_an_incomplete_snapshot_never_removes_a_file(self):
        tool = self.installed()
        before = tool.read_bytes()
        failed = self.agent(self.ONE_FILE_FAILS % ("install", "/frp-client", "install") +
                            'if frp_client_upgrade_backup_tools >/dev/null; then echo SAVED; fi')
        self.assertNotIn("SAVED", failed.stdout)
        self.assertIn("could not be saved before the update", failed.stderr)
        backup = Path(self.agent("frp_client_upgrade_backup_tools").stdout)
        (backup / "files/usr/local/bin/frp-client").unlink()
        done = self.agent('frp_client_upgrade_restore_tools "%s" && echo RESTORED' % backup)
        self.assertNotIn("RESTORED", done.stdout)
        self.assertIn("installed files were not changed", done.stderr)
        self.assertEqual(tool.read_bytes(), before)

    def test_a_failed_return_to_the_old_proxy_is_said_and_keeps_it(self):
        helper = self.scratch / "helper.py"
        helper.write_text("import sys\nopen(%r, 'a').write(sys.argv[1] + '\\n')\n"
                          "sys.exit(sys.argv[1] == 'rollback')\n" % str(self.scratch / "calls"))
        done = self.agent("""
frp_client_proxy_activate() { return 1; }
frp_client_proxy_change set "$TMPDIR/helper.py" "$TMPDIR" state token http://new.example:3128 || echo "rc=$?"
""")
        self.assertIn("rc=1", done.stdout)
        self.assertRegex(done.stderr, "RECOVERY_REQUIRED: the previous proxy setting could not be put back")
        self.assertIn("recover --dir", done.stderr)
        self.assertNotIn("restored.", done.stderr)
        self.assertNotIn("finish", (self.scratch / "calls").read_text())

    def test_an_interrupted_download_leaves_no_login_behind(self):
        python = self.scratch / "python"
        python.write_text('#!/bin/sh\nif [ "$1" = - ]; then cat >/dev/null; echo secret >"$3"; else kill -TERM -- -$$; '
                          'kill -%s 0; sleep 5; fi\n')
        for signal in ("INT", "TERM", "HUP"):
            with self.subTest(signal):
                python.write_text('#!/bin/sh\nif [ "$1" = - ]; then cat >/dev/null; echo secret >"$3"; '
                                  "else trap '' %s; kill -%s 0; fi\n" % (signal, signal))
                python.chmod(0o755)
                self.agent("""
frp_client_install_grant_python() { echo "$TMPDIR/python"; }
_FRP_SERVER_ARTIFACT_ORIGIN=https://server.example _FRP_SERVER_ARTIFACT_CA=/ca
frp_client_server_artifact_curl -o /dev/null https://server.example/x
""")
                self.assertEqual(list(self.scratch.glob("drlink-management-transport.*")), [])

    def test_an_ipv6_server_is_shown_as_an_address_that_opens(self):
        services = self.write("services.json", [
            {"id": name, "preset": name, "local_ip": "127.0.0.1", "local_port": 80, "remote_port": 6001 + n}
            for n, name in enumerate(("http", "https", "custom"))])
        for mode in ("0", "1"):
            done = self.agent('print_complete 2001:db8::1 "%s"' % services, "install-client.sh",
                              FRP_CLIENT_SOURCED="1", FRP_ZERO_TOUCH=mode)
            for shown in ("http://[2001:db8::1]:6001", "https://[2001:db8::1]:6002", "  [2001:db8::1]:6003"):
                self.assertIn(shown, done.stdout, done.stderr)

    def test_the_end_of_an_enrollment_names_the_machine_that_checks_the_login(self):
        """An SSH service can lead to another machine behind this host; then that one answers a refused login."""
        for target, who, not_this in (("127.0.0.1", "comes from this host", "comes from that machine"),
                                      ("192.0.2.20", "comes from that machine", "This host checks")):
            services = self.write("services.json", [
                {"id": "ssh", "preset": "ssh", "local_ip": target, "local_port": 22, "remote_port": 6001}])
            done = self.agent('print_complete 192.0.2.8 "%s"' % services, "install-client.sh",
                              FRP_CLIENT_SOURCED="1", FRP_ZERO_TOUCH="1")
            self.assertTrue(who in done.stdout, who)
            self.assertFalse(not_this in done.stdout, not_this)
        self.assertTrue("192.0.2.20 checks an SSH login itself" in done.stdout, "the machine is named")

    MAC = {"FRP_TEST_UNAME_S": "Darwin", "FRP_MACOS_STATE_ROOT": "/state", "FRP_MACOS_PREFIX": "/usr/local"}

    def test_macos_says_why_the_agent_was_not_restarted(self):
        done = self.agent("""
frp_invoke() { echo "Could not find service" >&2; return 113; }
frp_macos_launchd_kickstart || echo "rc=$?"
""", **self.MAC)
        self.assertIn("rc=1", done.stdout)
        self.assertRegex(done.stderr, "ERROR: launchd did not restart the Agent .*Could not find service")

    def test_macos_update_renews_the_job_of_the_agent(self):
        job = self.write("Library/LaunchDaemons/com.datarelay.drlink.frpc.plist", "<old/>")
        self.write("state/state/.keep", "")
        done = self.agent("""
frp_launchd_usable() { return 0; }
frp_macos_launchd_running() { [[ "$RUNS" == 1 ]]; }
frp_macos_launchd_reregister() { echo REREGISTERED; }
save="$T/save"; mkdir "$save"
frp_client_capture_ai_agent_service_state "$save" || echo CAPTURE-FAILED
frp_client_macos_frpc_job_needs_converge && echo OLD
RUNS=0; frp_client_converge_macos_frpc_job && echo STOPPED-ONE
frp_client_macos_frpc_job_needs_converge || echo CURRENT
printf '<old/>' >"$(frp_client_path /etc/systemd/system/drlink-client.service)"
RUNS=1; frp_client_converge_macos_frpc_job
frp_client_restore_ai_agent_service_state "$save" && echo RESTORED
""", **self.MAC)
        self.assertEqual(done.stdout.split(), ["OLD", "STOPPED-ONE", "CURRENT", "REREGISTERED", "RESTORED"], done.stderr)
        self.assertEqual(job.read_text(), "<old/>")

    def uninstall(self):
        return subprocess.run(["bash", "uninstall-client.sh"], cwd=ROOT, capture_output=True, text=True, timeout=120,
                              env={**os.environ, "FRP_UNINSTALL_TEST_ROOT": str(self.root)})

    def test_a_removal_that_cannot_finish_does_not_begin(self):
        self.installed()
        key = self.write("etc/frp/client-identity.key", "key")
        self.write("etc/frp/client-state.json", {"schema_version": 1, "services": {}})
        logs = self.root / "var/log/drlink"
        logs.parent.mkdir(parents=True, exist_ok=True)
        logs.symlink_to(self.scratch)
        refused = self.uninstall()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("Nothing was removed", refused.stderr)
        self.assertTrue(key.exists() and (self.root / "usr/local/bin/drlink").exists())
        logs.unlink()
        self.assertEqual(self.uninstall().returncode, 0)
        self.assertEqual([path for path in (key, self.root / "usr/local/lib/drlink") if path.exists()], [])

    def test_a_removal_that_was_cut_off_can_be_finished(self):
        key = self.write("etc/frp/client-identity.key", "key")
        self.write("etc/frp/client-state.json", {"schema_version": 1, "services": {}})
        leftover = self.write("usr/local/lib/drlink/frp_common_leftover.py", "")
        for trace, removed in (("etc/drlink/config.json", False), ("usr/local/bin/frpc", False), (None, True)):
            with self.subTest(trace=trace):
                sign = self.write(trace, "{}") if trace else None
                done = subprocess.run(["bash", "-s"], input=(ROOT / "uninstall-client.sh").read_text(), text=True,
                                      cwd=self.tmp.name, capture_output=True, timeout=120,
                                      env={**os.environ, "FRP_UNINSTALL_TEST_ROOT": str(self.root)})
                self.assertEqual(done.returncode == 0, removed, done.stdout + done.stderr)
                self.assertEqual(key.exists() or leftover.exists(), not removed)
                if sign:
                    sign.unlink()

    def test_shown_help_names_nothing_that_is_not_installed(self):
        self.assertNotIn("docs/", (ROOT / "tools/frp-server-set").read_text())


class ShellFunctions(unittest.TestCase):
    """bash finds out only when the line runs that a function does not exist."""

    WORD = re.compile(r"(?:^|[;|&({!]|\$\(|\b(?:if|then|else|elif|while|until|do)\s)\s*"
                      r"(?:[A-Za-z_]\w*=\S*\s+)*([a-z_][a-z0-9]*_[a-z0-9_]*)(?=[\s;)|&]|$)")
    DEFINED = re.compile(r"^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\)", re.M)
    SOURCED = re.compile(r"(?:^|[\s;&|])(?:\.|source)\s+\"?[^\s\"]*?([\w.-]+\.sh)\b")

    @staticmethod
    def code(text):
        """The commands of a script: without here-documents, quoted programs and comments."""
        out, end = [], None
        for line in text.splitlines():
            if end is not None:
                if line.strip() == end:
                    end = None
                continue
            found = re.search(r"<<-?\s*(['\"]?)(\w+)\1", line)
            if found and "<<<" not in line:
                end = found.group(2)
            out.append(line)
        plain = re.sub(r"\\.", "", "\n".join(out))
        plain = re.sub(r"'[^']*'", "''", plain)
        plain = re.sub(r"(?m)(^|\s)#.*$", "", plain)
        # These are data positions, not shell function calls.
        plain = re.sub(r"(?m)^\s*[a-z_][a-z0-9_]*(?:\s*\|\s*[a-z_][a-z0-9_]*)*\)\s+", "", plain)
        plain = re.sub(r"\(\(.*?\)\)", "", plain, flags=re.S)
        plain = re.sub(r"\b[A-Za-z_]\w*=(?!=)", "", plain)
        return plain

    def undefined(self, scripts):
        known = {path.name: path for path in (ROOT / "lib").glob("*.sh")}
        missing = []
        for script in scripts:
            closure, todo, text = set(), [script], {}
            while todo:
                path = todo.pop()
                if path not in closure:
                    closure.add(path)
                    text[path] = path.read_text()
                    todo += [known[name] for name in self.SOURCED.findall(text[path]) if name in known]
                    # tools/frp-client loads this library through a runtime helper
                    # so that the installed and checkout layouts share one path.
                    if path == ROOT / "tools/frp-client":
                        todo.append(ROOT / "lib/frp-client-common.sh")
            defined = {name for path in closure for name in self.DEFINED.findall(text[path])}
            for name in sorted(set(self.WORD.findall(self.code(text[script]))) - defined):
                missing.append("%s: %s" % (script.relative_to(ROOT), name))
        return missing

    def test_removed_test_only_helpers_are_not_shipped(self):
        sources = [*(ROOT / "lib").glob("*.sh"), *ROOT.glob("*.sh"),
                   *(ROOT / "tools").iterdir()]
        defined = {name for path in sources if path.is_file()
                   for name in self.DEFINED.findall(path.read_text(errors="replace"))}
        for name in ("frp_client_install_class", "frp_reset_test_input",
                     "frp_ux_defaults_help", "frp_env_prefer"):
            with self.subTest(name=name):
                self.assertNotIn(name, defined)

    def test_every_function_that_is_called_exists(self):
        tools = [path for path in (ROOT / "tools").iterdir()
                 if path.is_file() and path.read_bytes()[:40].startswith((b"#!/usr/bin/env bash", b"#!/bin/bash"))]
        scripts = [*ROOT.glob("*install-*.sh"), *(ROOT / "lib").glob("*.sh"), *tools]
        self.assertGreater(len(scripts), 12)
        # Read by a script that has the other libraries already.
        loaded = {name for path in scripts for name in self.DEFINED.findall(path.read_text())}
        # Some libraries are loaded by runtime helpers rather than a literal
        # `source file.sh` edge. Their definitions still belong to the shipped
        # shell sources and are part of the product's function inventory.
        missing = [row for row in self.undefined(scripts)
                   if row.split(": ")[1] not in loaded]
        self.assertEqual(missing, [])

    def test_the_check_finds_a_missing_one(self):
        script = Path(tempfile.mkdtemp(dir=str(ROOT / "tests"), prefix=".tmp-functions-")) / "x.sh"
        self.addCleanup(lambda: (script.unlink(), script.parent.rmdir()))
        script.write_text('known_one() { :; }\nif ! known_one; then\n  lost_one "$a"\nfi\nx="$(lost_two)" || lost_three\n'
                          "echo 'lost_four' # lost_five\ncat <<EOF\nlost_six\nEOF\n")
        self.assertEqual([row.split(": ")[1] for row in self.undefined([script])],
                         ["lost_one", "lost_three", "lost_two"])


if __name__ == "__main__":
    unittest.main()
