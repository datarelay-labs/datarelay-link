#!/usr/bin/env python3
"""The checks and the order of the disposable-host qualification scripts.

No host is contacted: ssh, git and sleep are replaced by small stand-ins. This proves
that a wrong answer of a host becomes a FAIL. It is not evidence for a real host.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/lib"))
sys.path.insert(0, str(ROOT / "lib"))
import v30_host_check as H  # noqa: E402

FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, sys
state = os.environ["FAKE_STATE"]; wrong = os.environ.get("FAKE_WRONG", "")
args = sys.argv[1:]
if args[:1] == ["-G"]:
    print("hostname 192.0.2.10"); sys.exit(0)
while args and args[0] == "-o":
    args = args[2:]
command = " ".join(args[1:])
data = b"" if sys.stdin.isatty() else sys.stdin.buffer.read()
if command == "cat /proc/sys/kernel/hostname":
    print("other-server" if wrong == "other-machine" else "v30-server"); sys.exit(0)
open(os.path.join(state, "log"), "a").write(command[:160].replace("\n", " ") + "\n")
def answer(name, **facts):
    bad = wrong == name
    print(json.dumps(dict(check=name, ok=not bad, problems=["x"] if bad else [], **facts))); sys.exit(1 if bad else 0)
def flag(name): return os.path.exists(os.path.join(state, name))
if "test -e /etc/drlink" in command: sys.exit(0 if wrong == "present" else 1)
if "sysrq" in command: open(os.path.join(state, "booted"), "w").close(); sys.exit(255)
if command == "sudo bash -s": sys.exit(1 if wrong == "cold" else 0)
if "boot_id" in command: print("boot-2" if flag("booted") else "boot-1"); sys.exit(0)
if command.startswith("sudo python3 - running"):
    server = 20 if wrong == "core-restarted" and flag("web") else 10
    answer("running", pids={"drlink-server.service": server})
for name in ("units", "files", "web-absent", "removed"):
    if command.startswith("sudo python3 - " + name): answer(name)
if command.startswith("sudo python3 - database"):
    answer("database", saved=30 if flag("booted") and not flag("purged") else 0)
if command.startswith("sudo python3 - collect"):
    print(json.dumps({"tables": 2 if wrong == "web-removal" and flag("web-gone") else 1})); sys.exit(0)
if "install-web.sh" in command:
    open(os.path.join(state, "web-gone" if "uninstall-web" in command else "web"), "w").close(); sys.exit(0)
if "uninstall-server.sh" in command: open(os.path.join(state, "purged"), "w").close()
if "--one-line" in command:
    print("sudo bash -c 'set -e; curl -fsSL https://x/a | bash -s -- zt1.SECRETVALUE'"); sys.exit(0)
if command == "bash -s":
    print(data.decode())
    if wrong != "agent-reason": print("ERROR: this host is a Data Relay Link Server. An Agent cannot be installed on it.")
    sys.exit(0 if wrong == "agent" else 1)
if "remote-services" in command: print("qual-ssh"); sys.exit(0)
if "%{http_code}" in command: print("200", end=""); sys.exit(0)
sys.exit(0)
'''


class HostCheckTests(unittest.TestCase):
    def test_shipped_units_are_read_and_a_weaker_host_is_reported(self):
        expected = H.expected_units(str(ROOT / "server"))
        self.assertEqual(expected["drlink-web.service"]["User"], "drlink-console")
        self.assertEqual(expected["drlink-egress.service"]["User"], "drlink-egress")
        same = {unit: dict(values) for unit, values in expected.items()}
        self.assertEqual(H.compare_units(expected, same), [])
        same["drlink-web.service"]["User"] = ""
        same["drlink-allocator.service"]["ProtectSystem"] = "no"
        same["drlink-extra.service"] = {}
        problems = " ".join(H.compare_units(expected, same))
        for part in ("drlink-web.service User is root", "drlink-allocator.service ProtectSystem", "drlink-extra.service is not"):
            self.assertIn(part, problems)

    def test_root_may_be_reported_as_empty(self):
        self.assertEqual(H.compare_units({"a": {"User": "root"}}, {"a": {
            "User": "", "NoNewPrivileges": "", "PrivateTmp": "", "ProtectSystem": "", "ProtectHome": ""}}), [])

    def test_only_listed_files_are_readable(self):
        paths = ["/etc/drlink/config.json", "/var/lib/drlink/drlink.db", "/etc/drlink/pki/ca.key",
                 "/etc/drlink/egress-tls/server.key"]
        self.assertEqual(H.file_problems(paths, ["drlink-egress"], lambda a, p: p in (paths[0], paths[1], paths[3])), [])
        found = H.file_problems(paths, ["drlink-egress", "drlink-console"], lambda a, p: True)
        self.assertIn("drlink-console can read /var/lib/drlink/drlink.db", found)
        self.assertIn("drlink-egress can read /etc/drlink/pki/ca.key", found)
        self.assertIn("drlink-console can read /etc/drlink/config.json", found)
        self.assertNotIn("drlink-egress can read /etc/drlink/egress-tls/server.key", found)

    def test_half_saved_change_is_found(self):
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as tmp:
            plane = ControlPlane(root=tmp)
            path = Path(tmp) / "var/lib/drlink/drlink.db"
            now = "2026-12-24T00:00:00Z"
            plane.conn.execute(
                "INSERT INTO objects(id,name,type,origin,status,created_at,updated_at) VALUES('o1','crash-1','ip','manual','active',?,?)", (now, now))
            facts, problems = H.check_database(str(path))
            self.assertEqual((facts["saved"], len(problems)), (1, 1))
            plane.conn.execute("INSERT INTO object_values(object_id,value,normalized) VALUES('o1','192.0.2.1','192.0.2.1')")
            self.assertEqual(H.check_database(str(path)), ({"saved": 1}, []))
            plane.conn.close()


class InstallScriptTests(unittest.TestCase):
    def run_script(self, wrong="", consent="YES"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        (base / "bin").mkdir(); (base / "state").mkdir()
        stubs = {"ssh": FAKE_SSH, "sleep": "#!/bin/sh\nexit 0\n",
                 "git": "#!/bin/sh\ncase \"$*\" in *rev-parse*) echo %s;; esac\n" % ("a" * 40)}
        for name, text in stubs.items():
            (base / "bin" / name).write_text(text); (base / "bin" / name).chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (base / "bin", os.environ["PATH"]), FAKE_STATE=str(base / "state"),
                   FAKE_WRONG=wrong, FRP_E2E_OUT_DIR=str(base / "out"), FRP_E2E_INSTALL_DISPOSABLE=consent,
                   FRP_E2E_SERVER_ALIAS="v30-test", FRP_E2E_SERVER_IP="192.0.2.10", FRP_E2E_PUBLIC_HOSTNAME="192.0.2.10",
                   FRP_E2E_SERVER_HOSTNAME="v30-server")
        env.pop("DRLINK_WEB_PACKAGE_DIR", None)
        done = subprocess.run(["bash", str(ROOT / "tests/run-v30-native-install-acceptance.sh")], env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
        gates = {}
        if (base / "out/gates.env").exists():
            gates = dict(line.split("=", 1) for line in (base / "out/gates.env").read_text().splitlines())
        self.log = "".join(path.read_text(errors="replace") for path in (base / "out").glob("*") if path.is_file())
        self.calls = (base / "state/log").read_text() if (base / "state/log").exists() else ""
        return done, gates

    def test_good_host_passes_every_item(self):
        done, gates = self.run_script()
        self.assertEqual(done.returncode, 0, done.stdout[-3000:])
        self.assertEqual(set(gates.values()), {"PASS"})
        self.assertEqual(set(gates), {"I-01", "I-02", "I-03_CORE", "I-03_WEB", "I-04_CORE", "I-04_WEB",
                                      "I-05", "I-07", "I-08", "I-09", "I-10", "R-05", "HEAD_UNCHANGED"})
        self.assertNotIn("SECRETVALUE", self.log + done.stdout)

    def test_each_wrong_answer_fails_its_item(self):
        cases = (("units", "I-03_CORE"), ("files", "I-04_CORE"), ("web-absent", "I-01"),
                 ("core-restarted", "I-02"), ("web-removal", "I-07"), ("agent", "I-08"), ("agent-reason", "I-08"),
                 ("removed", "I-09"), ("cold", "I-10"), ("database", "R-05"))
        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(lambda case: self.run_script(case[0]), cases))
        for (wrong, item), (done, gates) in zip(cases, results):
            with self.subTest(wrong=wrong):
                self.assertEqual(done.returncode, 1)
                self.assertEqual(gates[item], "FAIL")

    def test_no_consent_or_used_host_changes_nothing(self):
        for wrong, consent in (("", ""), ("present", "YES")):
            with self.subTest(wrong=wrong):
                done, gates = self.run_script(wrong, consent)
                self.assertEqual((done.returncode, gates), (2, {}))
                self.assertIn("NOT_RUN", done.stdout)
                self.assertNotIn("install", self.calls)

    def test_an_alias_that_leads_to_another_machine_changes_nothing(self):
        done, gates = self.run_script("other-machine")
        self.assertEqual((done.returncode, gates, self.calls), (2, {}, ""))
        self.assertIn("leads to the machine 'other-server', not to 'v30-server'", done.stdout)

    def test_the_upgrade_script_confirms_the_machine_before_the_purge(self):
        text = (ROOT / "tests/run-v240-to-v300-upgrade-e2e.sh").read_text()
        confirm = text.index('v30_confirm_host "$SERVER"')
        self.assertLess(confirm, text.index("sudo test -e /etc/drlink"))
        self.assertLess(confirm, text.index("--purge --yes"))
        self.assertLess(text.index('v30_confirm_host "$AGENT"'), text.index("--purge --yes"))


if __name__ == "__main__":
    unittest.main()
