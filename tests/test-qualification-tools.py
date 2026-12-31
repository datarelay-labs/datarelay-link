#!/usr/bin/env python3
"""The tools that qualify a release must be able to fail. Local only: no host, no root, no network."""
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
MATRIX, EXTENDED = ROOT / "tests/run-real-e2e-matrix.sh", ROOT / "tests/run-prod-qual-extended.sh"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Proxy:
    """Answers CONNECT. Keeps at most ``limit`` tunnels, ends them after ``life`` seconds, and may talk in them."""
    def __init__(self, limit, life=None, chatty=False, refuse_after=None):
        self.limit, self.life, self.chatty, self.refuse_after, self.open, self.count = limit, life, chatty, refuse_after, 0, 0
        self.lock, self.server = threading.Lock(), socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                channel = self.server.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.one, args=(channel,), daemon=True).start()

    def one(self, channel):
        with channel:
            channel.recv(4096)
            with self.lock:
                self.count += 1
                admitted = self.open < self.limit and (self.refuse_after is None or self.count <= self.refuse_after)
                self.open += admitted
            if not admitted:
                channel.sendall(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")
                return
            channel.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            if self.chatty:
                threading.Event().wait(0.3)
                channel.sendall(b"hello")
            channel.settimeout(self.life)
            try:
                channel.recv(1)
            except OSError:
                pass
            with self.lock:
                self.open -= 1


class CapacityProbeTest(unittest.TestCase):
    def probe(self, proxy, *more):
        self.addCleanup(proxy.server.close)
        got = subprocess.run([sys.executable, str(ROOT / "tests/lib/connection-capacity-probe.py"), "127.0.0.1", str(proxy.port),
                              "--each", "14", "--expect-open", "10", "--hold", "4", *more], capture_output=True, text=True, timeout=90)
        self.assertRegex(got.stdout, r"(?m)^(NOT_)?OK \{", got.stderr)
        return got.returncode, json.loads(got.stdout.splitlines()[-1].split(" ", 1)[1])

    def test_a_load_that_stays_passes_also_when_data_arrives(self):
        for proxy in (Proxy(10), Proxy(10, chatty=True)):
            code, seen = self.probe(proxy)
            self.assertEqual((code, seen["least_open_in_hold"], seen["replaced"]), (0, 10, 0), seen)

    def test_an_ended_tunnel_is_replaced(self):
        code, seen = self.probe(Proxy(10, life=1.5))
        self.assertEqual(code, 0, seen)
        self.assertGreater(seen["replaced"], 0)

    def test_a_load_that_fades_away_is_no_pass(self):
        code, seen = self.probe(Proxy(10, life=1.5, refuse_after=14))
        self.assertNotEqual(code, 0, seen)
        self.assertLess(seen["least_open_in_hold"], 9)


class IdentityLimitTest(unittest.TestCase):
    def test_a_neighbour_with_other_errors_is_no_pass(self):
        run = load("mcp_acceptance", ROOT / "tests/run-mcp-acceptance.py")
        good = {"answered_before_the_limit": 600, "limit": 600, "refused": 10, "sent_after": 10, "neighbour_sent": 150, "neighbour_answered": 150}
        self.assertEqual(run.identity_limit_verdict(good), "PASS")
        for change in ({"neighbour_answered": 149}, {"neighbour_answered": 0}, {"refused": 0}, {"answered_before_the_limit": 599},
                       {"neighbour_sent": 0, "neighbour_answered": 0}):
            with self.subTest(change=change):
                self.assertEqual(run.identity_limit_verdict(dict(good, **change)), "FAIL")


class RebootTest(unittest.TestCase):
    """The reboot part of the matrix, with a stand-in for ssh."""
    def run_part(self, after, external=True):
        text = MATRIX.read_text()
        start = text.index('  note "==== FLEET server reboot ===="')
        end = text.index('note "FLEET_REBOOT_RECOVERY=FAIL"', start)
        end = text.index("\n  fi\n", end) + 6
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp, "part.sh")
            script.write_text('''set -uo pipefail
OUT_ROOT=%s; SERVER_ALIAS=server; SERVER_IP=192.0.2.1; SSH_OPTS=(-o x=y); FAILED=0; RAN=0
SSH_KEY=k; fleet_profiles=(p)
mkdir -p "$OUT_ROOT/p"; echo 1 >"$OUT_ROOT/p/ssh-public-port.txt"; echo u >"$OUT_ROOT/p/ssh-user.txt"; echo same >"$OUT_ROOT/fleet-ports-before-reboot.json"
note() { printf '%%s\\n' "$*"; }
sleep() { :; }
ssh() {
  case "$*" in
    *boot_id*) if [[ -e "$OUT_ROOT/rebooted" ]]; then printf '%%s' %r; else echo before; fi ;;
    *"sudo reboot"*) : >"$OUT_ROOT/rebooted"; return 255 ;;
    *hostname*) %s ;;
    *) echo same ;;
  esac
}
''' % (tmp, after, "echo host" if external else "return 255") + text[start:end])
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
            return subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=120, env=env).stdout

    def test_only_another_boot_id_is_a_reboot(self):
        out = self.run_part("after")
        self.assertIn("FLEET_SERVER_REBOOTED=PASS", out)
        self.assertIn("FLEET_REBOOT_RECOVERY=PASS", out)
        self.assertIn("FLEET_REBOOT_RECOVERY=FAIL", self.run_part("after", external=False))
        for after in ("before", ""):
            with self.subTest(after=after):
                out = self.run_part(after)
                self.assertIn("FLEET_SERVER_REBOOTED=FAIL", out)
                self.assertIn("FLEET_REBOOT_RECOVERY=FAIL", out)


class WindowsAuditTest(unittest.TestCase):
    """The rows of the Server log that count for the Windows host."""
    def check(self, rows):
        text = EXTENDED.read_text()
        start = text.index("egress-windows-audit.err\" <<'PY'\n")
        body = text[text.index("\n", start) + 1:text.index("\nPY\n", start)]
        import base64
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "log")
            log.write_text("".join(json.dumps(r) + "\n" for r in [{"hostname": "example.com", "decision": "ALLOW", "source_ip": "192.0.2.5"}] + rows))
            return subprocess.run([sys.executable, "-", "1", base64.urlsafe_b64encode(str(log).encode()).decode(), "windows-1.drlink-e2e.invalid"],
                                  input=body, capture_output=True, text=True, timeout=60)

    def test_requests_of_another_host_do_not_count(self):
        row = lambda name, decision, ip: {"hostname": name, "decision": decision, "source_ip": ip}
        mark = row("windows-1.drlink-e2e.invalid", "DENY", "192.0.2.9")
        ours, other = row("example.com", "ALLOW", "192.0.2.9"), row("example.com", "ALLOW", "192.0.2.5")
        self.assertEqual(self.check([mark, ours, ours]).returncode, 0)
        for rows in ([mark, other, other], [mark, ours, other], [ours, ours], [mark, mark, ours, ours],
                     [dict(mark, decision="ALLOW"), ours, ours], []):
            with self.subTest(rows=rows):
                self.assertNotEqual(self.check(rows).returncode, 0)


class ExternalSourceTest(unittest.TestCase):
    """A Fixed TCP result counts as external only when the Server itself sees the external host."""
    HOSTS = {"srv": "8.8.4.4", "agent": "9.9.9.9", "ext": "1.1.1.1"}

    def verdict(self, peers, hosts=None):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "ssh"
            fake.write_text("""#!/usr/bin/env python3
import json, os, sys
hosts, args = json.loads(os.environ["HOSTS"]), sys.argv[1:]
if args[0] == "-G":
    print("user x")
    print("hostname " + hosts[args[1]])
elif "srv" in args:
    print(os.environ["PEERS"])
""")
            fake.chmod(0o755)
            got = subprocess.run(["bash", "-c", """source tests/lib/prod-qual-common.sh; PROD_QUAL_SERVER=srv; PROD_QUAL_SERVER_IP=8.8.4.4
PQ_AWS=ext; PROD_QUAL_AGENT_HOSTS=(agent ext); pq_allow_target() { :; }; pq_external_source_is_proven 6090; echo rc=$?"""], cwd=ROOT,
                capture_output=True, text=True, timeout=60, env={**os.environ, "PATH": tmp + ":" + os.environ["PATH"],
                                                                    "HOSTS": json.dumps(hosts or self.HOSTS), "PEERS": peers})
        return got.stdout.strip().splitlines()[-1], got.stdout + got.stderr

    def test_only_the_address_of_the_external_host_at_the_server_is_proof(self):
        for peers in ("1.1.1.1:50000", "[::ffff:1.1.1.1]:50000", "203.0.113.7:1\n1.1.1.1:50000"):
            code, text = self.verdict(peers)
            self.assertEqual(code, "rc=0", text)
            self.assertIn("1.1.1.1", text)
        # Through a tunnel the Server sees another address, or itself. Nothing seen is no proof either.
        for peers in ("", "127.0.0.1:50000", "8.8.4.4:50000", "9.9.9.9:50000", "1" + "1.1.1.1:50000", "1.1.1.1" + "1:50000"):
            code, text = self.verdict(peers)
            self.assertEqual(code, "rc=1", peers)
            self.assertIn("EXTERNAL_SOURCE NOT_PROVEN", text)

    def test_a_host_of_the_same_site_or_with_a_private_address_is_not_external(self):
        for address in ("9.9.9.9", "8.8.4.4", "192.168.123.26"):
            code, text = self.verdict(address + ":50000", {**self.HOSTS, "ext": address})
            self.assertEqual(code, "rc=1", address)
            self.assertIn("EXTERNAL_SOURCE NOT_PROVEN", text)

    def test_the_fixed_tcp_phase_says_whether_the_source_was_external(self):
        phase = re.search(r"(?ms)^phase_fixed_tcp_remote_service\(\) \{.*?^\}", EXTENDED.read_text()).group(0)
        self.assertIn("pq_external_source_is_proven", phase)
        self.assertIn("pq_gate FIXED_TCP_EXTERNAL_SOURCE PASS", phase)
        self.assertIn("pq_gate FIXED_TCP_EXTERNAL_SOURCE FAIL", phase)
        self.assertRegex(phase, r'if \[\[ .*"\$external_ok" -eq 0.*\]\]; then\n +pq_gate FIXED_TCP_REMOTE_SERVICE_REAL PASS')


class FixedTcpPhaseTest(unittest.TestCase):
    """The real phase with stand-in hosts: what did not run is not a finding, and a refusal counts only for its reason."""
    HOSTS = r"""
pq_note() { echo "$*" >> notes; }
pq_gate() { echo "$1=$2" >> "$PROD_QUAL_GATES"; }
pq_sample_server_resources() { :; }
pq_external_source_is_proven() { echo "EXTERNAL_SOURCE PROVEN"; }
pq_ssh_confirm_yes() {
  case "$2" in *"service 'pq-fixed-target' enabled"*) echo "$CROSS"; return "$CROSS_RC";; esac
}
pq_ssh() {
  local host="$1" command="$2"
  if [ "$UNREACHED" = "$host" ] && [ ! -e reached ]; then echo x >> tries; [ "$(wc -l < tries)" -lt "$TRIES" ] || touch reached; return 255; fi
  case "$command" in
    *AGENT_SERVER_CONNECTION*) echo "AGENT_SERVER_CONNECTION=$CONNECTION"; [ "$CONNECTION" = Connected ];;
    *"set service-object"*) echo "$OBJECT"; [ "$OBJECT" = saved ];;
    *"' disabled"*) touch disabled;;
    *"for try in"*) [ ! -e disabled ] && echo fixed-tcp-ok;;
    *"set remote-service 'pq-fixed-service' enabled"*) rm -f disabled; touch renewed;;
    *"show remote-service 'pq-fixed-service'"*) port=6200; [ ! -e renewed ] || port=$PORT_AFTER
      case "$command" in *"sed -n"*) echo $port;; *) echo "Endpoint: host.example:$port";; esac;;
    *"show remote-service 'pq-normal-service'"*) printf 'Service: pq-normal-target\nEndpoint: host.example:6001\n';;
    *"--max-time 4 "*) [ -e disabled ] && return "$CLOSED";;
    *"grep -E 'pq-fixed-service"*) echo "$LEFT"; [ -z "$LEFT" ];;
    "python3 -") echo "FIXED_TCP_SAMPLE_MS=1.0";;
  esac
}
"""
    GOOD = {"CONNECTION": "Connected", "OBJECT": "saved", "PORT_AFTER": "6200", "CLOSED": "7", "LEFT": "",
            "CROSS_RC": "1", "UNREACHED": "", "TRIES": "0", "PQ_SSH_RETRY_SECONDS": "0",
            "CROSS": "ERROR: Changing TCP pool type requires deleting and recreating the Remote Service."}
    PARTS = ("EXTERNAL_SOURCE", "POOL_SEPARATION", "DISABLE_REENABLE", "CROSS_POOL_REJECT")

    def gates(self, **change):
        text = EXTENDED.read_text()
        functions = "\n".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$(?=\n\n)" % name, text).group(0) for name in
                              ("pq_fixed_step", "pq_fixed_agent_ready", "phase_fixed_tcp_remote_service"))
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(tmp + "/extended")
            done = subprocess.run(["bash", "-c", "set -uo pipefail\nOUT=$PWD PROD_QUAL_GATES=$PWD/gates SERVER=srv "
                                   "SERVER_IP=8.8.4.4 PQ_AWS=ext PQ_BASELINE=agent\n" + functions + self.HOSTS +
                                   "phase_fixed_tcp_remote_service"], cwd=tmp, capture_output=True, text=True, timeout=60,
                                  env={**os.environ, **self.GOOD, **change})
            assert Path(tmp, "gates").exists(), done.stdout + done.stderr
            rows = [line.split("=", 1) for line in Path(tmp, "gates").read_text().splitlines()]
            self.notes = Path(tmp, "notes").read_text() + Path(tmp, "extended/fixed-tcp-remote-service.log").read_text()
        return {name.removeprefix("FIXED_TCP_"): value for name, value in rows}, done.stderr

    def test_everything_right_is_a_pass(self):
        gates, errors = self.gates()
        self.assertEqual({gates[name] for name in self.PARTS + ("PREPARATION", "REMOTE_SERVICE_REAL",
                                                                "REMOTE_SERVICE_QUALIFICATION")}, {"PASS"}, (gates, errors))
        self.assertIn("### create-fixed rc=0", self.notes)
        self.assertIn("FIXED_TCP_ENDPOINT_RAW fixed=[Endpoint: host.example:6200]", self.notes)

    def test_a_failed_preparation_fails_and_the_rest_did_not_run(self):
        for change in ({"CONNECTION": "Disconnected"}, {"OBJECT": "ERROR: not a Server"}):
            gates, errors = self.gates(**change)
            self.assertEqual({gates[name] for name in self.PARTS}, {"NOT_RUN"}, (gates, errors))
            self.assertEqual({gates[name] for name in ("PREPARATION", "REMOTE_SERVICE_REAL", "REMOTE_SERVICE_QUALIFICATION")},
                             {"FAIL"}, gates)
        self.assertIn("FIXED_TCP_STEP object-fixed rc=1 ERROR: not a Server", self.notes)

    def test_a_host_that_ssh_did_not_reach_is_named_and_tried_again(self):
        """31 December: ssh to the Agent failed for a minute, its test application never started, and six items were FAIL."""
        gates, errors = self.gates(UNREACHED="agent", TRIES="2")
        self.assertEqual(gates["REMOTE_SERVICE_QUALIFICATION"], "PASS", (gates, errors))
        self.assertIn("FIXED_TCP_STEP agent-ready rc=255 ssh did not reach agent (try 1)", self.notes)
        gates, errors = self.gates(UNREACHED="agent", TRIES="99")
        self.assertEqual((gates["PREPARATION"], gates["POOL_SEPARATION"]), ("FAIL", "NOT_RUN"), (gates, errors))

    def test_each_part_fails_for_its_own_reason_and_fails_the_whole(self):
        for part, change in {"CROSS_POOL_REJECT": {"CROSS": "ERROR: This command requires confirmation."},
                             "DISABLE_REENABLE": {"CLOSED": "255"}}.items():
            gates, errors = self.gates(**change)
            self.assertEqual(gates.pop(part), "FAIL", (gates, errors))
            self.assertEqual((gates["REMOTE_SERVICE_REAL"], gates["REMOTE_SERVICE_QUALIFICATION"]), ("FAIL", "FAIL"))
            self.assertEqual({gates[name] for name in self.PARTS if name != part}, {"PASS"}, gates)
        self.assertEqual(self.gates(CROSS_RC="0")[0]["CROSS_POOL_REJECT"], "FAIL")
        self.assertEqual(self.gates(PORT_AFTER="6201")[0]["DISABLE_REENABLE"], "FAIL")
        self.assertEqual(self.gates(LEFT="pq-fixed-service")[0]["REMOTE_SERVICE_QUALIFICATION"], "FAIL")


class FixedTcpTargetTest(unittest.TestCase):
    def test_stopping_an_old_target_does_not_end_the_shell_that_does_it(self):
        """The command line of the remote shell holds the whole command, so also what the pattern looks for."""
        phase = re.search(r"(?ms)^phase_fixed_tcp_remote_service\(\) \{.*?^\}", EXTENDED.read_text()).group(0)
        patterns = re.findall(r"pkill -f '([^']+)'", phase)
        self.assertEqual(len(patterns), 4)
        for pattern in patterns:
            pattern = re.sub(r"\$\w+", "59997", pattern)
            target = subprocess.Popen(["python3", "-m", "http.server", "59997", "--bind", "127.0.0.1"], stderr=subprocess.DEVNULL)
            self.addCleanup(target.kill)
            threading.Event().wait(0.5)
            got = subprocess.run(["bash", "-c", "pkill -f '%s' || true; echo alive; : nohup python3 -m http.server 59997 --bind 127.0.0.1" % pattern],
                                 capture_output=True, text=True, timeout=20)
            self.assertEqual((got.returncode, got.stdout), (0, "alive\n"))
            self.assertEqual(target.wait(10), -15, "and the old target is gone")


class SoakFailureCauseTest(unittest.TestCase):
    """A failed connection of the soak is placed on the network or on the Server only by what both sides recorded."""

    def cause(self, client, server, failed=1000):
        with tempfile.TemporaryDirectory() as tmp:
            for name, lines in (("c1", client), ("srv", server)):
                if lines is not None:
                    (Path(tmp) / (name + ".syn")).write_text("".join(lines))
            stamp = "1970-01-01T00:%02d:%02dZ" % divmod(failed, 60)
            (Path(tmp) / "failures.tsv").write_text("utc\thost\tanswer\tserver_direct\tstarted\n%s\tc1\t000 curl=28\t200\t%d\n" % (stamp, failed - 11))
            got = subprocess.run([sys.executable, str(ROOT / "tests/lib/soak-failure-cause.py"), tmp, tmp + "/failures.tsv", "srv"],
                                 capture_output=True, text=True, timeout=30)
        self.assertEqual(got.returncode, 0, got.stderr)
        return got.stdout.strip()

    @staticmethod
    def syn(at, seq, source="10.0.0.5.40000"):
        return "%d.5 eth0 Out IP %s > 8.8.4.4.16080: Flags [S], seq %d, win 64240, options [mss 1460], length 0\n" % (at, source, seq)

    @staticmethod
    def answer(at, seq, to="10.0.0.5.40000"):
        return "%d.6 IP 8.8.4.4.16080 > %s: Flags [S.], seq 77, ack %d, win 65160, options [mss 1460], length 0\n" % (at, to, seq + 1)

    def test_each_place_where_a_connection_can_be_lost(self):
        good_c = [self.syn(980, 11), self.answer(980, 11)]
        good_s = [self.syn(980, 11, "9.9.9.9.1500"), self.answer(980, 11, "9.9.9.9.1500"), self.syn(996, 12, "203.0.113.7.1"), self.answer(996, 12, "203.0.113.7.1")]
        lost = [self.syn(989, 500), self.syn(990, 500), self.syn(992, 500)]
        there = [self.syn(989, 500, "9.9.9.9.4444"), self.syn(990, 500, "9.9.9.9.4444")]
        self.assertIn("NETWORK the request did not reach the Server", self.cause(good_c + lost, good_s))
        told = self.cause(good_c + lost, good_s + there + [self.answer(989, 500, "9.9.9.9.4444")])
        self.assertIn("NETWORK the answer of the Server did not come back", told)
        self.assertIn("9.9.9.9.4444", told, "the address outside is what a later look at the network needs")
        self.assertIn("SERVER the request arrived and was not answered", self.cause(good_c + lost, good_s + there))
        done = [self.syn(989, 500), self.answer(989, 500)]
        self.assertIn("SERVER the connection was made", self.cause(good_c + done, good_s + there + [self.answer(989, 500, "9.9.9.9.4444")]))

    def test_what_was_not_recorded_is_unknown(self):
        good_c, lost = [self.syn(980, 11), self.answer(980, 11)], [self.syn(989, 500)]
        good_s = [self.syn(980, 11, "9.9.9.9.1500"), self.answer(980, 11, "9.9.9.9.1500"), self.syn(996, 12, "203.0.113.7.1")]
        for client, server in ((None, good_s), (good_c + lost, None), (good_c, good_s), (good_c + lost, []),
                               (good_c + lost, good_s[:2]),                                    # the Server recorded nothing then
                               (good_c + lost, [self.syn(980, 99, "9.9.9.9.1500"), good_s[2]])):  # a network that rewrites numbers
            self.assertRegex(self.cause(client, server), "UNKNOWN")

    def test_the_soak_records_both_sides_and_keeps_its_limits(self):
        text = EXTENDED.read_text()
        phase = re.search(r"(?ms)^phase_soak\(\) \{.*?^\}", text).group(0)
        for part in ("soak_record_start", "soak_record_stop", "soak-failure-cause.py", "soak_availability"):
            self.assertIn(part, phase)
        self.assertLess(phase.index("soak-failure-cause.py"), phase.index("pq_gate SOAK_TEST FAIL"))
        self.assertNotIn("NETWORK", phase, "the cause is told; it does not turn a failure into a pass")
        # curl of Rocky 8 does not know these and says so before the answer, which then no longer starts with 200.
        self.assertNotRegex(phase, r"%\{(exitcode|errormsg)\}")
        self.assertIn("SOAK_NOT_RECORDED", text, "a host that cannot record is named")


class SuiteListTest(unittest.TestCase):
    def test_every_windows_test_is_listed_once(self):
        text = (ROOT / "tests/windows/run-all.ps1").read_text()
        block = text[text.index("$tests"):]
        names = re.findall(r"^\s*'(test-[\w-]+\.ps1)',?\s*$", block[:block.index("\n)")], re.M)
        self.assertGreater(len(names), 40)
        self.assertEqual(sorted(n for n in set(names) if names.count(n) > 1), [])
        self.assertIn("$twice.Count", text)

    def test_the_privileged_run_takes_back_only_what_it_added(self):
        text = (ROOT / "tests/run-privileged.sh").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "log")
            tools = Path(tmp, "bin")
            tools.mkdir()
            for name in ("useradd", "groupadd", "usermod", "gpasswd", "userdel", "groupdel"):
                (tools / name).write_text("#!/bin/sh\necho %s \"$@\" >>%s\n" % (name, log))
                (tools / name).chmod(0o755)
            for present in (True, False):
                log.write_text("")
                (tools / "id").write_text("#!/bin/sh\n" + ("echo drlink-egress drlink-run\n" if present else "exit 1\n"))
                (tools / "getent").write_text("#!/bin/sh\nexit %d\n" % (0 if present else 2))
                for name in ("id", "getent"):
                    (tools / name).chmod(0o755)
                start = text.index("made=()")
                cleanup = text[start:text.index("\n}\n", start) + 3]
                begin = text.index("if ! id drlink-egress")
                accounts = text[begin:text.index("usermod -a -G drlink-run drlink-egress\nfi\n", begin) + len("usermod -a -G drlink-run drlink-egress\nfi\n")]
                script = "set -u\nwork=%s/none\n%s\n%s\ncleanup\n" % (tmp, cleanup, accounts)
                got = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                                     env=dict(os.environ, PATH="%s:%s" % (tools, os.environ["PATH"])))
                said = log.read_text()
                with self.subTest(present=present, said=said, err=got.stderr):
                    self.assertEqual("useradd" in said, not present)
                    self.assertEqual("userdel drlink-egress" in said, not present)
                    self.assertEqual("gpasswd -d drlink-egress drlink-run" in said, not present)


if __name__ == "__main__":
    unittest.main()
