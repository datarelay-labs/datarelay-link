#!/usr/bin/env python3
"""Execute generated IEAP guest code against isolated command stubs."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "tests/lib"))
SPEC = importlib.util.spec_from_file_location(
    "ieap_harness", ROOT / "tests/e2e/install-egress-agent-proxy.py")
HARNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HARNESS)


class GeneratedGuestBehavior(unittest.TestCase):
    def test_hosts_bootstrap_endpoint_and_http_server_execute(self):
        with tempfile.TemporaryDirectory(prefix="ieap-guest-") as temp:
            root = Path(temp)
            bindir = root / "bin"
            run_dir = root / "run"
            run_dir.mkdir()
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n")
            state = root / "client-state.json"
            machine_id = root / "client-id"
            machine_id.write_text("before-id\n")
            evidence = root / "evidence"
            evidence.mkdir()
            uninstall = root / "uninstall-client"
            uninstall.write_text("#!/bin/sh\nrm -f \"$IEAP_CLIENT_STATE\"\n")
            uninstall.chmod(0o700)
            bindir.mkdir()

            def stub(name, body):
                path = bindir / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o700)

            stub("sudo", 'printf \'after-id\\n\' > "$IEAP_CLIENT_ID_FILE"; printf \'{\\"machine_id\\":\\"m-1\\"}\\n\' > "$IEAP_CLIENT_STATE"')
            stub("bash", 'cp "$1" "$IEAP_EVIDENCE/bootstrap.sh"; exec /bin/bash "$@"')
            stub("curl", r'''
case "$*" in
  *server.example.test:443/healthz*) exit 0 ;;
  *example.com/*|*repo.example.test/*) exit 22 ;;
  *127.0.0.1:18080/*) printf '%s\n' 'IEAP-0123456789abcdef'; exit 0 ;;
  *) echo "unexpected curl $*" >&2; exit 90 ;;
esac''')
            stub("nft", 'if [ "$1" = -a ]; then echo "table inet drlink_ieap { counter packets 1 bytes 2 }"; fi; exit 0')
            stub("systemd-run", 'printf "%s\\n" "$*" > "$IEAP_EVIDENCE/systemd-run.txt"; exit 0')
            stub("systemctl", 'if [ "$1" = is-active ]; then exit 0; fi; exit 0')
            stub("drlink", r'''
case "$1 $2" in
  "system synchronize"|"set remote-service") exit 0 ;;
  "show remote-service") echo 'Endpoint: https://server.example.test:40123'; exit 0 ;;
  *) echo "unexpected drlink $*" >&2; exit 91 ;;
esac''')
            stub("python3", r'''
if [ "$1" = -c ]; then echo ENROLLED=True; exit 0; fi
if [ "$1" = -m ] && [ "$2" = http.server ]; then printf '%s\\n' "$*" > "$IEAP_EVIDENCE/http-server.txt"; exit 0; fi
echo "unexpected python3 $*" >&2; exit 92''')
            stub("nohup", 'exec "$@"')

            digest = __import__("entry_command").DIGEST
            entry = ("sudo bash -c 's=$(curl -fsS https://server.example.test/A3xK9mP2);if "
                     "[[ $(sha256sum <<<\"$s\") == %s* ]];then bash<<<\"$s\";else echo "
                     "\"ERROR: this is not the installation script the Server issued. Nothing was run. "
                     "Create a new command.\" >&2;exit 1;fi'" % digest)
            script = HARNESS.guest_script(
                "192.0.2.10", "server.example.test", 443, entry, None,
                "https://repo.example.test/", "ieap-obj-0123456789abcdef",
                "ieap-rs-0123456789abcdef", "IEAP-0123456789abcdef",
                scenarios=("fresh-install", "remote-service-traffic"), allow_reenroll=True)
            env = os.environ.copy()
            env.update({
                "PATH": str(bindir) + os.pathsep + env["PATH"],
                "DRLINK_E2E_HOSTS_FILE": str(hosts),
                "DRLINK_E2E_RUN_DIR": str(run_dir),
                "DRLINK_E2E_CLIENT_STATE": str(state),
                "DRLINK_E2E_CLIENT_ID_FILE": str(machine_id),
                "DRLINK_E2E_UNINSTALL_CLIENT": str(uninstall),
                "IEAP_EVIDENCE": str(evidence),
            })
            # The harness validates the public Zero-Touch command. The sudo stub
            # records its simulated product result and never invokes the command.
            proc = subprocess.run(["/bin/bash", "-c", script], env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("IEAP_REMOTE_ENDPOINT=40123", proc.stdout)
            self.assertIn("IEAP_GUEST_SCENARIOS_COMPLETE", proc.stdout)
            self.assertEqual(hosts.read_text(), "127.0.0.1 localhost\n")
            bootstrap = (evidence / "bootstrap.sh").read_text()
            self.assertEqual(bootstrap, entry)
            self.assertEqual(machine_id.read_text(), "after-id\n")
            self.assertTrue(state.is_file())
            http_invocation = (evidence / "http-server.txt").read_text()
            self.assertIn("-m http.server 18080 --bind 127.0.0.1", http_invocation)
            self.assertIn(str(run_dir / "drlink-ieap-http"), http_invocation)
            # A unit of systemd does not inherit the variables of this shell: without the file name
            # the failsafe would leave the test row in the hosts file.
            self.assertIn("--setenv=IEAP_HOSTS_FILE=%s " % hosts, (evidence / "systemd-run.txt").read_text())

            (bindir / "systemctl").write_text(
                "#!/bin/sh\n[ \"$1\" != is-active ]\n")
            (bindir / "systemctl").chmod(0o700)
            failed = subprocess.run(["/bin/bash", "-c", script], env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            self.assertNotEqual(failed.returncode, 0, failed.stdout + failed.stderr)
            self.assertEqual(hosts.read_text(), "127.0.0.1 localhost\n")


if __name__ == "__main__":
    unittest.main()
