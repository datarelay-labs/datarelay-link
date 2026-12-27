#!/usr/bin/env python3
"""Single defects around recovery, names and secrets, each seen on real installations or in review."""
import contextlib
import errno
import io
import json
import os
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_egress_worker as egress  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_ai_identity as identity  # noqa: E402
import frp_doctor  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401


class AcceptTests(unittest.TestCase):
    """One connection that is reset at once must not end the listener for all others."""

    def take(self, prepare):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        client = socket.create_connection(listener.getsockname())
        self.addCleanup(client.close)
        accepted, _ = listener.accept()
        prepare(client)
        ingress = next(value for value in vars(egress).values()
                       if isinstance(value, type) and hasattr(value, "take") and hasattr(value, "_credit"))
        one = object.__new__(ingress)
        one._on_call, one.channel = None, None
        one.address, one.family = listener.getsockname(), listener.family
        credits = []
        with mock.patch.object(egress, "_accept_record", return_value=(accepted.detach(),)), \
                mock.patch.object(ingress, "_credit", lambda _self: credits.append(1)):
            try:
                taken, peer = one.take()
                taken.close()
                return peer, credits
            except BaseException as exc:
                return exc, credits

    def test_a_reset_peer_is_skipped(self):
        def reset(client):
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
            time.sleep(.05)
        result, credits = self.take(reset)
        self.assertIsInstance(result, OSError)  # what a socketserver ignores
        self.assertEqual(credits, [1], "the next connection can come")

    def test_a_living_peer_is_served_and_a_broken_channel_still_stops(self):
        peer, credits = self.take(lambda client: None)
        self.assertEqual(peer[0], "127.0.0.1")
        self.assertEqual(credits, [1])
        with mock.patch.object(socket.socket, "getpeername", side_effect=OSError(errno.EIO, "broken")):
            result, _ = self.take(lambda client: None)
        self.assertIsInstance(result, RuntimeError)


class InterruptTests(unittest.TestCase):
    def interrupt(self, script, times=1, wait=30):
        with tempfile.TemporaryDirectory() as tmp:
            runner = ("import signal,sys,os;signal.signal(signal.SIGINT,signal.default_int_handler);"
                      "sys.path.insert(0,sys.argv[1]);import frp_ctl_repl as r;"
                      "r._run_backend(['bash','-c',sys.argv[2],'x',sys.argv[3]],os.environ.copy());print('PROMPT')")
            proc = subprocess.Popen([sys.executable, "-c", runner, str(ROOT / "lib"), script, tmp],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                end = time.monotonic() + 10
                while not Path(tmp, "started").exists() and time.monotonic() < end:
                    time.sleep(.02)
                started = time.monotonic()
                for _ in range(times):
                    proc.send_signal(signal.SIGINT)
                    time.sleep(.5)
                out, err = proc.communicate(timeout=wait)
            finally:
                proc.kill()
                proc.wait()
            self.assertIn("PROMPT", out, err)
            return Path(tmp, "restored").exists(), time.monotonic() - started

    # The first process ends at once; the one below it returns to the earlier state.
    BELOW = "bash -c 'trap \"trap : INT; sleep 3; touch $0/restored; exit 1\" INT; touch $0/started; while :; do sleep .1; done' \"$1\"; exit 1"

    def test_the_recovery_of_a_command_is_not_cut_off(self):
        restored, _ = self.interrupt(self.BELOW)
        self.assertTrue(restored)

    def test_a_second_interrupt_ends_it_at_once(self):
        restored, seconds = self.interrupt(self.BELOW, times=2)
        self.assertFalse(restored)
        self.assertLess(seconds, 2.9)


class RedactionTests(unittest.TestCase):
    def test_the_login_of_a_proxy_is_removed_and_its_address_stays(self):
        text = 'transport.proxyURL = "http://alice:p%40ss@proxy.example.test:3128"\nurl=https://bob@example.test/x a@b.test'
        shown = frp_doctor.redact(text)
        for secret in ("alice", "p%40ss", "bob"):
            self.assertNotIn(secret, shown)
        self.assertIn('"http://[redacted]@proxy.example.test:3128"', shown)
        self.assertIn("a@b.test", shown)

    def test_the_support_bundle_uses_it(self):
        import frp_support_bundle as bundle
        maker = next(value for value in vars(bundle).values() if hasattr(value, "_sanitize_toml_text"))
        one = object.__new__(maker)
        one.note_redaction = lambda _text: None
        shown = one._sanitize_toml_text('auth.token = "x1"\ntransport.proxyURL = "http://alice:secret1@proxy.test:3128"\n')
        self.assertNotIn("secret1", shown)
        self.assertNotIn("alice", shown)
        self.assertIn("proxy.test:3128", shown)


class PlaneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plane = ControlPlane(str(self.root))
        self.addCleanup(self.plane.close)

    def test_a_host_can_be_enrolled_when_the_operator_uses_its_name(self):
        v24.set_network_object(self.plane, "web01", type="ip", value="192.0.2.10", oneshot=True)
        self.plane.upsert_client("a" * 32, label="web01", hostname="web01")
        self.plane.upsert_client("a" * 32, label="web01", hostname="web01")
        names = {row["client_id"]: row["name"] for row in self.plane.conn.execute(
            "SELECT e.client_id, o.name FROM managed_endpoints e JOIN objects o ON o.id=e.object_id")}
        self.assertEqual(names, {"a" * 32: "web01-aaaaaaaa"})
        self.assertEqual(self.plane.get_object("web01")["type"], "host")
        self.assertEqual(self.plane.get_client("web01")["id"], "a" * 32)

    def test_a_checked_client_secret_keeps_working(self):
        self.plane.set_ai_principal("robot", enabled=True)
        secret = self.plane.rotate_ai_credential("robot")
        secret = secret if isinstance(secret, str) else next(v for k, v in dict(secret).items() if "token" in k or "secret" in k or "credential" == k)
        self.assertIsNotNone(self.plane.authenticate_static_bearer(secret))
        identity._mark_verified(self.plane, "robot", subject="robot", grant="client_credentials")
        self.assertIsNotNone(self.plane.authenticate_static_bearer(secret))
        identity._mark_verified(self.plane, "robot", subject="person", grant="authorization_code")
        self.assertIsNone(self.plane.authenticate_static_bearer(secret))


    def test_the_log_filter_looks_at_all_entries(self):
        import drlink_cli_json
        import drlink_v24_cli
        for number in range(self.plane.AI_ACTIVITY_LIMIT + 20):
            self.plane.record_ai_activity(principal="bot", endpoint="host", result="ALLOW",
                                          capability="write_file" if number < 2 else "exec")
        self.assertEqual(len(drlink_cli_json.ai_access_log(self.plane, "permission", "file-write")), 2)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            drlink_v24_cli._show_ai_log(self.plane, ["permission", "file-write"])
            self.assertEqual(out.getvalue().count("file-write"), 2)
            self.assertNotIn("Only the latest", out.getvalue())
            drlink_v24_cli._show_ai_log(self.plane, [])
        self.assertIn("Only the latest %d entries" % self.plane.AI_ACTIVITY_LIMIT, out.getvalue())

    def test_ai_access_log_includes_execution_outcome_and_unknown_filter(self):
        import drlink_cli_json
        import drlink_v24_cli
        self.plane.record_ai_activity(principal="bot", endpoint="host", result="ALLOW",
                                      capability="exec", execution_state="finished", exit_code=7)
        row = drlink_cli_json.ai_access_log(self.plane)[0]
        self.assertEqual(row["result"], "ALLOW")
        self.assertEqual(row["execution_state"], "finished")
        self.assertEqual(row["exit_code"], 7)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            drlink_v24_cli._show_ai_log(self.plane, [])
            drlink_v24_cli._show_ai_log(self.plane, ["identity", "missing-bot"])
        self.assertIn("finished", out.getvalue())
        self.assertIn("7", out.getvalue())
        self.assertIn("AI Identity 'missing-bot' is not known.", out.getvalue())

    def test_ai_access_log_rejects_unknown_and_duplicate_filters(self):
        import drlink_v24_cli
        for args in (["identiy", "bot"], ["identity", "bot", "identity", "other"]):
            with self.subTest(args=args), self.assertRaises(ControlPlaneError):
                drlink_v24_cli._show_ai_log(self.plane, args)

    def test_a_rule_is_removed_as_a_whole_or_not_at_all(self):
        import drlink_control_cli as cli
        v24.set_network_object(self.plane, "bad", type="ip", value="192.0.2.66", oneshot=True)
        v24.set_network_object(self.plane, "lan", type="cidr", value="198.51.100.0/24", oneshot=True)
        v24.set_access_rule(self.plane, "remote", "block", mode="blacklist", source="bad", destination="lan", service="ssh",
                            enabled=True, oneshot=True, confirm=True)
        for extra in (["source", "bad"], ["destination", "lan"], ["service", "tcp", "22"], ["service"], ["enabled"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.dispatch(["unset", "remote-access", "block", *extra], plane=self.plane), 2)
                self.assertIn("Usage: unset remote-access <RULE>", err.getvalue())
        self.assertEqual(self.plane.conn.execute("SELECT count(*) FROM rule_sources").fetchone()[0], 1)

    def test_an_interrupted_change_does_not_claim_that_nothing_happened(self):
        import drlink_control_cli as cli
        out = io.StringIO()
        with mock.patch.object(cli, "_dispatch", side_effect=KeyboardInterrupt), contextlib.redirect_stdout(out):
            self.assertEqual(cli.dispatch(["unset", "remote-service", "web"], plane=self.plane), 130)
            self.assertEqual(cli.dispatch(["show", "status"], plane=self.plane), 130)
        self.assertNotIn("No changes", out.getvalue())
        self.assertIn("may have changed", out.getvalue())
        with mock.patch.object(sys, "stdin") as stdin, contextlib.redirect_stdout(out):
            stdin.closed = False
            stdin.readline.side_effect = KeyboardInterrupt
            self.assertFalse(cli._confirm_from_stdin("Continue? [y/N]:"))

    def test_certificate_status_has_fields(self):
        import drlink_cli_json
        data = drlink_cli_json.BUILDERS["system", "certificate", "status"](self.plane)
        self.assertLessEqual({"url", "mode", "certificate", "expires"}, set(data))
        json.dumps(data)
        self.assertEqual(drlink_cli_json.BUILDERS["system", "certificate", "remote-service", "status"](self.plane), [])


class GroupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "etc/drlink").mkdir(parents=True)
        (self.root / "var/lib/drlink").mkdir(parents=True)
        self.registry = self.root / "var/lib/drlink/registry.json"
        (self.root / "etc/drlink/config.json").write_text(json.dumps({"registry_file": "/var/lib/drlink/registry.json"}))
        self.registry.write_text(json.dumps({"schema_version": 2, "reserved": [], "groups": {}, "clients": {
            "a" * 32: {"label": "one", "services": {}}, "b" * 32: {"label": "two", "services": {}}}}))
        self.tool("create", "ops")
        self.gid = next(iter(json.loads(self.registry.read_text())["groups"]))

    def tool(self, *args, ok=True):
        done = subprocess.run([sys.executable, str(ROOT / "tools/frp-group-set"), *args], stdin=subprocess.DEVNULL,
                              env={**os.environ, "FRP_DEPLOY_TEST_ROOT": str(self.root)}, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode == 0, ok, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def members(self):
        state = json.loads(self.registry.read_text())
        return sorted(key[0] for key, client in state["clients"].items() if self.gid in (client.get("group_ids") or []))

    def rule(self, enabled):
        path = self.root / "var/lib/drlink/drlink.db"
        with sqlite3.connect(path) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS ai_policy_rules(name, enabled, destination_ref_kind, destination_ref_id)")
            conn.execute("DELETE FROM ai_policy_rules")
            conn.execute("INSERT INTO ai_policy_rules VALUES ('ops-rule', ?, 'managed-host-group', ?)", (enabled, self.gid))
        conn.close()

    def test_a_group_that_a_rule_uses_stays_and_widening_asks(self):
        self.tool("add-member", "a" * 32, "ops")
        self.rule(1)
        self.assertIn("ops-rule", self.tool("delete", "ops", "--yes", ok=False))
        self.assertIn("ops-rule", self.tool("add-member", "b" * 32, "ops", ok=False))
        self.assertEqual(self.members(), ["a"])
        self.tool("add-member", "a" * 32, "ops")  # already a member: nothing widens
        self.assertIn("ops-rule", self.tool("add-member", "b" * 32, "ops", "--yes"))
        self.assertEqual(self.members(), ["a", "b"])
        self.tool("remove-member", "b" * 32, "ops")
        self.rule(0)
        self.tool("add-member", "b" * 32, "ops")
        self.assertIn("ops-rule", self.tool("delete", "ops", "--yes", ok=False))
        (self.root / "var/lib/drlink/drlink.db").write_bytes(b"damaged" * 1000)
        self.assertIn("unable to check", self.tool("delete", "ops", "--yes", ok=False))
        (self.root / "var/lib/drlink/drlink.db").unlink()
        self.tool("delete", "ops", "--yes")

    def test_the_command_takes_yes(self):
        import frp_cli_catalog as catalog
        self.assertTrue(catalog.accepts_yes(catalog.find("set managed-host one group ops".split())))
        self.assertFalse(catalog.accepts_yes(catalog.find("set managed-host one name two".split())))


class EngineUpdateTests(unittest.TestCase):
    """The service stays active while frpc fails, so only the connection shows that a new engine works."""

    def health(self, before, answers, darwin=False):
        source = (ROOT / "tools/frp-update").read_text()
        body = source[source.index("health_check_client() {"):source.index("\nhealth_check() {")]
        done = subprocess.run(["bash", "-c", body + """
frp_parse_binary_version() { echo 1; }; frp_test_harness_enabled() { return 1; }
frp_is_darwin() { [[ "$DARWIN" == 1 ]]; }; frp_macos_launchd_running() { return 0; }
systemctl() { return 0; }
frp_client_wait_connection_ready() { echo "wait $1"; [[ "$ANSWERS" == 1 ]]; }
wait_for_proxies() { echo "logs $* $FRP_PROXY_WAIT_MAX_ATTEMPTS"; [[ "$ANSWERS" == 1 ]]; }
CLIENT_RUNTIME_RESTART=1 SKIP_SYSTEMD=0 FRPC_BIN=x CLIENT_RESTART_CURSOR=c1
health_check_client; echo "rc=$?"
"""], env={**os.environ, "CLIENT_CONNECTED_BEFORE": str(before), "ANSWERS": str(answers), "DARWIN": str(int(darwin))},
                              capture_output=True, text=True, timeout=30)
        return done.stdout + done.stderr

    def test_the_connection_has_to_come_back(self):
        for darwin, seen in ((False, "wait 60"), (True, "logs --since-cursor=c1 20")):
            with self.subTest(darwin=darwin):
                self.assertIn("rc=0", self.health(1, 1, darwin))
                shown = self.health(1, 0, darwin)
                self.assertIn("rc=1", shown)
                self.assertIn(seen, shown)
        shown = self.health(0, 0)
        self.assertIn("rc=0", shown)
        self.assertIn("not connected before either", shown)


if __name__ == "__main__":
    unittest.main()
