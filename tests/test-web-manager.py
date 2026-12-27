#!/usr/bin/env python3
"""The web manager and the Agent's web connection: files, certificates, order of steps."""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_mcp_tls as tls  # noqa: E402
import drlink_web_agent as agent_module  # noqa: E402
import drlink_web_manager as manager_module  # noqa: E402
import drlink_web_publication as publication  # noqa: E402
import frp_frontend as frontend  # noqa: E402
from web_publishing_fixture import Publications  # noqa: E402

ONE, TWO = publication.lane_id("agent1"), publication.lane_id("agent2")


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *map(str, args)], input=stdin, capture_output=True, text=True, check=True).stdout


class Base(Publications, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.populate()
        for path in self.views.glob("*.json"):
            path.unlink()                      # the manager makes them
        self.configure(web_publishing=True)
        self.steps, self.refusal = [], None
        self.manager = manager_module.Manager(self.root, systemctl=self.systemctl, authority=self.authority)
        self.base = self.root / publication.BASE

    def configure(self, **values):
        self.config.write_text(json.dumps({"control_plane_root": str(self.root), "public_host": "server.example.com",
                                           "deployment_mode": "single443", **values}))

    def systemctl(self, *args):
        self.steps.append(args)

    def authority(self, op):
        self.steps.append((op,))
        if self.refusal:
            return {"ok": False, "error": self.refusal}
        return {"ok": True, "ended": 0, "problems": {}}

    def lane_record(self, name):
        return json.loads((self.views / (name + ".json")).read_text())

    def leaf(self, name, *hosts, days=60):
        directory = self.root / "leaf" / name
        directory.mkdir(parents=True, exist_ok=True)
        conf = directory / "c"
        conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n"
                        "keyUsage=critical,keyCertSign\n[ext]\nbasicConstraints=critical,CA:FALSE\n"
                        "extendedKeyUsage=serverAuth\nsubjectAltName=%s\n" % ",".join("DNS:" + h for h in hosts))
        if not (directory / "ca.pem").exists():
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", 90, "-subj", "/CN=Test CA", "-config", conf,
                    "-extensions", "ca", "-keyout", directory / "ca.key", "-out", directory / "ca.pem")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + hosts[0], "-config", conf,
                "-keyout", directory / "key.pem", "-out", directory / "r")
        openssl("x509", "-req", "-in", directory / "r", "-CA", directory / "ca.pem", "-CAkey", directory / "ca.key",
                "-set_serial", str(int.from_bytes(os.urandom(8), "big")), "-days", days, "-extfile", conf,
                "-extensions", "ext", "-out", directory / "cert.pem")
        return tls.stage_remote_service_certificate(self.root, cert_path=directory / "cert.pem",
                                                    key_path=directory / "key.pem", chain_path=directory / "ca.pem")


class Serve(unittest.TestCase):
    def test_a_state_that_cannot_be_applied_is_tried_again_after_a_pause_not_every_second(self):
        import socket
        now, tried = [100.0], []
        watcher = mock.Mock(generation=1)

        class Failing:
            def tick(self, force):
                tried.append((now[0] - 100, watcher.generation))
                raise OSError("no")

        def stop():
            now[0] += 1
            if now[0] == 104:
                watcher.generation = 2  # a new change does not wait
            return now[0] > 109
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
            listener.bind(tmp + "/s")
            listener.listen(1)
            with mock.patch.object(manager_module.time, "monotonic", lambda: now[0]), \
                    mock.patch.object(manager_module, "CHECK_SECONDS", 0), self.assertLogs(level="ERROR"):
                manager_module.serve(Failing(), listener, stop, watcher)
        self.assertEqual(tried, [(1.0, 1), (4.0, 2), (9.0, 2)])


class Manager(Base):
    def test_a_running_unit_is_not_enabled_again(self):
        # "systemctl enable" makes systemd read every unit of the host again.
        states = {"a.service": ("active", "enabled"), "b.service": ("failed", "enabled"), "c.service": ("active", "disabled")}
        calls = []

        def systemctl(*args):
            calls.append(args)
            if args[0] == "show":
                return "\n\n".join("ActiveState=%s\nUnitFileState=%s" % states[unit] for unit in args[2:]) + "\n"

        manager = manager_module.Manager(self.root, systemctl=systemctl, authority=self.authority)
        manager.keep_running(["a.service"])
        self.assertEqual([c[0] for c in calls], ["show"])
        manager.keep_running(list(states))
        self.assertEqual(calls[-1], ("enable", "--now", "b.service", "c.service"))

    def test_a_frontend_that_starts_from_restored_state_finds_its_certificates(self):
        self.leaf("wild", "*.example.com")
        self.manager.reconcile()
        settings = self.base / "frontend.json"
        served = json.loads(settings.read_text())["scopes"]
        self.assertTrue(served)
        for path in (self.base / "certs").iterdir():
            path.unlink()                       # as after a renewal, or on another machine
        settings.write_text(json.dumps({"schema": 1, "scopes": [{"names": ["x"], "file": "/gone.pem"}]}))
        self.steps.clear()
        self.manager.prepare_frontend()
        self.assertEqual(json.loads(settings.read_text())["scopes"], served)
        self.assertTrue(all(Path(scope["file"]).is_file() for scope in served))
        self.assertEqual(self.steps, [])        # nothing was started or applied
        self.configure(web_publishing=False)
        settings.unlink()
        self.manager.prepare_frontend()
        self.assertFalse(settings.exists())

    def test_each_agent_gets_an_identity_nobody_else_can_use(self):
        self.manager.reconcile()
        one, two = self.lane_record(ONE), self.lane_record(TWO)
        self.assertNotEqual(one["address"], two["address"])
        self.assertNotEqual(one["gate"], two["gate"])
        self.assertNotIn(manager_module.GATE[0], (one["address"], two["address"]))
        text = (self.base / "lanes" / ONE / "frps.toml").read_text()
        self.assertIn('bindAddr = "%s"' % one["address"], text)
        self.assertIn("transport.tls.force = true", text)
        self.assertIn('ops = ["Login", "NewProxy", "NewUserConn"]', text)
        ca_one, ca_two = (self.base / "lanes" / name / "ca.pem" for name in (ONE, TWO))
        openssl("verify", "-purpose", "sslserver", "-verify_hostname", one["control_name"], "-CAfile", ca_one,
                self.base / "lanes" / ONE / "server.pem")
        with self.assertRaises(subprocess.CalledProcessError):
            openssl("verify", "-CAfile", ca_two, self.base / "lanes" / ONE / "server.pem")
        for path in (self.base / "ca").iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, path)

    def test_a_change_that_is_stored_during_an_update_is_not_overlooked(self):
        self.manager.tick()
        real = self.manager.agents

        def late(*args):
            result = real(*args)
            if not self.conn.execute("SELECT 1 FROM published_services WHERE id='s3'").fetchone():
                with self.change():
                    self.publish("s3", "agent1", "three.example.com")
            return result
        with self.change():
            self.conn.execute("UPDATE published_services SET released=1 WHERE id='s2'")
        with mock.patch.object(self.manager, "agents", side_effect=late):
            self.manager.tick()
        self.assertNotIn("s3", self.lane_record(ONE)["ports"])
        self.manager.tick()
        self.assertIn("s3", self.lane_record(ONE)["ports"])
        with mock.patch.object(self.manager, "reconcile", side_effect=AssertionError("nothing has changed")):
            self.manager.tick()

    def test_the_relay_expects_an_agent_before_the_agent_is_told_to_connect(self):
        self.refusal = "relay is away"
        with self.assertRaisesRegex(manager_module.WebManagerError, "stored"):
            self.manager.reconcile()
        self.assertEqual(list((self.base / "agents").glob("*.json")), [])
        self.refusal = None
        self.manager.reconcile()
        record = publication.agent_connection(self.root, "agent1")
        self.assertEqual([(s["host"], s["port"]) for s in record["services"]], [("127.0.0.1", 8080)])
        self.assertEqual(record["services"][0]["remote_port"], self.lane_record(ONE)["ports"]["s1"])
        with self.assertRaisesRegex(ValueError, "another Agent"):
            path = self.base / "agents" / (TWO + ".json")
            path.write_text((self.base / "agents" / (ONE + ".json")).read_text())
            publication.agent_connection(self.root, "agent2")

    def test_a_second_pass_changes_nothing(self):
        self.manager.reconcile()
        before = {p: p.stat().st_ino for p in self.base.rglob("*") if p.is_file()}
        self.manager.reconcile()
        self.assertEqual(before, {p: p.stat().st_ino for p in self.base.rglob("*") if p.is_file()})

    def test_a_removed_agent_loses_its_lane_only_after_its_connections_ended(self):
        self.manager.reconcile()
        with self.change():
            self.conn.execute("UPDATE published_services SET released=1 WHERE id='s1'")
        del self.steps[:]
        self.manager.reconcile()
        stop = ("disable", "--now", manager_module.UNIT % ONE)
        self.assertLess(self.steps.index(("apply",)), self.steps.index(stop))
        self.assertFalse((self.base / "lanes" / ONE).exists())
        self.assertFalse((self.base / "ca" / (ONE + ".key")).exists())
        self.assertTrue((self.base / "lanes" / TWO).exists())
        self.assertIsNone(publication.agent_connection(self.root, "agent1"))

    def test_a_port_given_up_is_not_the_next_one_handed_out(self):
        self.manager.reconcile()
        port = self.lane_record(ONE)["ports"]["s1"]
        with self.change():
            self.conn.execute("UPDATE published_services SET released=1 WHERE id='s1'")
            self.publish("s3", "agent1", "three.example.com")
        self.manager.reconcile()
        self.assertEqual(set(self.lane_record(ONE)["ports"]), {"s3"})
        self.assertNotEqual(self.lane_record(ONE)["ports"]["s3"], port)

    def test_other_server_state_ends_every_old_identity(self):
        self.manager.reconcile()
        before = self.lane_record(ONE)
        with self.change():
            self.conn.execute("UPDATE server_epoch SET epoch='another' WHERE id=1")
        self.manager.reconcile()
        after = self.lane_record(ONE)
        self.assertNotEqual((before["identity"], before["gate"]), (after["identity"], after["gate"]))
        self.assertEqual(after["server_epoch"], "another")

    def test_what_an_interrupted_pass_left_is_removed_by_the_next(self):
        self.manager.reconcile()
        (self.views / (ONE + ".json")).unlink()          # stopped before the apply that follows
        identity = (self.base / "lanes" / ONE / "server.pem").read_text()
        self.manager.reconcile()
        self.assertNotEqual(identity, (self.base / "lanes" / ONE / "server.pem").read_text())
        self.assertEqual(self.lane_record(ONE)["owner"], "agent1")

    def test_a_lane_record_that_cannot_be_read_stops_the_pass(self):
        self.manager.reconcile()
        (self.views / (ONE + ".json")).write_text("{")
        with self.assertRaises(ValueError):
            self.manager.reconcile()
        self.assertTrue((self.base / "lanes" / ONE).exists())

    def test_certificates_go_to_nginx_under_a_new_name_each_time(self):
        result = self.manager.reconcile()
        self.assertEqual(result["problems"]["s1"], "no certificate covers this hostname")
        self.leaf("one", "one.example.com")
        self.leaf("wild", "*.example.com")
        self.assertEqual({k for k in self.manager.reconcile()["problems"] if k in ("s1", "s2")}, set())
        first = json.loads((self.base / "frontend.json").read_text())
        self.assertEqual(sorted(tuple(s["names"]) for s in first["scopes"]), [("*.example.com",), ("one.example.com",)])
        marker = publication.frontend_marker(self.root, self.manager.config())
        view = self.leaf("one", "one.example.com")
        self.manager.reconcile()
        second = json.loads((self.base / "frontend.json").read_text())
        changed = {s["file"] for s in second["scopes"]} - {s["file"] for s in first["scopes"]}
        self.assertEqual(len(changed), 1)
        self.assertNotEqual(marker, publication.frontend_marker(self.root, self.manager.config()))
        self.assertEqual({str(p) for p in (self.base / "certs").iterdir()}, {s["file"] for s in second["scopes"]})
        # Going back serves the earlier certificate again, file for file.
        tls.change_remote_service_certificate(self.root, scope=view["scope_id"], revision=view["revision"], operation="rollback")
        self.manager.reconcile()
        self.assertEqual(json.loads((self.base / "frontend.json").read_text()), first)

    def test_nginx_sees_certificates_and_no_name_agent_or_policy(self):
        self.leaf("wild", "*.example.com")
        self.manager.reconcile()
        settings = publication.frontend_settings(self.root, self.manager.config())
        text = frontend._web_publishing_servers({**settings, "ipv6": True, "http6": True}, self.root, http_port=80)
        self.assertIn(r"server_name ~^[^.]+\.example\.com$;", text)
        self.assertIn("if ($host != $ssl_server_name) { return 421; }", text)
        self.assertIn("ssl_reject_handshake on;", text)
        # The next generation, and the check after a reload, know these servers as their own.
        whole = "http {\n" + text + "}\n"
        frontend._review_inline_http_servers(whole, frontend._nginx_nodes(whole))
        foreign = whole.replace("http://unix:/run/drlink-relay/http.sock:", "http://127.0.0.1:8080", 1)
        with self.assertRaisesRegex(ValueError, "unmanaged inline HTTP virtual host"):
            frontend._review_inline_http_servers(foreign.replace(frontend.WEB_FRONTEND_RUNTIME, "/run/other"),
                                                 frontend._nginx_nodes(foreign.replace(frontend.WEB_FRONTEND_RUNTIME, "/run/other")))
        with mock.patch.object(frontend, "_nginx_can_reject_handshakes", return_value=False):  # nginx before 1.19.4
            old = "http {\n" + frontend._web_publishing_servers({**settings, "ipv6": True, "http6": True}, self.root, http_port=80) + "}\n"
        self.assertNotIn("ssl_reject_handshake", old)
        self.assertRegex(old, r"default_server;\s+ssl_certificate \S+;\s+ssl_certificate_key \S+;\s+return 444;")
        frontend._review_inline_http_servers(old, frontend._nginx_nodes(old))
        for word in ("one.example.com", "two.example.com", self.lane_record(ONE)["address"], "10.0.0.0"):
            self.assertNotIn(word, text)
        with self.change():
            self.publish("s3", "agent1", "three.example.com")
            self.rule("more", ["host-agent1"], ["src"])
        self.manager.reconcile()
        self.assertEqual(settings, publication.frontend_settings(self.root, self.manager.config()))

    def test_the_agent_request_passes_nginx_and_the_allocator(self):
        path = "/v1/web-connection"
        text = frontend.render_nginx_conf(public_host="server.example.com", frontend_port=443, allocator_listen_port=6099,
                                          control_listen_port=7000, ca_cert="/ca", server_cert="/c", server_key="/k")
        routes = re.findall(r"location ~ (\^/v1/\S+) \{", text)
        self.assertTrue(any(re.match(route, path) for route in routes), routes)
        self.assertIn(repr(path), (ROOT / "server/frp-port-allocator.py").read_text())

    def test_switching_off_ends_connections_and_keeps_the_settings(self):
        self.manager.reconcile()
        self.configure(web_publishing=False)
        del self.steps[:]
        self.manager.reconcile()
        self.assertIn(("apply",), self.steps)
        self.assertEqual(self.steps[-1], ("disable", "--now", *manager_module.UNITS))
        self.assertEqual(list(self.views.glob("*.json")), [])
        self.assertFalse((self.base / "frontend.json").exists())
        self.assertEqual(self.conn.execute("SELECT count(*) FROM published_services WHERE released=0").fetchone()[0], 2)

    def test_a_failed_switch_keeps_the_previous_setting(self):
        self.configure(control_port=6000)
        self.refusal = "relay is away"
        with self.assertRaises(manager_module.WebManagerError):
            manager_module.switch(self.root, True, manager=self.manager)
        self.assertNotIn("web_publishing", json.loads(self.config.read_text()))

    def test_software_that_cannot_serve_the_names_is_refused(self):
        payload = self.root / "payload"
        (payload / "usr/local/lib/drlink").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "WEB_PUBLISHING"):
            publication.assert_payload_serves_web(self.root, payload)
        self.configure()
        publication.assert_payload_serves_web(self.root, payload)


class Status(Base):
    def test_every_name_says_whether_it_is_served_or_why_not(self):
        import drlink_web_authority as authority
        live = {"serving": True, "problems": {}, "lanes": {ONE: {"tunnels": 1}}}
        with mock.patch.object(authority, "request", return_value=live):
            states = publication.status(self.plane)
        self.assertEqual(states["s1"][0], "INGRESS_READY")
        self.assertEqual(states["s2"], ("PENDING_INGRESS", "the Agent is not connected for web services"))
        # Another program answers on port 80: a plain http name leads there, an https name does not need it.
        (self.base / "problems.json").write_text(json.dumps({"http": "another program uses TCP port 80"}))
        entries = [e for e in publication.publications(self.plane) if e["id"] == "s1"]
        for scheme, state in (("https", "INGRESS_READY"), ("http", "PENDING_INGRESS")):
            with mock.patch.object(authority, "request", return_value=live), \
                    mock.patch.object(publication, "publications", return_value=[{**entries[0], "scheme": scheme}]):
                self.assertEqual(publication.status(self.plane)["s1"][0], state)
        (self.base / "problems.json").write_text("{}")
        with mock.patch.object(authority, "request", return_value={**live, "serving": False, "error": "disk"}):
            self.assertIn("new connections are refused", publication.status(self.plane)["s1"][1])
        with mock.patch.object(authority, "request", side_effect=OSError("gone")):
            self.assertIn("not running", publication.status(self.plane)["s1"][1])
        self.configure()
        self.assertIn("web publishing is off", publication.status(self.plane)["s1"][1])


class Agent(Base):
    def setUp(self):
        super().setUp()
        self.manager.reconcile()
        self.units, self.requests, self.admin_calls, self.active = [], [], [], False
        self.connection = agent_module.Connection(self.root / "agent", systemctl=self.agent_systemctl,
                                                  request=self.management, admin=self.admin)
        self.dir = self.root / "agent/var/lib/drlink-web"

    def agent_systemctl(self, *args, check=True):
        if args[0] == "is-active":
            return self.active
        self.units.append(args[0])
        self.active = {"restart": True, "disable": False}.get(args[0], self.active)
        return True

    def management(self, body):
        self.requests.append(sorted(body))
        answer = {"connection": publication.agent_connection(self.root, "agent1")}
        if "csr" in body and answer["connection"]:
            answer["certificate"] = self.manager.certificate("agent1", body["csr"])["certificate"]
        return answer

    def admin(self, state, path):
        self.admin_calls.append(path)
        return json.dumps({"tcp": [{"name": "x", "status": "running"}]}).encode()

    def follow(self):
        current = publication.agent_connection(self.root, "agent1")
        return self.connection.bring_up_to_date(current["digest"] if current else None)

    def test_first_connection_and_then_nothing_to_do(self):
        self.assertEqual(self.follow(), "UPDATED")
        self.assertEqual(self.units, ["enable", "restart"])
        openssl("verify", "-purpose", "sslclient", "-CAfile", self.base / "lanes" / ONE / "ca.pem", self.dir / "client.pem")
        with self.assertRaises(subprocess.CalledProcessError):
            openssl("verify", "-CAfile", self.base / "lanes" / TWO / "ca.pem", self.dir / "client.pem")
        self.assertIn("PRIVATE KEY", (self.dir / "client.pem").read_text())
        self.assertNotIn("PRIVATE KEY", json.dumps(self.requests))
        self.assertEqual(self.follow(), "CURRENT")
        self.assertEqual(len(self.requests), 1)

    def test_a_renewal_replaces_one_file_and_leaves_frpc_alone(self):
        self.follow()
        before = (self.dir / "client.pem").read_text()
        toml = (self.dir / "frpc.toml").stat().st_ino
        del self.units[:], self.admin_calls[:]
        self.assertGreater(self.connection.certificate_ends(), agent_module.RENEW_BEFORE_SECONDS)
        with mock.patch.object(agent_module, "RENEW_BEFORE_SECONDS", 40 * 86400):
            self.assertEqual(self.follow(), "UPDATED")
        self.assertNotEqual(before, (self.dir / "client.pem").read_text())
        self.assertEqual((self.units, self.admin_calls), ([], []))
        self.assertEqual(toml, (self.dir / "frpc.toml").stat().st_ino)

    def test_another_service_is_a_reload_and_another_identity_a_restart(self):
        self.follow()
        with self.change():
            self.publish("s3", "agent1", "three.example.com")
        self.manager.reconcile()
        del self.units[:]
        self.assertEqual(self.follow(), "UPDATED")
        self.assertEqual((self.units, self.admin_calls), ([], ["/api/reload"]))
        self.assertEqual((self.dir / "frpc.toml").read_text().count("[[proxies]]"), 2)
        with self.change():
            self.conn.execute("UPDATE server_epoch SET epoch='another' WHERE id=1")
        self.manager.reconcile()
        self.assertEqual(self.follow(), "UPDATED")
        self.assertEqual(self.units, ["enable", "restart"])
        openssl("verify", "-CAfile", self.base / "lanes" / ONE / "ca.pem", self.dir / "client.pem")

    def test_nothing_is_left_when_the_last_name_is_gone(self):
        self.follow()
        with self.change():
            self.conn.execute("UPDATE published_services SET released=1 WHERE id='s1'")
        self.manager.reconcile()
        self.assertEqual(self.follow(), "REMOVED")
        self.assertFalse(self.dir.exists())
        self.assertEqual(self.units[-1], "disable")
        self.assertEqual(self.follow(), "NONE")

    def test_it_stops_and_starts_with_the_agent(self):
        from drlink_agent_lifecycle import set_lifecycle_intent
        self.follow()
        agent, asked = str(self.root / "agent"), len(self.requests)
        set_lifecycle_intent("paused", root=agent)
        self.assertTrue(self.connection.paused(True))
        self.assertFalse(self.active)
        self.assertEqual(self.follow(), "PAUSED", "a heartbeat that was under way does not start it again")
        self.assertFalse(self.active)
        set_lifecycle_intent("running", root=agent)
        self.connection.paused(False)
        self.assertTrue(self.active, "without asking the Server")
        self.assertEqual(len(self.requests), asked)
        self.assertEqual(self.follow(), "CURRENT")

    def test_macos_runs_it_as_a_job_with_its_own_account(self):
        import plistlib
        calls, loaded = [], [False]

        def run(*command, check=True):
            calls.append(command)
            if command[:2] == ("launchctl", "print"):
                return loaded[0]
            if command[1] in ("bootstrap", "bootout"):
                loaded[0] = command[1] == "bootstrap"
            return True
        root = self.root / "mac"
        with mock.patch.dict(os.environ, {"FRP_MACOS_STATE_ROOT": ""}):
            service = agent_module.Launchd(root, run=run)
        (root / "Library/LaunchDaemons").mkdir(parents=True)
        state = root / "Library/Application Support/drlink"
        (state / "bin").mkdir(parents=True)
        (state / "bin/frpc").write_text("one")
        own = root / "Library/Application Support/drlink-web"
        service.gid = os.getgid
        service.running = lambda: loaded[0]
        connection = agent_module.Connection(root, service=service, request=self.management, admin=self.admin)
        current = publication.agent_connection(self.root, "agent1")["digest"]
        self.assertEqual(connection.bring_up_to_date(current), "UPDATED")
        job = plistlib.loads(service.plist.read_bytes())
        self.assertEqual(job["ProgramArguments"], [str(own / "frpc"), "-c", str(own / "frpc.toml")],
                         "nothing that it needs is in the directory of the Agent, which is closed to its account")
        self.assertEqual((job["UserName"], job["KeepAlive"], job["RunAtLoad"]), ("_drlinkweb", True, True))
        text = (own / "frpc.toml").read_text()
        self.assertIn('trustedCaFile = "%s/ca.pem"' % own, text)
        self.assertIn("log.maxDays = 3", text)
        self.assertEqual(connection.bring_up_to_date(current), "CURRENT")
        (state / "bin/new").write_text("two")
        (state / "bin/new").replace(state / "bin/frpc")
        self.assertEqual(connection.bring_up_to_date(current), "UPDATED", "an updated frpc is used here too")
        self.assertEqual((own / "frpc").read_text(), "two")
        self.assertEqual(connection.bring_up_to_date(current), "CURRENT")
        connection.paused(True)
        self.assertFalse(loaded[0] or service.plist.exists())
        connection.paused(False)
        self.assertTrue(loaded[0] and service.plist.exists())
        self.assertEqual(connection.bring_up_to_date(None), "REMOVED")
        self.assertFalse(loaded[0] or service.plist.exists() or connection.dir.exists())

    def test_an_interrupted_update_is_done_again(self):
        self.follow()
        with self.change():
            self.publish("s3", "agent1", "three.example.com")
        self.manager.reconcile()
        # Stopped between the files and the reload: the next round tells frpc again.
        with mock.patch.object(self.connection, "admin", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.follow()
        del self.admin_calls[:]
        self.assertEqual(self.follow(), "UPDATED")
        self.assertEqual(self.admin_calls, ["/api/reload"])

    def test_a_program_that_does_not_answer_is_started_again_on_another_port(self):
        self.follow()
        before = self.connection.state()["admin_port"]
        with self.change():
            self.publish("s3", "agent1", "three.example.com")
        self.manager.reconcile()
        del self.units[:]
        with mock.patch.object(self.connection, "admin", side_effect=OSError("away")):
            self.assertEqual(self.follow(), "UPDATED")
        self.assertIn("restart", self.units)
        self.assertNotEqual(self.connection.state()["admin_port"], before)
        self.assertEqual(self.follow(), "CURRENT")

    def test_the_customer_proxy_also_carries_this_connection(self):
        store = self.root / "agent/etc/frp"
        store.mkdir(parents=True)
        import drlink_agent_proxy
        drlink_agent_proxy.save_proxy(drlink_agent_proxy.parse_proxy_url("http://proxy.example.com:3128"),
                                      str(self.root / "agent"))
        self.follow()
        self.assertIn('transport.proxyURL = "http://proxy.example.com:3128', (self.dir / "frpc.toml").read_text())
        self.assertEqual(self.follow(), "CURRENT")
        # Another way out reaches frpc although the Server has nothing new to say.
        del self.units[:]
        drlink_agent_proxy.clear_proxy(str(self.root / "agent"))
        self.assertEqual(self.follow(), "UPDATED")
        self.assertEqual(self.units, ["enable", "restart"])
        self.assertNotIn("proxyURL", (self.dir / "frpc.toml").read_text())
        self.assertEqual(self.follow(), "CURRENT")

    def test_a_change_made_on_the_agent_waits_for_its_own_connection_only_while_the_server_publishes(self):
        answers, naps = [], []
        with mock.patch.object(agent_module, "supported", return_value=True), \
                mock.patch.object(agent_module, "Connection", return_value=self.connection), \
                mock.patch.object(agent_module, "time", mock.Mock(sleep=naps.append, monotonic=time.monotonic)), \
                mock.patch.object(self.connection, "running", side_effect=lambda: answers.pop(0)):
            ask = self.connection.request
            name = ask({})["connection"]["services"][0]["name"]
            for publishing, runs, found, slept in ((True, [{}, {name: False}, {name: True}], True, 2), (False, [{}], False, 0)):
                answers[:], naps[:] = runs, []
                self.connection.request = lambda body: {**ask(body), "publishing": publishing}
                self.assertEqual(agent_module.publish_now(name[-3:]), found)
                self.assertEqual((len(naps), answers), (slept, []))
            # The Server still prepares another name of the same service: the old one being up is not the end.
            answers[:], naps[:] = [{name: True}] * 2, []
            self.connection.request = lambda body: {**ask(body), "publishing": True,
                                                    "preparing": ["agent1-other"] + ([] if naps else ["n2-" + name])}
            self.assertTrue(agent_module.publish_now(name[-3:]))
            self.assertEqual((len(naps), answers), (1, []))

    def test_only_a_p256_key_of_an_agent_with_a_connection_is_signed(self):
        rsa = openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-keyout", "/dev/null")
        with self.assertRaisesRegex(manager_module.WebManagerError, "P-256"):
            self.manager.certificate("agent1", rsa)
        with self.assertRaisesRegex(manager_module.WebManagerError, "no web connection"):
            self.manager.certificate("agent3", rsa)


if __name__ == "__main__":
    unittest.main()
