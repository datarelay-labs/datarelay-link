#!/usr/bin/env python3
"""Diagnostics look at what 2.4 uses, and maintenance of keys, settings and grants survives interruptions."""
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_install_grant as grants  # noqa: E402
import drlink_install_transport as transport  # noqa: E402
import drlink_upgrade_reconcile as reconcile  # noqa: E402
import frp_control_locks as locks  # noqa: E402
import frp_doctor as doctor  # noqa: E402
import frp_pki as pki  # noqa: E402
import frp_server_config as config  # noqa: E402
import frp_version_identity as identity  # noqa: E402


class Report:
    def __init__(self):
        self.items = []
        self.role, self.display = "server", {}

    def add(self, check, status, message, detail="", recovery="", section=""):
        self.items.append((check, status, message, detail, recovery))

    def status(self, check):
        return [item[1] for item in self.items if item[0] == check]


class Tree(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="diagnosis-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel, text="", mode=0o600):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)
        return path


class Doctor(Tree):
    def test_a_wrong_address_and_a_dead_name_server_have_their_own_names(self):
        error = ssl.SSLCertVerificationError(1, "certificate verify failed: IP address mismatch")
        self.assertEqual(doctor.classify_ssl_error(error), "HOSTNAME_MISMATCH")
        error = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED]")
        error.verify_code = 10
        self.assertEqual(doctor.classify_ssl_error(error), "EXPIRED_CERT")
        with mock.patch.object(socket, "getaddrinfo", side_effect=socket.gaierror(-3, "Temporary failure in name resolution")):
            self.assertEqual(doctor.https_healthz("https://relay.example/enroll", None)["error_class"], "dns")

    def server(self, **facts):
        report = Report()
        with mock.patch.object(doctor, "check_egress_control"), mock.patch.object(doctor, "check_web_publishing"):
            doctor.check_server(report, doctor.Paths(str(self.root)), dict({"systemd_usable": True}, **facts), True)
        return report

    def test_an_engine_that_cannot_run_is_a_finding_and_not_the_end_of_the_report(self):
        self.write("usr/local/bin/frps", "\x7fELF broken", 0o755)
        report = Report()
        doctor.check_versions(report, doctor.Paths(str(self.root)), {"pinned_frp": "0.72.1"})
        self.assertEqual(report.status("frp_version"), ["FAIL"])
        self.assertIn("cannot be run", next(i[2] for i in report.items if i[0] == "frp_version"))

    def test_an_old_inventory_does_not_stand_in_for_the_one_in_use(self):
        self.write("etc/drlink/config.json", "{}")
        self.write("var/lib/drlink/drlink.db", "x")
        self.write("var/lib/drlink/registry.json", json.dumps({"schema_version": 2, "clients": {}, "reserved": []}))
        self.assertEqual(self.server().status("server_registry"), ["WARN"])
        self.write("var/lib/drlink/runtime/client-inventory.json", "{broken")
        report = self.server()
        self.assertEqual(report.status("server_registry"), ["FAIL"])
        self.assertIn("INFO", report.status("obsolete_state_file"))

    def test_an_allocator_that_does_not_answer_on_its_own_server_fails(self):
        self.write("etc/drlink/config.json", "{}")
        for error in ("timeout", "connection_refused", "HTTP_503", "UNKNOWN_CA"):
            with self.subTest(error=error):
                report = self.server(network={"allocator_healthz": {"ok": False, "error_class": error}})
                self.assertEqual(report.status("allocator_health"), ["FAIL"])

    def test_a_stopped_mcp_service_fails_and_belongs_to_its_scope(self):
        self.write("etc/drlink/config.json", "{}")
        self.write("etc/systemd/system/drlink-mcp-bridge.service")
        report = self.server(units={"drlink-mcp-bridge": {"active": "failed", "enabled": "enabled"}})
        self.assertEqual(report.status("mcp_bridge_service"), ["FAIL"])

        def endpoint(**changed):
            plane = mock.Mock(MCP_UNCHECKED="Configured (not checked)")
            plane.mcp_endpoint_status.return_value = dict({
                "backend": "Healthy", "bind": "127.0.0.1:6103", "deployment_mode": "single443",
                "frontend_routed": True, "public_url": "https://mcp.example.com/mcp"}, **changed)
            plane._mcp_service_problem = lambda mcp: "" if mcp["backend"] == "Healthy" else "Critical"
            report = Report()
            doctor.check_mcp_endpoint(report, plane)
            return report
        self.assertEqual((endpoint().status("mcp_endpoint"), endpoint().status("mcp_route")), (["PASS"], ["PASS"]))
        self.assertEqual(endpoint(backend="Not answering").status("mcp_endpoint"), ["FAIL"])
        self.assertEqual(endpoint(frontend_routed=False).status("mcp_route"), ["FAIL"])
        self.assertEqual(endpoint(backend="Not configured").status("mcp_route"), [])

    def test_the_mcp_check_asks_the_service(self):
        plane = mock.Mock()
        plane.native_mcp_runtime_status.return_value = {"readiness": "Disabled", "reason": "", "profile_consistency": "NOT_CONFIGURED"}
        self.write("var/lib/drlink/drlink.db")
        report = Report()
        with mock.patch("drlink_control_plane.ControlPlane", return_value=plane), \
                mock.patch("drlink_mcp_tls.doctor_checks", return_value=[]), \
                mock.patch.object(doctor, "check_mcp_endpoint", create=True) as check:
            doctor.check_mcp_tls(report, doctor.Paths(str(self.root)))
        check.assert_called_once_with(report, plane)

    def test_the_mcp_scope_keeps_what_decides_about_ai_operations(self):
        def keeps(check_id, scope, status="WARN", section="security"):
            return doctor.public_scope_keeps({"id": check_id, "status": status, "section": section}, scope)
        for check_id in ("ai_execution_approval", "ai_permission_names", "ai_path_scopes", "mcp_endpoint"):
            self.assertTrue(keeps(check_id, "mcp"), check_id)
            self.assertFalse(keeps(check_id, "control-plane"), check_id)
        for scope in doctor.PUBLIC_DIAGNOSTIC_SCOPES:
            self.assertTrue(keeps("host_role", scope, "FAIL", "host"), scope)
        self.assertFalse(keeps("server_token", "mcp"))

    def test_an_interrupted_software_rollback_names_its_recovery(self):
        self.write("var/lib/drlink/server-update-pending.json",
                   json.dumps({"schema_version": 2, "operation": "software-rollback", "phase": "commit"}))
        report = Report()
        doctor.check_pending(report, doctor.Paths(str(self.root)))
        self.assertEqual(report.status("pending_server_transaction"), ["FAIL"])
        self.assertIn("drlink system update rollback", report.items[0][4])

    def test_checks_of_this_host_ignore_the_proxy_of_the_environment(self):
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"}):
            handler = [h for h in doctor.direct_opener().handlers if isinstance(h, doctor.ProxyHandler)]
        self.assertFalse(any(h.proxies for h in handler))
        proxy = mock.Mock(host="2001:db8::9", port=3128, username="a b", password="p@", authenticated=True)
        handler = [h for h in doctor.direct_opener(proxy=proxy).handlers if isinstance(h, doctor.ProxyHandler)]
        self.assertEqual(handler[0].proxies, {"https": "http://a%20b:p%40@[2001:db8::9]:3128"})

    def test_the_agent_is_tested_over_its_customer_proxy(self):
        proxy = object()
        with mock.patch("drlink_agent_proxy.connect_tunnel", side_effect=[200, 403]) as tunnel:
            self.assertEqual(doctor.tcp_reachable("relay.example", 443, proxy=proxy), (True, ""))
            self.assertFalse(doctor.tcp_reachable("relay.example", 443, proxy=proxy)[0])
        self.assertEqual(tunnel.call_args.args[:3], (proxy, "relay.example", 443))

    def test_a_service_that_does_not_start_with_the_system_is_a_warning(self):
        for enabled, status in (("enabled", doctor.PASS), ("disabled", doctor.WARN), ("static", doctor.PASS)):
            report = Report()
            doctor.check_unit(report, {"systemd_usable": True, "units": {"x": {"active": "active", "enabled": enabled}}},
                              "x", "x_service", "x.service")
            self.assertEqual(report.status("x_service"), [status], enabled)

    def test_write_access_is_that_of_the_service(self):
        folder = self.root / "log"
        folder.mkdir()
        me = mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())
        other = mock.Mock(pw_uid=os.getuid() + 1, pw_gid=10 ** 8)
        for user, mode, expected in ((me, 0o700, True), (me, 0o500, False), (other, 0o770, False), (other, 0o777, True)):
            folder.chmod(mode)
            with mock.patch("pwd.getpwnam", return_value=user), mock.patch("grp.getgrall", return_value=[]):
                self.assertIs(doctor.writable_by(folder, "drlink-access"), expected, oct(mode))
        folder.chmod(0o700)

    def test_files_of_an_older_release_are_named_and_not_judged(self):
        self.write("var/lib/drlink/access-control.json", "broken")
        report = Report()
        doctor.report_unused_file(report, doctor.Paths(str(self.root)), {}, "access_control_file", "access-control.json", "x")
        doctor.report_unused_file(report, doctor.Paths(str(self.root)), {}, "egress_control_file", "egress-control.json", "x")
        self.assertEqual([item[1] for item in report.items], [doctor.INFO])

    def test_fixed_tcp_ports_come_from_the_control_database(self):
        db = self.root / "var/lib/drlink/drlink.db"
        db.parent.mkdir(parents=True)
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE fixed_tcp (name TEXT, listen_port INTEGER, enabled INTEGER)")
        conn.executemany("INSERT INTO fixed_tcp VALUES (?,?,?)", [("a", 6200, 1), ("b", None, 1), ("c", 6201, 0)])
        conn.commit()
        conn.close()
        self.assertEqual(doctor.fixed_tcp_ports(doctor.Paths(str(self.root))), [("a", 6200)])

    def test_an_interrupted_engine_update_of_an_agent_names_its_command(self):
        self.assertIn("system update engine", doctor._recovery_for_operation("client-frp-update", "client"))


class Keys(Tree):
    HOST = "2001:db8::1"

    def ensure(self):
        return pki.ensure_pki(self.root / "pki", self.HOST)

    def test_an_ipv6_server_keeps_its_certificate(self):
        first = self.ensure()
        self.assertEqual(self.ensure()["action"], "reused")
        self.assertIn(self.HOST, pki.read_cert_sans(first["server_crt"])[1])

    def test_an_interrupted_issue_is_finished_under_the_same_ca(self):
        first = self.ensure()
        for name in ("server_crt", "server_key"):
            Path(first[name]).write_text("")
            again = self.ensure()
            self.assertEqual((again["action"], again["fingerprint"]), ("reissued-server", first["fingerprint"]))
            pki.validate_existing_materials(pki.pki_paths(self.root / "pki"))

    def test_an_interrupted_first_creation_starts_again(self):
        self.write("pki/ca.key", "half a key")
        self.assertEqual(self.ensure()["action"], "generated")

    def test_a_ca_without_its_key_is_not_replaced(self):
        first = self.ensure()
        Path(first["ca_key"]).unlink()
        with self.assertRaisesRegex(pki.PkiError, "backup"):
            self.ensure()
        self.assertTrue(Path(first["ca_crt"]).is_file())


class Settings(Tree):
    def test_a_reinstall_keeps_what_the_installer_does_not_decide(self):
        existing = {"managed_job_timeout_cap_seconds": 600, "install_repository_allowlist": ["a"],
                    "public_hostname": "old.example", "port_start": 6000, "access_control_file": "/x"}
        kept = config.preserve_reinstall_web_config(existing, {"port_start": 6010, "port_end": 6050})
        self.assertEqual(kept, {"managed_job_timeout_cap_seconds": 600, "install_repository_allowlist": ["a"],
                                "port_start": 6010, "port_end": 6050})

    def test_a_silent_name_server_costs_the_time_given(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=lambda *a: time.sleep(3)):
            started = time.monotonic()
            addresses, problem = config.resolve_dns_addresses("relay.example", timeout=0.1)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(addresses, [])
        self.assertIn("did not answer", problem)

    def test_a_candidate_without_a_number_is_named_by_its_commit(self):
        head = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(identity.derive_display_identity(project_version="2.4.0", channel="preview", source_ref=head)
                         ["display_identity"], "2.4.0-rc+g" + identity.short_sha(head))

    def test_enrollment_takes_the_locks_of_an_update(self):
        state = self.root / "var/lib/drlink/runtime"
        state.mkdir(parents=True)
        paths = locks.state_dir_lock_paths(state)
        self.assertEqual(paths[0], (self.root / locks.LIFECYCLE_LOCK_REL).resolve())
        self.assertEqual(paths[1], (self.root / locks.CONTROL_STATE_LOCK_REL).resolve())
        self.assertEqual(paths[2], state.resolve() / "registry.lock")

    def test_the_inventory_of_2_3_counts_until_its_hosts_are_taken_over(self):
        self.write("var/lib/drlink/registry.json", '{"clients": {"old": {}}}')
        self.assertIn("old", reconcile.load_authoritative_registry(str(self.root))[0]["clients"])
        db = sqlite3.connect(self.root / "var/lib/drlink/drlink.db")
        db.execute("CREATE TABLE clients (id TEXT)")
        db.execute("INSERT INTO clients VALUES ('a')")
        db.commit()
        db.close()
        state, _path, problem = reconcile.load_authoritative_registry(str(self.root))
        self.assertIsNone(state)
        self.assertIn("system restore", problem)
        self.write("var/lib/drlink/runtime/client-inventory.json", "{")
        self.assertIsNone(reconcile.load_authoritative_registry(str(self.root))[0])

    def test_every_download_of_an_update_may_be_slow_but_not_stand_still(self):
        for tool in ("frp-update", "frp-project-update"):
            text = (ROOT / "tools" / tool).read_text().replace("\\\n", " ")
            limits = re.findall(r"--max-time (\d+)(.*)", text)
            self.assertTrue(limits)
            for seconds, rest in limits:
                self.assertEqual((seconds, rest.split()[:4]), ("3600", ["--speed-limit", "1024", "--speed-time", "60"]), tool)

    def test_a_download_that_stands_still_is_not_an_unavailable_release(self):
        source = (ROOT / "tools/frp-project-update").read_text()
        body = source[source.index("frp_update_download() {"):].split("\n}\n", 1)[0] + "\n}\n"
        for code, expected in ((28, "too slow or stands still"), (22, "is unavailable for channel dev")):
            done = subprocess.run(["bash", "-c", "curl() { return %d; }\nFRP_RESOLVED_RELEASE_CHANNEL=dev FRP_RESOLVED_SOURCE_REF=x\n%s"
                                   "frp_update_download /dev/null https://files.example/a/b bundle" % (code, body)],
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 1)
            self.assertIn(expected, done.stderr)
            self.assertIn("No update changes were applied", done.stderr)

    def test_closed_grants_are_forgotten(self):
        store, now = self.root / "grants.json", int(time.time())
        records = {"old": {"status": "closed", "closed_at": now - 8 * 86400}, "open": {"status": grants.STATUS_ACTIVE}}
        records.update({"g%03d" % n: {"status": "closed", "closed_at": now - n} for n in range(300)})
        grants._write_store(store, {"grants": records})
        left = json.loads(store.read_text())["grants"]
        self.assertEqual(len(left), 1 + grants.KEEP_CLOSED_RECORDS)
        self.assertIn("open", left)
        self.assertIn("g000", left)
        self.assertNotIn("old", left)

    def test_an_ipv6_customer_proxy_carries_updates(self):
        base = {"management_only": True, "server_host": "relay.example", "server_port": 443,
                "server_ca": str(self.write("ca.crt", "x"))}
        for host, valid in (("2001:db8::1", True), ("proxy.example", True), ("proxy:80", False), ("a/b", False)):
            settings = dict(base, customer_proxy={"host": host, "port": 8080})
            if valid:
                transport.validate_config(settings)
            else:
                with self.assertRaises(transport.TransportError):
                    transport.validate_config(settings)


if __name__ == "__main__":
    unittest.main()
