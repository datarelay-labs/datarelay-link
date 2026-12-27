#!/usr/bin/env python3
"""What an Agent or a Server is meant to do survives updates, repairs and a full disk, and trouble is shown."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_v24 as v24  # noqa: E402
import frp_doctor  # noqa: E402
import frp_server_config  # noqa: E402
import frp_support_bundle  # noqa: E402
import frp_zero_touch  # noqa: E402


class PausedAgent(unittest.TestCase):
    """A pause closes published services. Only the operator opens them again."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def shell(self, intent, script):
        prelude = """
. lib/frp-client-common.sh
frp_client_ai_agent_systemd_skipped() { return 1; }
frp_retire_legacy_client_unit() { :; }
frp_client_systemctl() { echo "systemctl $*"; }
frp_regenerate_toml_from_state() { echo regenerated; }
frp_client_wait_proxies() { echo waited; }
frp_client_set_lifecycle_intent %s
""" % intent
        return subprocess.run(["bash", "-c", prelude + script], cwd=ROOT, text=True, capture_output=True, timeout=60,
                              env={**os.environ, "FRP_CLIENT_TEST_ROOT": self.root, "FRP_TEST_UNAME_S": "Linux"})

    def test_an_update_keeps_it_closed(self):
        done = self.shell("paused", "frp_client_activate_linux_runtime_units 1")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("systemctl restart drlink-lifecycle", done.stdout)
        self.assertNotIn("drlink-client", done.stdout)
        self.assertIn("system resume", done.stdout)
        self.assertIn("systemctl restart drlink-client", self.shell("running", "frp_client_activate_linux_runtime_units 1").stdout)

    def test_a_restart_points_to_resume(self):
        done = self.shell("paused", "frp_client_restart_runtime_cmd")
        self.assertEqual(done.returncode, 1)
        self.assertIn("system resume", done.stderr)
        self.assertEqual(self.shell("running", "frp_client_restart_runtime_cmd").returncode, 0)

    def test_a_new_proxy_waits_for_resume(self):
        script = "python3() { :; }; frp_client_is_paused() { return %d; }; frp_client_proxy_activate py dir state token"
        done = self.shell("paused", script % 0)
        self.assertEqual((done.returncode, done.stdout), (0, "regenerated\n"), done.stderr)
        self.assertIn("waited", self.shell("running", script % 1).stdout)


class Reinstallation(unittest.TestCase):
    def test_the_local_approval_is_carried_over(self):
        record = {"machine_id": "a" * 32, "generation": "g", "profile": None}
        candidate = frp_server_config.preserve_reinstall_web_config({"server_execution_identity": record}, {"role": "server"})
        self.assertEqual(candidate["server_execution_identity"], record)
        self.assertNotIn("server_execution_identity", frp_server_config.preserve_reinstall_web_config({}, {"role": "server"}))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drlink/config.json"
            path.parent.mkdir()
            path.write_text(json.dumps({"role": "server", "server_execution_identity": record}))
            frp_server_config.atomic_write_config(path, candidate, review_only=True)
            with self.assertRaises(frp_server_config.ConfigError):
                frp_server_config.atomic_write_config(path, {"role": "server"}, review_only=True)


class Diagnostics(unittest.TestCase):
    def check(self, units, *, files=()):
        found = {}
        facts = {"systemd_usable": True, "units": units}
        with mock.patch.object(frp_doctor, "check_unit", side_effect=lambda r, f, unit, check, label: found.__setitem__(check, unit)):
            frp_doctor.check_agent_side_services(None, SimpleNamespace(is_file=lambda p: p in files), facts, "running")
        return found

    def test_the_service_that_runs_ai_commands_is_checked(self):
        unit = "/etc/systemd/system/drlink-ai-agent.service"
        self.assertEqual(self.check({}, files=(unit,)), {"ai_agent_service": "drlink-ai-agent"})
        self.assertEqual(self.check({"drlink-web-client": {"active": "failed", "enabled": "enabled"}}),
                         {"web_client_service": "drlink-web-client"})
        self.assertEqual(self.check({"drlink-web-client": {"active": "inactive", "enabled": "disabled"}}), {})

    def test_the_support_bundle_collects_every_installed_service(self):
        shipped = {p.stem for d in ("client", "server") for p in (ROOT / d).glob("*.service")}
        self.assertEqual(shipped - set(frp_support_bundle.PRODUCT_UNITS) - set(frp_support_bundle.TEMPLATE_UNITS), set())
        labels = {p.stem for p in (ROOT / "client").glob("com.datarelay.drlink.*.plist")}
        self.assertTrue(labels)
        self.assertEqual(labels - set(frp_support_bundle.MACOS_LABELS), set())

    def bundle(self, root):
        builder = frp_support_bundle.BundleBuilder.__new__(frp_support_bundle.BundleBuilder)
        builder.skipped, builder.sections, builder.redactions, written = [], [], [], {}
        builder.path = lambda p: Path(root) / p.lstrip("/")
        builder.stage_write = written.__setitem__
        return builder, written

    def test_the_support_bundle_collects_the_connection_of_every_managed_host(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root, "etc/systemd/system")
            units.mkdir(parents=True)
            (units / "drlink-web-lane@.service").touch()
            names = ["drlink-web-lane@%02d" % n for n in range(25)]

            def run(args, timeout=0):
                if args[1] == "list-units":
                    return 0, "".join("%s.service loaded active running x\n" % n for n in names), ""
                return 0, "ActiveState=failed\n" if args[0] == "systemctl" else "tunnel refused\n", ""
            builder, written = self.bundle(root)
            with mock.patch.object(frp_support_bundle, "run_cmd", run), mock.patch.dict(os.environ, {"FRP_SKIP_SYSTEMD": ""}), \
                    mock.patch.object(frp_support_bundle.shutil, "which", lambda name: "/bin/" + name):
                builder._write_service_status()
                builder._write_logs()
        self.assertIn("systemctl status drlink-web-lane@00", written["service-status.txt"])
        self.assertIn("journalctl -u drlink-web-lane@19 ", written["logs/journal.txt"])
        self.assertNotIn("drlink-web-lane@20", written["service-status.txt"])
        self.assertIn("20 of 25", builder.skipped[0])

    def test_the_support_bundle_replaces_no_file_and_names_a_path_it_cannot_use(self):
        with tempfile.TemporaryDirectory() as root:
            existing = Path(root, "config.tgz")
            existing.write_text("mine")
            for path, reason in ((existing, "exists already"), (Path(root, "x" * 300), "too long")):
                done = subprocess.run([sys.executable, "-B", str(ROOT / "tools/frp-support-bundle"), "--output", str(path)],
                                      env=dict(os.environ, FRP_DEPLOY_TEST_ROOT=root), capture_output=True, text=True, timeout=60)
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn(reason, done.stderr)
                self.assertNotIn("Traceback", done.stderr)
            self.assertEqual(existing.read_text(), "mine")

    def test_ctrl_c_during_a_support_bundle_is_no_internal_error(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": root}), \
                mock.patch.object(frp_support_bundle, "create_support_bundle", side_effect=KeyboardInterrupt), \
                mock.patch("sys.stderr") as err:
            self.assertEqual(frp_support_bundle.main([]), 130)
        self.assertIn("Interrupted", str(err.mock_calls))


class WindowsSetup(unittest.TestCase):
    def test_a_failed_setup_leaves_the_window_and_its_reason(self):
        text = Path(frp_zero_touch.__file__).read_text(encoding="utf-8")
        self.assertNotIn("{ exit $rc }", text)
        self.assertIn("if ($rc -ne 0) { throw ", text)

    def test_accounts_are_named_by_identifier(self):
        for path in (ROOT / "windows").rglob("*.ps1"):
            self.assertNotRegex(path.read_text(encoding="utf-8-sig"), r"BUILTIN\\|NT AUTHORITY\\", path.name)


class OtherHostBehindTheSameRouter(unittest.TestCase):
    def target(self, other, own):
        hosts = {"b": {"id": "b", "name": "HOST-B", "addresses": [other]}, "a": {"id": "a", "name": "HOST-A", "addresses": [own]}}
        with mock.patch.object(v24, "load_agent_identity", return_value={"machine_id": "a"}), \
                mock.patch.object(v24, "_managed_host_inventory_by_client_id", side_effect=lambda _db, cid: hosts.get(cid)):
            return v24._runtime_target_for_managed_host(hosts["b"], v24._shares_address_with(None, hosts["b"], "/x"))

    def test_its_address_is_that_of_the_router(self):
        target, reason = self.target("198.51.100.7", "198.51.100.7")
        self.assertIsNone(target)
        self.assertIn("Use a Network Object", reason)
        self.assertEqual(self.target("198.51.100.8", "198.51.100.7"), ("198.51.100.8", None))

    def test_no_connection_is_made_to_a_destination_that_is_not_the_host_that_is_meant(self):
        import drlink_v24_runtime as runtime
        from drlink_control_plane import ControlPlane

        with tempfile.TemporaryDirectory() as root:
            state = Path(root, "etc/frp/client-state.json")
            state.parent.mkdir(parents=True)
            state.write_text(json.dumps({"machine_id": "a", "hostname": "me", "label": "me", "services": {}}))
            plane = ControlPlane(root)
            self.addCleanup(plane.close)
            v24.ensure_v2_schema(plane.conn)

            def catalog(kind, name, payload):
                plane.conn.execute("INSERT OR REPLACE INTO agent_object_catalog VALUES(?,?,?,'2026-01-01T00:00:00Z')",
                                   (kind, name, json.dumps(payload)))
            catalog("service-object", "ssh", {"name": "ssh", "type": "tcp", "port": 22})
            catalog("managed-host", "me", {"id": "a", "name": "me", "addresses": ["198.51.100.7"], "values": ["198.51.100.7"]})
            plane.conn.execute("INSERT INTO agent_remote_services(name,destination,destination_client_id,service_object,enabled,status,"
                               "endpoint_port,pending_allocation,reason,updated_at) "
                               "VALUES('svc','hostb','b','ssh',1,'DEGRADED',6001,0,'any text','2026-01-01T00:00:00Z')")

            def targets(**host):
                address = host.pop("address", "203.0.113.9")
                values = [address] if address else []
                catalog("managed-host", "hostb", {"id": "b", "name": "hostb", "hostname": "", "addresses": values, "values": values, **host})
                catalog("network-object", "hostb", {"type": "managed_endpoint", "values": values})
                found = runtime.build_desired_runtime_services(plane, runtime.load_client_state(root), root=root)
                return [s["local_ip"] for s in found.values()]
            self.assertEqual(targets(), ["203.0.113.9"])
            for case in ({"address": "198.51.100.7"}, {"trust_status": "revoked"}, {"status": "retired"}, {"address": None}):
                with self.subTest(case=case):
                    self.assertEqual(targets(**case), [])
            plane.conn.execute("UPDATE agent_remote_services SET destination='lan', destination_client_id=NULL")
            catalog("network-object", "lan", {"type": "network", "values": ["10.0.0.0/24"]})
            self.assertEqual(targets(), [])
            catalog("network-object", "lan", {"type": "host", "values": ["10.0.0.5"]})
            self.assertEqual(targets(), ["10.0.0.5"])

    def test_the_address_in_use_is_named(self):
        hosts = {"b": {"id": "b", "name": "HOST-B", "addresses": ["198.51.100.8"]},
                 "a": {"id": "a", "name": "HOST-A", "addresses": ["198.51.100.7"]}}
        with mock.patch.object(v24, "load_agent_identity", return_value={"machine_id": "a"}), \
                mock.patch.object(v24, "_managed_host_client_id_from_name",
                                  side_effect=lambda _db, name: {"HOST-B": "b", "HOST-A": "a"}.get(name)), \
                mock.patch.object(v24, "_managed_host_inventory_by_client_id", side_effect=lambda _db, cid: hosts.get(cid)):
            self.assertIn("go to 198.51.100.8, the address the Server sees Managed Host 'HOST-B' at",
                          v24.managed_host_address_notice(None, "HOST-B", "/x"))
            for other in ("HOST-A", "this-host", "lan-object", None):
                self.assertEqual(v24.managed_host_address_notice(None, other, "/x"), "")


if __name__ == "__main__":
    unittest.main()
