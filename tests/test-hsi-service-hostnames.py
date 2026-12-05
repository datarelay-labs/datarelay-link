#!/usr/bin/env python3
"""HSI-1/2: per-service FQDN identity is validated and lifecycle-safe."""
from __future__ import annotations

import os
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError
from drlink_v24_bundle import (
    BundleError, _validate_remote_service_item, parse_v24_bundle, prepare_v24_plan,
)
import drlink_v24_cli as cli
import drlink_v24 as v24
from unittest import mock

OWNER_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OWNER_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


class HsiServiceHostnames(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-hsi-hostname-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        self.plane.upsert_client(OWNER_A, label="one", hostname="one")
        self.plane.upsert_client(OWNER_B, label="two", hostname="two")

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(key, None)

    def _service(self, owner, name, **kwargs):
        return self.plane.set_published_service(
            owner, name, service_type="https", target_mode="self", target_port=8443, **kwargs
        )

    def test_hostname_is_idna_normalized_and_keeps_port_mode(self):
        self._service(OWNER_A, "portal", public_hostname="BÜCHER.Example.")
        row = self.plane.conn.execute(
            "SELECT public_hostname, public_port, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertEqual(row["public_hostname"], "xn--bcher-kva.example")
        self.assertEqual(row["public_port"], 6000)
        shown = self.plane.format_published_service(OWNER_A, "portal")
        self.assertIn("Public Hostname  : xn--bcher-kva.example", shown)
        self.assertIn("Public Port      : 6000", shown)

    def test_hostname_is_globally_unique_and_collision_is_atomic(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        before = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        with self.assertRaisesRegex(ControlPlaneError, "already assigned"):
            self._service(OWNER_B, "portal", public_hostname="PORTAL.EXAMPLE.COM.")
        after = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchall()
        self.assertEqual(len(after), 1)
        self.assertEqual((after[0]["id"], after[0]["row_version"]), (before["id"], before["row_version"]))

    def test_invalid_hostnames_are_rejected_without_mutation(self):
        for value in ("*.example.com", "example.com:443", "127.0.0.1", "a..example.com", "-bad.example.com"):
            with self.subTest(value=value):
                with self.assertRaises(ControlPlaneError):
                    self._service(OWNER_A, "portal", public_hostname=value)
                self.assertIsNone(self.plane.conn.execute(
                    "SELECT 1 FROM published_services WHERE name='portal'"
                ).fetchone())

    def test_hostname_update_and_clear_are_audited_lifecycle_mutations(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        first = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        self._service(OWNER_A, "portal", public_hostname="new.example.com")
        changed = self.plane.conn.execute(
            "SELECT id, row_version, public_hostname FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertEqual(changed["id"], first["id"])
        self.assertEqual(changed["row_version"], first["row_version"] + 1)
        self.assertEqual(changed["public_hostname"], "new.example.com")
        self._service(OWNER_A, "portal", public_hostname="")
        cleared = self.plane.conn.execute(
            "SELECT public_hostname, public_port FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertIsNone(cleared["public_hostname"])
        self.assertEqual(cleared["public_port"], 6000)

    def test_agent_bundle_hostname_is_normalized_and_validated(self):
        document = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: PORTAL.Example.com.
"""
        parsed = parse_v24_bundle(document)
        remote_service = _validate_remote_service_item(parsed["body"]["remoteServices"][0])
        self.assertEqual(
            remote_service["publicHostname"],
            "portal.example.com",
        )
        invalid = document.replace("PORTAL.Example.com.", '"*.example.com"')
        invalid_item = parse_v24_bundle(invalid)["body"]["remoteServices"][0]
        with self.assertRaisesRegex(BundleError, "public hostname"):
            _validate_remote_service_item(invalid_item)

    def test_agent_one_shot_command_forwards_hostname(self):
        view = {
            "name": "portal", "destination": "this-host", "service": "https",
            "public_hostname": "portal.example.com", "status": "DEGRADED",
            "endpoint": "Pending allocation", "reason": "", "connection": None,
        }
        with mock.patch.object(cli, "_require_agent"), \
             mock.patch.object(v24, "detect_server_reachable", return_value=False), \
             mock.patch.object(v24, "set_remote_service_agent", return_value={"view": view}) as setter:
            code = cli.handle_set(self.plane, [
                "remote-service", "portal", "destination", "this-host", "service", "https",
                "hostname", "portal.example.com", "enabled",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(setter.call_args.kwargs["public_hostname"], "portal.example.com")
        with mock.patch.object(cli, "_require_agent"), \
             mock.patch.object(v24, "detect_server_reachable", return_value=False), \
             mock.patch.object(v24, "set_remote_service_agent", return_value={"view": view}) as setter:
            cli.handle_set(self.plane, [
                "remote-service", "portal", "destination", "this-host", "service", "https",
                "hostname", "none", "enabled",
            ])
        self.assertEqual(setter.call_args.kwargs["public_hostname"], "")

    def test_managed_host_one_shot_command_queues_hostname_and_clear(self):
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(v24, "queue_managed_remote_service", return_value={"id": "rsreq_test"}) as queue:
            self.assertEqual(cli.handle_set(self.plane, [
                "managed-host", OWNER_A, "remote-service", "portal", "destination", "this-host",
                "service", "https", "enabled", "hostname", "portal.example.com",
            ]), 0)
        self.assertEqual(queue.call_args.kwargs["public_hostname"], "portal.example.com")
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(v24, "queue_managed_remote_service", return_value={"id": "rsreq_test"}) as queue:
            self.assertEqual(cli.handle_set(self.plane, [
                "managed-host", OWNER_A, "remote-service", "portal", "hostname", "none",
            ]), 0)
        self.assertEqual(queue.call_args.kwargs["public_hostname"], "")

    def test_agent_show_surfaces_hostname_in_list_and_detail(self):
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "public_hostname,pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES('portal','this-host','https',1,'DEGRADED','portal.example.com',NULL,"
            "'portal.example.com',1,0,'normal','','now')"
        )
        self.plane.commit_if_autonomous()
        output = io.StringIO()
        with mock.patch.object(cli, "_require_agent"), contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["remote-services"]), 0)
        self.assertIn("portal.example.com", output.getvalue())
        output = io.StringIO()
        with mock.patch.object(cli, "_require_agent"), contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["remote-service", "portal"]), 0)
        self.assertIn("Hostname: portal.example.com", output.getvalue())

    def test_server_managed_host_inventory_surfaces_public_hostname(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        output = io.StringIO()
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(cli, "_public_endpoint_host", return_value="public.example.com"), \
             contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["managed-host", OWNER_A, "remote-services"]), 0)
        self.assertIn("HOSTNAME", output.getvalue())
        self.assertIn("portal.example.com", output.getvalue())

    def test_bundle_diff_does_not_ignore_hostname_change(self):
        self.plane.conn.execute(
            "INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
            ("service-object", "https", '{"name":"https","type":"tcp","port":443}', "now"),
        )
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "public_hostname,pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES('portal','this-host','https',1,'DEGRADED','old.example.com',6000,"
            "'old.example.com',0,0,'normal','','now')"
        )
        self.plane.commit_if_autonomous()
        bundle = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: new.example.com
"""
        plan = prepare_v24_plan(self.plane, bundle, role="agent")
        self.assertEqual([change["op"] for change in plan.changes], ["SET"])
        self.assertFalse(plan.no_change)
        omitted = bundle.replace("      publicHostname: new.example.com\n", "")
        preserved = prepare_v24_plan(self.plane, omitted, role="agent")
        self.assertEqual([change["op"] for change in preserved.changes], ["NO_CHANGE"])


if __name__ == "__main__":
    unittest.main()
