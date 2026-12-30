#!/usr/bin/env python3
"""HSI-5: explicit application metadata never changes transport or exposure."""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_control_plane import ControlPlane, ControlPlaneError
import drlink_v24 as v24
import drlink_v24_bundle as bundle
import drlink_v24_cli as cli


class ApplicationIntentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-hsi-intent-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "etc/drlink").mkdir(parents=True)
        (root / "etc/drlink/config.json").write_text('{"role":"server"}')
        env = mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT":str(root),
            "DRLINK_SKIP_ACTIVATION":"1", "DRLINK_CONFIRM":"yes"})
        env.start()
        self.addCleanup(env.stop)
        self.plane = ControlPlane(str(root))
        self.addCleanup(self.plane.close)

    def set_object(self, name, **kw):
        return v24.set_service_object(self.plane, name, oneshot=True, **kw)

    def get_object(self, name):
        return dict(v24.get_service_object(self.plane, name))

    def test_fresh_seed_provenance_and_no_port_inference(self):
        self.assertEqual(self.get_object("http")["application"], "http")
        self.assertEqual(self.get_object("https")["application"], "https")
        self.set_object("custom443", type="tcp", port=443)
        self.assertIsNone(self.get_object("custom443")["application"])
        self.set_object("custom80", type="tcp", port=80, application="tcp")
        self.assertEqual(self.get_object("custom80")["application"], "tcp")

    def test_short_web_object_cli_defaults_only_on_creation(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(self.plane,["service-object","portal","application","http"]),0)
            self.assertEqual(cli.handle_set(self.plane,["service-object","api","application","https","port","8443"]),0)
            self.assertEqual(cli.handle_set(self.plane,["service-object","api","application","http"]),0)
        self.assertEqual((self.get_object("portal")["type"],self.get_object("portal")["port"]),("tcp",80))
        self.assertEqual((self.get_object("api")["application"],self.get_object("api")["port"]),("http",8443))
        with self.assertRaises(ControlPlaneError):
            cli.handle_set(self.plane,["service-object","custom","application","tcp"])
        with self.assertRaises(ControlPlaneError):
            cli.handle_set(self.plane,["service-object","unknown","port","443"])

    def test_explicit_application_edit_and_omission(self):
        self.set_object("portal", type="tcp", port=8080, application="http")
        before = self.get_object("portal")
        self.set_object("portal", port=8443)
        self.assertEqual(self.get_object("portal")["application"], "http")
        self.set_object("portal", application="https")
        row = self.get_object("portal")
        self.assertEqual((row["id"], row["type"], row["port"], row["application"]),
                         (before["id"], "tcp", 8443, "https"))
        revision = self.plane.current_revision()
        self.set_object("portal", application="https")
        self.assertEqual(self.plane.current_revision(), revision)

    def test_invalid_combinations_reject_without_mutation(self):
        revision = self.plane.current_revision()
        for typ, app in (("udp", "http"), ("fixed-tcp", "https"), ("tcp","smtp")):
            with self.assertRaises(ControlPlaneError):
                self.set_object("invalid", type=typ, port=443, application=app)
        self.assertIsNone(v24.get_service_object(self.plane, "invalid"))
        self.assertEqual(self.plane.current_revision(), revision)

    def test_migration_never_infers_legacy_names_or_ports(self):
        import sqlite3
        conn = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(conn.close)
        # Recreate the previous schema without relying on SQLite DROP COLUMN.
        conn.execute("CREATE TABLE service_objects(id TEXT PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, type TEXT NOT NULL, port INTEGER NOT NULL, description TEXT DEFAULT '', row_version INTEGER DEFAULT 1, created_revision INTEGER, updated_revision INTEGER, created_at TEXT, updated_at TEXT)")
        conn.execute("INSERT INTO service_objects(id,name,type,port) VALUES('h','http','tcp',80),('s','https','tcp',443)")
        import drlink_control_db as cdb
        conn.row_factory = __import__("sqlite3").Row
        cdb.initialize(conn)
        self.assertEqual([tuple(r) for r in conn.execute("SELECT application FROM service_objects ORDER BY name")], [(None,), (None,)])

    def test_public_cli_and_authenticated_catalog_projection(self):
        import drlink_mgmt_sync as mgmt
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(cli.handle_set(self.plane,
                ["service-object","api","type","tcp","port","8443","application","https"]),0)
            self.assertEqual(cli.handle_show(self.plane,["service-object","api"]),0)
        self.assertIn("Application : https",output.getvalue())
        payload = mgmt.build_catalog_payload(self.plane)
        api = next(row for row in payload["serviceObjects"] if row["name"] == "api")
        self.assertEqual(api["application"],"https")
        other = ControlPlane(str(Path(self.plane.root)/"agent-fixture"))
        self.addCleanup(other.close)
        mgmt.apply_catalog_to_agent(other,payload)
        import json
        row = other.conn.execute("SELECT payload FROM agent_object_catalog WHERE kind='service-object' AND name='api'").fetchone()
        self.assertEqual(json.loads(row[0])["application"],"https")

    def test_bundle_roundtrip_and_omission(self):
        text = """configurationBundle:
  context: server
  serviceObjects:
  - {name: web8080, type: tcp, port: 8080, application: http}
"""
        plan = bundle.prepare_v24_plan(self.plane, text, role="server")
        self.assertEqual(bundle.apply_v24_plan(self.plane, plan)["status"], "APPLIED")
        self.assertEqual(self.get_object("web8080")["application"], "http")
        self.assertTrue(bundle.prepare_v24_plan(self.plane, text, role="server").no_change)
        omit = text.replace(", application: http", "")
        self.assertTrue(bundle.prepare_v24_plan(self.plane, omit, role="server").no_change)
        self.assertIn("application: http", bundle.export_configuration_v24(self.plane))


if __name__ == "__main__":
    unittest.main()
