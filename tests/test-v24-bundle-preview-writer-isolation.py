#!/usr/bin/env python3
"""Planning a Bundle must not contend for the authoritative DB writer slot."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from drlink_control_plane import ControlPlane
from drlink_v24_bundle import prepare_v24_plan, apply_v24_plan, format_v24_plan, _security_impact_for_plan
import drlink_v24 as v24

BUNDLE = '''configurationBundle:
  context: server
  networkObjects:
    - name: preview-source
      type: ip
      value: 192.0.2.7
'''


class BundlePreviewWriterIsolation(unittest.TestCase):
    def test_agent_remote_service_retarget_requires_review(self):
        from types import SimpleNamespace
        plane = SimpleNamespace(conn=__import__('unittest').mock.MagicMock())
        plane.conn.execute.return_value.fetchone.return_value = {"destination": "old-host", "service_object": "old-port"}
        changes = [{"kind": "remote-service", "op": "SET", "name": "web", "item": {"destination": "new-host", "service": "new-port"}}]
        impact, structured = _security_impact_for_plan(plane, "agent", {}, changes)
        self.assertIn("old-host", impact[0])
        self.assertIn("new-host", impact[0])
        self.assertTrue(structured[0]["requires_confirmation"])

    def test_server_service_port_change_names_affected_remote_services(self):
        from unittest import mock
        plane = __import__('unittest').mock.MagicMock()
        with mock.patch("drlink_v24_bundle.v24.service_object_references", return_value=[{"kind": "remote-service", "name": "public-web"}]), \
             mock.patch("drlink_v24_bundle.v24.get_service_object", return_value={"port": 80}), \
             mock.patch("drlink_v24_bundle.v24.referenced_selector_mutation_security_impact", return_value=None):
            impact, structured = _security_impact_for_plan(
                plane, "server", {}, [{"kind": "service-object", "op": "UPDATE", "name": "http", "item": {"port": 8080}}])
        self.assertIn("public-web", impact[0])
        self.assertIn("80", impact[0])
        self.assertIn("8080", impact[0])
        self.assertTrue(structured[0]["requires_confirmation"])

    def test_review_shows_selector_values_before_and_after(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {
                'FRP_DEPLOY_TEST_ROOT': root, 'DRLINK_SKIP_ACTIVATION': '1'}):
            plane = ControlPlane(root)
            try:
                v24.set_network_object(plane, 'preview-source', type='ip', value='192.0.2.7', oneshot=True)
                bundle = BUNDLE.replace('192.0.2.7', '192.0.2.8')
                text = format_v24_plan(prepare_v24_plan(plane, bundle))
                self.assertIn('Before:', text)
                self.assertIn('192.0.2.7', text)
                self.assertIn('After:', text)
                self.assertIn('192.0.2.8', text)
            finally:
                plane.close()

    def test_plan_during_another_writer_then_apply(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {
                'FRP_DEPLOY_TEST_ROOT': root, 'DRLINK_SKIP_ACTIVATION': '1'}):
            plane = ControlPlane(root)
            writer = ControlPlane(root)
            try:
                revision = plane.current_revision()
                plane.conn.execute('PRAGMA busy_timeout=50')
                writer.conn.execute('BEGIN IMMEDIATE')
                try:
                    plan = prepare_v24_plan(plane, BUNDLE)
                    self.assertFalse(plan.no_change)
                    self.assertIsNone(plane.get_object('preview-source'))
                    self.assertEqual(plane.current_revision(), revision)
                    self.assertFalse(plane.conn.in_transaction)
                finally:
                    writer.conn.rollback()
                self.assertEqual(apply_v24_plan(plane, plan)['status'], 'APPLIED')
                self.assertIsNotNone(plane.get_object('preview-source'))
            finally:
                writer.close()
                plane.close()


if __name__ == '__main__':
    unittest.main()
