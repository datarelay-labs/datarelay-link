#!/usr/bin/env python3
"""IA-30 / AUD-16: a failed dependent projection refresh must not commit a half-applied object change.

Service Object, Network Object and Managed Host address edits refresh the
published-service targets that depend on them. That refresh used to run inside
`except Exception: pass`, so a failure committed the new object value while the
publication kept the old target (object port 8443 vs publication target 443).
The edit must fail as a whole and leave object and publication consistent.
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_upgrade_reconcile as reconcile  # noqa: E402
import drlink_v24 as v24  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "distributed_atomicity_fixture",
    ROOT / "tests" / "test-v24-remote-service-distributed-atomicity.py",
)
fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fixture)


class ProjectionRefreshAtomicity(unittest.TestCase):
    # Reuse the real Server+Agent fixture without inheriting (and re-running) its tests.
    setUp = fixture.RemoteServiceDistributedAtomicity.setUp
    tearDown = fixture.RemoteServiceDistributedAtomicity.tearDown
    _server_pub = fixture.RemoteServiceDistributedAtomicity._server_pub
    _apply_pending = fixture.RemoteServiceDistributedAtomicity._apply_pending
    _publish_central_https = fixture.RemoteServiceDistributedAtomicity._publish_central_https

    def _object_port(self, name):
        return self.server.conn.execute(
            "SELECT port FROM service_objects WHERE name = ?", (name,)
        ).fetchone()["port"]

    def _object_values(self, name):
        return [
            r["normalized"]
            for r in self.server.conn.execute(
                "SELECT v.normalized FROM object_values v JOIN objects o ON o.id = v.object_id "
                "WHERE o.name = ? ORDER BY v.normalized",
                (name,),
            )
        ]

    def _fail(self, name):
        return mock.patch.object(
            reconcile, name, side_effect=RuntimeError("injected projection failure")
        )

    def test_service_object_update_rolls_back_when_publication_refresh_fails(self):
        self._publish_central_https()
        self.assertEqual(self._server_pub("central-https")["target_port"], 443)
        with self._fail("rematerialize_published_targets_for_service_object") as refresh:
            with self.assertRaises(Exception) as ctx:
                v24.set_service_object(self.server, "https", type="tcp", port=8443, oneshot=True)
        self.assertTrue(refresh.called)
        self.assertIn("injected projection failure", str(ctx.exception))
        # Object and publication stay consistent: nothing of the edit survived.
        self.assertEqual(self._object_port("https"), 443)
        self.assertEqual(self._server_pub("central-https")["target_port"], 443)

    def test_service_object_update_succeeds_and_refreshes_publication(self):
        self._publish_central_https()
        v24.set_service_object(self.server, "https", type="tcp", port=8443, oneshot=True)
        self.assertEqual(self._object_port("https"), 8443)
        self.assertEqual(self._server_pub("central-https")["target_port"], 8443)

    def test_network_object_value_change_rolls_back_when_refresh_fails(self):
        v24.set_network_object(self.server, "office", type="ip", value="198.51.100.9", oneshot=True)
        self.assertEqual(self._object_values("office"), ["198.51.100.9"])
        with self._fail("rematerialize_published_targets_for_destination_name") as refresh:
            with self.assertRaises(Exception) as ctx:
                self.server.replace_object_value("office", "198.51.100.77", confirm=True)
        self.assertTrue(refresh.called)
        self.assertIn("injected projection failure", str(ctx.exception))
        self.assertEqual(self._object_values("office"), ["198.51.100.9"])

    def test_managed_host_address_update_rolls_back_when_refresh_fails(self):
        obj = self.server.conn.execute(
            "SELECT id, name FROM objects WHERE type = 'managed_endpoint' LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(obj)
        before = [a["address"] for a in self.server.endpoint_addresses(obj["name"])]
        with self._fail("rematerialize_published_targets_for_managed_host") as refresh:
            with self.assertRaises(Exception) as ctx:
                self.server.set_endpoint_addresses(obj["name"], [{"address": "192.0.2.44"}])
        self.assertTrue(refresh.called)
        self.assertIn("injected projection failure", str(ctx.exception))
        self.assertEqual([a["address"] for a in self.server.endpoint_addresses(obj["name"])], before)


if __name__ == "__main__":
    unittest.main()
