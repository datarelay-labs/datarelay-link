#!/usr/bin/env python3
"""HSI-1/2: per-service FQDN identity is validated and lifecycle-safe."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError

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


if __name__ == "__main__":
    unittest.main()
