#!/usr/bin/env python3
"""IA-13: the central (Server-side) Remote Service wizard completes without leaving it.

The Server operator reviewing a Managed Host Remote Service request can create the
missing TCP / Fixed TCP Service Object inline, exactly like the local wizard. The
draft Service Object is applied only together with the queued request; Cancel
leaves neither. UDP Service Objects are never offered.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
import drlink_v24_wizard  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_v24_wizard import (  # noqa: E402
    ScriptedIO,
    run_managed_remote_service_wizard,
    set_wizard_io,
)

MACHINE = "aabbccddeeff00112233445566778899"
HOST = "branch-gateway"


def _run(plane, answers, name="web-svc"):
    out: list = []
    set_wizard_io(ScriptedIO(list(answers), out=out))
    try:
        rc = run_managed_remote_service_wizard(plane, MACHINE, name)
    finally:
        set_wizard_io(None)
    return rc, "".join(out)


class ManagedRemoteServiceWizardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ia13-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE, label=HOST, hostname=HOST)
        # Only a UDP Service Object exists: no TCP / Fixed TCP choice is available.
        v24.set_service_object(self.plane, "dns-udp", type="udp", port=5353, oneshot=True)

    def _service_names(self):
        return sorted(r["name"] for r in self.plane.conn.execute("SELECT name FROM service_objects"))

    def _pending(self):
        return [
            (r["name"], json.loads(r["desired_json"]))
            for r in self.plane.conn.execute(
                "SELECT name, desired_json FROM managed_remote_service_requests WHERE status='PENDING'"
            )
        ]

    def test_missing_tcp_service_object_is_created_inline_and_queued(self):
        # Destination, + Create Service Object (after the 5 built-in TCP objects), name,
        # type tcp, port, Enabled, hostname, Review/Apply
        rc, text = _run(self.plane, ["this-host", "6", "wiki-http", "1", "8080", "y", "none", "1"])
        self.assertEqual(rc, 0, text)
        self.assertNotIn("No TCP Service Object", text)
        row = v24.get_service_object(self.plane, "wiki-http")
        self.assertEqual((row["type"], int(row["port"])), ("tcp", 8080))
        pending = self._pending()
        self.assertEqual([p[0] for p in pending], ["web-svc"])
        self.assertEqual(pending[0][1]["service"], "wiki-http")

    def test_no_tcp_service_object_at_all_still_offers_inline_create(self):
        self.plane.conn.execute("DELETE FROM service_objects WHERE type != 'udp'")
        self.plane.conn.commit()
        rc, text = _run(self.plane, ["this-host", "1", "only-http", "1", "8081", "y", "none", "1"])
        self.assertEqual(rc, 0, text)
        self.assertNotIn("No TCP Service Object", text)
        self.assertEqual([p[1]["service"] for p in self._pending()], ["only-http"])

    def test_service_choice_offers_inline_create_and_never_udp(self):
        _rc, text = _run(self.plane, ["this-host", "0"])
        self.assertIn("+ Create Service Object", text)
        choice_block = text.split("Service Object\n", 1)[-1]
        self.assertNotIn("dns-udp", choice_block)

    def test_inline_type_choice_excludes_udp(self):
        _rc, text = _run(self.plane, ["this-host", "6", "x-svc", "0"])
        type_block = text.split("Service Object name", 1)[-1]
        self.assertNotIn("udp", type_block.lower())

    def test_inline_create_refuses_existing_name(self):
        _rc, text = _run(self.plane, ["this-host", "6", "dns-udp", "0"])
        self.assertIn("already exists", text)
        self.assertEqual(self._service_names().count("dns-udp"), 1)

    def test_cancel_after_inline_create_leaves_no_object_and_no_request(self):
        before = self._service_names()
        # Review menu: 3 = Cancel
        _rc, _text = _run(self.plane, ["this-host", "6", "tmp-http", "1", "9090", "y", "none", "3"])
        self.assertEqual(self._service_names(), before)
        self.assertEqual(self._pending(), [])

    def test_failed_queue_does_not_leave_the_inline_service_object(self):
        before = self._service_names()
        with mock.patch.object(v24, "queue_managed_remote_service", side_effect=v24.ControlPlaneError("boom")):
            with self.assertRaises(v24.ControlPlaneError):
                _run(self.plane, ["this-host", "6", "tmp-http", "1", "9090", "y", "none", "1"])
        # Judge the committed state through a second connection, not the open one.
        other = ControlPlane(self.tmp)
        self.addCleanup(other.close)
        persisted = sorted(r["name"] for r in other.conn.execute("SELECT name FROM service_objects"))
        self.assertEqual(persisted, before)
        self.assertEqual(self._service_names(), before)

    def test_inline_create_and_request_are_one_revision(self):
        rev = self.plane.current_revision()
        rc, text = _run(self.plane, ["this-host", "6", "one-rev", "1", "8082", "y", "none", "1"])
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.plane.current_revision(), rev + 1)

    def test_fqdn_to_port_move_rechecks_reviewed_state_before_finish(self):
        import drlink_web_publication as publication
        import drlink_v24_cli as cli
        both = {"to": "port", "state": "BOTH", "hostname": "portal.example.test", "port": 62443,
                "id": "move-1", "name": "portal", "problem": ""}
        with mock.patch.object(publication, "move_state", side_effect=[None, both]), \
                mock.patch.object(publication, "start_move_to_port", return_value={"state": "OPENING"}), \
                mock.patch.object(publication, "finish_move", return_value={**both, "state": "DONE"}) as finish, \
                mock.patch.object(cli, "_sync_web", return_value=None):
            rc = drlink_v24_wizard._move_publication_to_port(self.plane, ScriptedIO(["Check status", "Finish: keep the Port and release the hostname"]),
                                           self.plane.require_client(MACHINE), "portal")
        self.assertEqual(rc, 0)
        self.assertEqual(finish.call_args.kwargs["reviewed"], both)

    def test_fqdn_to_port_move_can_cancel_and_keep_the_hostname(self):
        import drlink_web_publication as publication
        import drlink_v24_cli as cli
        opening = {"to": "port", "state": "OPENING", "hostname": "portal.example.test", "port": None,
                   "id": "move-1", "name": "portal", "problem": "Agent is opening it"}
        with mock.patch.object(publication, "move_state", return_value=opening), \
                mock.patch.object(publication, "cancel_move", return_value={**opening, "state": "CANCELLED"}) as cancel, \
                mock.patch.object(cli, "_sync_web", return_value=None):
            rc = drlink_v24_wizard._move_publication_to_port(self.plane, ScriptedIO(["Cancel move; keep hostname"]),
                                           self.plane.require_client(MACHINE), "portal")
        self.assertEqual(rc, 0)
        self.assertEqual(cancel.call_args.kwargs["reviewed"], opening)

    def test_invalid_managed_public_hostname_is_rejected_before_review(self):
        with mock.patch.object(v24, "managed_request_capabilities", return_value=["hostname_v1"]):
            rc, text = _run(
                self.plane,
                ["this-host", "1", "y", "bad/name", "faß.de", "1"],
                name="managed-hostname-validation",
            )
        self.assertEqual(rc, 0, text)
        self.assertIn("DNS name", text)
        self.assertIn("Hostname     : fass.de", text)
        self.assertNotIn("Hostname     : bad/name", text)
        pending = self._pending()
        self.assertEqual(pending[0][1]["public_hostname"], "fass.de")


if __name__ == "__main__":
    unittest.main()
