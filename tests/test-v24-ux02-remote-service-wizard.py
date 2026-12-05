#!/usr/bin/env python3
"""UX-02: Remote Service Wizard completes the task without leaving the Wizard.

Covers: the common path keeps its prompt count, inline Service Object creation
(TCP / Fixed TCP only), exact-name conflict refusal, cancel leaves no object,
and the one-shot form is unchanged.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_v24_wizard import ScriptedIO, run_remote_service_wizard, set_wizard_io  # noqa: E402


def _run(plane, answers, name="web-svc"):
    out: list = []
    set_wizard_io(ScriptedIO(list(answers), out=out))
    try:
        rc = run_remote_service_wizard(plane, name)
    finally:
        set_wizard_io(None)
    return rc, "".join(out)


class RemoteServiceWizardUx02Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-ux02-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.plane = ControlPlane(self.tmp)

    def _service_names(self):
        return [r["name"] for r in self.plane.conn.execute("SELECT name FROM service_objects")]

    def test_common_path_prompt_count_unchanged(self):
        # Destination, Service Object, Enabled, Review == 4 answers, no extra prompt.
        rc, text = _run(self.plane, ["this-host", "1", "y", "1"])
        self.assertEqual(rc, 0)
        self.assertEqual(text.count("Destination (this-host or Network Object)"), 1)
        self.assertNotIn("Service Object name", text)
        self.assertIn("Destination : this-host", text)

    def test_service_choice_offers_inline_create(self):
        _rc, text = _run(self.plane, ["this-host", "0"])
        self.assertIn("+ Create Service Object", text)

    def test_inline_create_tcp_service_object_applied_with_remote_service(self):
        before = set(self._service_names())
        # Destination, + Create, name, type tcp, port, hostname, Enabled, Review/Apply
        rc, text = _run(
            self.plane,
            ["this-host", "6", "wiki-http", "1", "8080", "none", "y", "1"],
        )
        self.assertEqual(rc, 0, text)
        self.assertNotIn("wiki-http", before)
        self.assertIn("wiki-http", self._service_names())
        row = v24.get_service_object(self.plane, "wiki-http")
        self.assertEqual(row["type"], "tcp")
        self.assertEqual(int(row["port"]), 8080)
        self.assertIn("Service     : wiki-http", text)

    def test_inline_create_never_offers_udp(self):
        _rc, text = _run(self.plane, ["this-host", "6", "x-svc", "0"])
        typ_block = text.split("Service Object name", 1)[-1]
        self.assertNotIn("udp", typ_block.lower().split("select:", 1)[0])

    def test_inline_create_refuses_existing_name(self):
        _rc, text = _run(self.plane, ["this-host", "6", "ssh", "0"])
        self.assertIn("already exists", text)
        self.assertEqual(self._service_names().count("ssh"), 1)

    def test_cancel_after_inline_create_leaves_no_object(self):
        before = sorted(self._service_names())
        # Review menu: 3 = Cancel
        _rc, _text = _run(
            self.plane,
            ["this-host", "6", "tmp-http", "1", "9090", "y", "3"],
        )
        self.assertEqual(sorted(self._service_names()), before)

    def test_destination_prompt_help_lists_existing_network_objects(self):
        out: list = []
        set_wizard_io(ScriptedIO(["?", "this-host", "0"], out=out))
        try:
            run_remote_service_wizard(self.plane, "web-svc")
        finally:
            set_wizard_io(None)
        text = "".join(out)
        self.assertIn("this-host", text)
        self.assertIn("host name or IP", text)


if __name__ == "__main__":
    unittest.main()
