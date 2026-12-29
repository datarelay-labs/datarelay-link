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
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
import frp_cli_catalog as cli_catalog  # noqa: E402
from frp_ctl_grammar import context_help  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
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
        self.assertEqual(
            text.count("Destination (this-host or registered Network Object / Managed Host)"), 1
        )
        self.assertNotIn("Service Object name", text)
        self.assertIn("Destination : this-host", text)
        self.assertIn("optional; select Edit to set", text)
        self.assertIn("Creating new Remote Service 'web-svc'", text)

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

    def test_agent_failure_does_not_commit_inline_service_object(self):
        with mock.patch.object(v24, "set_remote_service_agent", side_effect=ControlPlaneError("sync lock busy")) as apply:
            with self.assertRaises(ControlPlaneError):
                _run(self.plane, ["this-host", "6", "lock-inline", "1", "8080", "none", "y", "1"])
        self.assertIsNone(v24.get_service_object(self.plane, "lock-inline"))
        drafts = apply.call_args.kwargs["new_objects"]
        self.assertEqual([(d["kind"], d["name"], d["port"]) for d in drafts],
                         [("service-object", "lock-inline", 8080)])

    def test_interrupt_during_server_write_is_not_reported_as_no_changes(self):
        out = StringIO()
        with mock.patch.object(v24, "detect_server_reachable", return_value=True), \
             mock.patch.object(v24, "set_remote_service_agent", side_effect=KeyboardInterrupt), \
             mock.patch("drlink_v24_wizard.wizard_available", return_value=True), redirect_stdout(out):
            set_wizard_io(ScriptedIO(["this-host", "ssh", "none", "y", "1"]))
            try:
                rc = run_remote_service_wizard(self.plane, "web-svc")
            finally:
                set_wizard_io(None)
        self.assertEqual(rc, 1)
        text = out.getvalue()
        self.assertIn("may have changed", text)
        self.assertNotIn("No changes were applied", text)

    def test_destination_prompt_help_lists_existing_network_objects(self):
        out: list = []
        set_wizard_io(ScriptedIO(["?", "this-host", "0"], out=out))
        try:
            run_remote_service_wizard(self.plane, "web-svc")
        finally:
            set_wizard_io(None)
        text = "".join(out)
        self.assertIn("this-host", text)
        self.assertIn("registered Network Object / Managed Host name", text)

    def test_unregistered_literal_ip_is_rejected_before_review_with_server_fix(self):
        v24.set_network_object(
            self.plane, "lan-ssh-125", type="ip", value="192.168.219.125", oneshot=True
        )
        rc, text = _run(
            self.plane,
            ["192.168.219.125", "lan-ssh-125", "1", "y", "1"],
        )
        self.assertEqual(rc, 0, text)
        self.assertIn("not registered in the synchronized Server catalog", text)
        self.assertIn(
            "sudo drlink set network-object lan-192-168-219-125 type ip value 192.168.219.125",
            text,
        )
        self.assertIn("sudo drlink system synchronize", text)
        self.assertIn("Destination : lan-ssh-125", text)
        self.assertNotIn("Destination : 192.168.219.125", text)

    def test_existing_name_is_identified_as_edit_and_review_shows_before_after(self):
        v24.set_remote_service_agent(
            self.plane, "ssh", destination="this-host", service="ssh",
            enabled=True, root=self.plane.root, server_reachable=False,
        )
        rc, text = _run(self.plane, ["", "5", "", "y", "1"], name="ssh")
        self.assertEqual(rc, 0, text)
        self.assertIn("Editing existing Remote Service 'ssh'", text)
        self.assertIn("Before\n------", text)
        self.assertIn("After\n-----", text)

    def test_review_says_who_may_connect_after_a_new_destination(self):
        v24.set_network_object(self.plane, "lan-box", type="ip", value="192.168.219.125", oneshot=True)
        v24.set_remote_service_agent(self.plane, "ssh", destination="this-host", service="ssh",
                                     enabled=True, root=self.plane.root, server_reachable=False)
        with mock.patch.object(v24, "managed_host_address_notice", return_value="Connections go to 198.51.100.8"):
            _rc, text = _run(self.plane, ["lan-box", "5", "", "y", "3"], name="ssh")
        self.assertIn("leads to lan-box (ssh) from now on, instead of this-host (ssh)", text)
        self.assertIn("Who may connect follows the Remote Access Rules for the new destination", text)
        self.assertIn("Connections go to 198.51.100.8", text)
        _rc, text = _run(self.plane, ["", "5", "", "y", "3"], name="ssh")
        self.assertNotIn("Who may connect", text)

    def test_unregistered_destination_cancel_leaves_authoritative_state_unchanged(self):
        before_services = self.plane.conn.execute(
            "SELECT COUNT(*) FROM agent_remote_services"
        ).fetchone()[0]
        before_objects = sorted(self._service_names())
        rc, text = _run(self.plane, ["192.168.219.125", "0"], name="unsafe-target")
        self.assertEqual(rc, 0, text)
        self.assertIn("No changes were applied", text)
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0],
            before_services,
        )
        self.assertEqual(sorted(self._service_names()), before_objects)

    def test_destination_help_distinguishes_this_host_and_registered_objects(self):
        out: list = []
        set_wizard_io(ScriptedIO(["?", "this-host", "0"], out=out))
        try:
            run_remote_service_wizard(self.plane, "web-svc")
        finally:
            set_wizard_io(None)
        text = "".join(out)
        self.assertIn("Use this-host or a registered Network Object / Managed Host name", text)
        self.assertIn("Literal IP/FQDN values must first be registered on the Server", text)

    def test_public_help_states_create_edit_and_server_owned_destination_rules(self):
        text = cli_catalog.domain_help("remote-services", "agent")
        self.assertIn("A new Remote Service name creates one", text)
        self.assertIn("an existing name opens its edit Wizard", text)
        self.assertIn("Literal IP/FQDN values must first be registered", text)

    def test_invalid_public_hostname_is_rejected_before_review_and_apply(self):
        out: list = []
        set_wizard_io(ScriptedIO(
            ["this-host", "1", "y", "2", "", "1", "bad/name", "faß.de", "y", "1"],
            out=out,
        ))
        try:
            rc = run_remote_service_wizard(self.plane, "hostname-validation")
        finally:
            set_wizard_io(None)
        text = "".join(out)
        self.assertEqual(rc, 0, text)
        self.assertIn("DNS name", text)
        self.assertIn("Public Hostname: fass.de", text)
        self.assertNotIn("Public Hostname: bad/name", text)
        row = self.plane.conn.execute(
            "SELECT public_hostname FROM agent_remote_services WHERE name = ?",
            ("hostname-validation",),
        ).fetchone()
        self.assertEqual(row["public_hostname"], "fass.de")

    def test_unmodified_legacy_hostname_survives_remote_service_edit(self):
        v24.set_remote_service_agent(
            self.plane, "legacy-hostname", destination="this-host", service="ssh",
            enabled=True, root=self.plane.root, server_reachable=False,
        )
        self.plane.conn.execute(
            "UPDATE agent_remote_services SET public_hostname = 'localhost' WHERE name = ?",
            ("legacy-hostname",),
        )
        self.plane.conn.commit()
        rc, text = _run(self.plane, ["", "5", "", "y", "1"], name="legacy-hostname")
        self.assertEqual(rc, 0, text)
        self.assertIn("Public Hostname: localhost", text)
        row = self.plane.conn.execute(
            "SELECT public_hostname FROM agent_remote_services WHERE name = ?",
            ("legacy-hostname",),
        ).fetchone()
        self.assertEqual(row["public_hostname"], "localhost")

    def test_question_help_explains_name_based_create_and_edit(self):
        text = context_help(["set", "remote-service"], "client")
        self.assertIn("A new name creates a Remote Service", text)
        self.assertIn("an existing name edits it", text)
        self.assertNotIn("name-only form opens a reviewed edit wizard", text)


if __name__ == "__main__":
    unittest.main()
