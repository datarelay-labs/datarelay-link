#!/usr/bin/env python3
"""F-02: wizards never offer a Service Object/Group the product will reject at Apply.

Remote Access, Internet Access and Remote Service accept TCP and Fixed TCP only. A UDP
Service Object, or a Service Group with any UDP member, is not offered; inline creation
inside those flows offers TCP / Fixed TCP only. The Agent Remote Service wizard judges
the effective type (a synchronized Server definition wins over a local one). The generic
Service Group wizard still manages UDP objects.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_v24_wizard import (  # noqa: E402
    ScriptedIO,
    WizardCancelled,
    WizardSession,
    _select_service,
    run_remote_service_wizard,
    run_service_group_wizard,
    set_wizard_io,
)


class SupportedServiceChoiceTests(unittest.TestCase):
    ROLE = "server"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-f02-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"%s"}\n' % self.ROLE, encoding="utf-8")
        self.plane = ControlPlane(self.tmp)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_service_object(self.plane, "dns-udp", type="udp", port=5353, oneshot=True)
        v24.set_service_object(self.plane, "db-fixed", type="fixed-tcp", port=1521, oneshot=True)
        v24.set_service_group(self.plane, "mixed-grp", members=["dns-udp", "ssh"], oneshot=True)
        v24.set_service_group(self.plane, "udp-only-grp", members=["dns-udp"], oneshot=True)
        v24.set_service_group(self.plane, "tcp-grp", members=["ssh", "db-fixed"], oneshot=True)


class AccessRuleServiceChoices(SupportedServiceChoiceTests):
    def _menu_text(self, answers=("0",)):
        out: list = []
        io = ScriptedIO(list(answers), out=out)
        session = WizardSession("remote-access", "r1", "create", before={})
        try:
            _select_service(io, self.plane, session)
        except WizardCancelled:
            pass
        return "".join(out)

    def test_udp_service_object_is_not_offered(self):
        text = self._menu_text()
        self.assertNotIn("dns-udp", text)
        self.assertIn("db-fixed", text)
        self.assertIn("ssh", text)

    def test_service_group_with_any_udp_member_is_not_offered(self):
        text = self._menu_text()
        self.assertNotIn("mixed-grp", text)
        self.assertNotIn("udp-only-grp", text)
        self.assertIn("tcp-grp", text)

    def test_inline_service_object_type_choice_is_tcp_or_fixed_tcp(self):
        # + Create Service Object is the first create entry after every option.
        text = self._menu_text(["0"])
        create_index = None
        for line in text.splitlines():
            if line.endswith("+ Create Service Object"):
                create_index = line.split(")", 1)[0]
        self.assertIsNotNone(create_index, text)
        out: list = []
        io = ScriptedIO([create_index, "new-svc", "0"], out=out)
        session = WizardSession("remote-access", "r1", "create", before={})
        try:
            _select_service(io, self.plane, session)
        except WizardCancelled:
            pass
        type_block = "".join(out).split("Service Object name", 1)[-1]
        self.assertIn("tcp", type_block)
        self.assertIn("fixed-tcp", type_block)
        self.assertNotIn("udp", type_block.lower())

    def test_inline_service_group_members_are_supported_only(self):
        out: list = []
        text = self._menu_text(["0"])
        group_index = [ln.split(")", 1)[0] for ln in text.splitlines() if ln.endswith("+ Create Service Group")][0]
        io = ScriptedIO([group_index, "new-grp", "0"], out=out)
        session = WizardSession("remote-access", "r1", "create", before={})
        try:
            _select_service(io, self.plane, session)
        except WizardCancelled:
            pass
        members_block = "".join(out).split("Add member", 1)[-1]
        self.assertIn("db-fixed", members_block)
        self.assertNotIn("dns-udp", members_block)


class AgentRemoteServiceChoices(SupportedServiceChoiceTests):
    ROLE = "agent"

    def _catalog(self, name, typ, port):
        self.plane.conn.execute(
            "INSERT OR REPLACE INTO agent_object_catalog(kind, name, payload, synced_at) VALUES (?,?,?,?)",
            ("service-object", name, json.dumps({"name": name, "type": typ, "port": port}), "2026-12-03T00:00:00Z"),
        )
        self.plane.conn.commit()

    def _choices(self):
        out: list = []
        set_wizard_io(ScriptedIO(["this-host", "0"], out=out))
        try:
            run_remote_service_wizard(self.plane, "web-svc")
        finally:
            set_wizard_io(None)
        return "".join(out).split("Service Object\n", 1)[-1]

    def test_local_udp_service_object_is_not_offered(self):
        text = self._choices()
        self.assertNotIn("dns-udp", text)
        self.assertIn("db-fixed", text)

    def test_server_catalog_type_wins_over_local_type(self):
        self._catalog("ssh", "udp", 22)  # Server says ssh is UDP: unsupported now
        self._catalog("dns-udp", "tcp", 5353)  # Server says dns-udp is TCP: supported now
        self._catalog("catalog-only-udp", "udp", 9999)
        self._catalog("catalog-only-tcp", "tcp", 9998)
        text = self._choices()
        self.assertNotIn(") ssh", text)
        self.assertIn("dns-udp", text)
        self.assertNotIn("catalog-only-udp", text)
        self.assertIn("catalog-only-tcp", text)


class GenericServiceGroupWizardStillOffersUdp(SupportedServiceChoiceTests):
    def test_service_group_wizard_members_include_udp(self):
        out: list = []
        set_wizard_io(ScriptedIO(["0"], out=out))
        try:
            try:
                run_service_group_wizard(self.plane, "new-grp")
            except Exception:  # noqa: BLE001
                pass
        finally:
            set_wizard_io(None)
        self.assertIn("dns-udp", "".join(out))


if __name__ == "__main__":
    unittest.main()
