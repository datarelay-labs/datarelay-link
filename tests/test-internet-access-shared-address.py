#!/usr/bin/env python3
"""An Internet Access Rule for one Managed Host does not open the Internet for another one behind the same address.

The proxy knows its caller by the address only. Where several Managed Hosts have that address, it proves none of them:
a Rule matches there only if it names all of them, or the address itself.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

SITE, OWN = "203.0.113.5", "203.0.113.6"


class SharedAddressTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-shared-address-")
        self.addCleanup(tmp.cleanup)
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_service_object(self.plane, "https", type="tcp", port=443, application="https", oneshot=True)
        v24.set_network_object(self.plane, "github", type="fqdn", value="github.com", oneshot=True)
        self.host("a", "agent-a", SITE)

    def host(self, letter, name, address, active=True):
        self.plane.upsert_client(letter * 32, label=name, hostname=name, addresses=[
            {"address": address, "interface_name": "", "source": "observed", "active": active}])

    def rule(self, source):
        v24.set_access_rule(self.plane, "internet", "out", mode="whitelist", source=source, destination="github",
                            service="https", enabled=True, oneshot=True, confirm=True)

    def ask(self, address=SITE):
        return self.plane.evaluate_internet_access(address, "github.com", 443, "https")

    def test_a_host_with_an_address_of_its_own_is_allowed(self):
        self.host("b", "agent-b", OWN)
        self.rule("agent-a")
        self.assertEqual(self.ask()["action"], "ALLOW")
        self.assertEqual(self.ask(OWN)["action"], "DENY")

    def test_a_shared_address_does_not_prove_the_host_of_the_rule(self):
        self.host("b", "agent-b", SITE)
        self.rule("agent-b")
        answer = self.ask()
        self.assertEqual(answer["action"], "DENY")
        self.assertEqual(answer["ambiguous_managed_source_rules"], ["out"])
        for part in ("agent-a", "agent-b", SITE):
            self.assertIn(part, answer["reason"])

    def test_the_operator_sees_why_in_the_policy_test(self):
        self.host("b", "agent-b", SITE)
        self.rule("agent-b")
        answer = v24.evaluate_selector_policy(self.plane, "internet", source_name="agent-b", destination_name="github",
                                              service_name="https", resolve_fn=lambda name: ["93.184.216.34"])
        self.assertEqual(answer["result"], "DENY")
        self.assertIn("agent-a", v24.format_policy_test("internet", answer, {}))

    def test_the_operator_is_told_when_the_rule_is_set(self):
        self.rule("agent-a")
        self.assertEqual(v24.internet_rule_shared_address_note(self.plane, "out"), "")
        self.host("b", "agent-b", SITE)
        note = v24.internet_rule_shared_address_note(self.plane, "out")
        for part in ("agent-a", "agent-b", SITE, "Network Object with this address"):
            self.assertIn(part, note)

    def test_a_rule_for_every_host_behind_the_address_is_allowed(self):
        self.host("b", "agent-b", SITE)
        v24.set_network_group(self.plane, "site", members=["agent-a", "agent-b"], oneshot=True)
        self.rule("site")
        self.assertEqual(self.ask()["action"], "ALLOW")
        self.host("c", "agent-c", SITE)
        self.assertEqual(self.ask()["action"], "DENY")

    def test_a_rule_for_the_address_itself_is_allowed(self):
        self.host("b", "agent-b", SITE)
        v24.set_network_object(self.plane, "site-ip", type="ip", value=SITE, oneshot=True)
        self.rule("site-ip")
        self.assertEqual(self.ask()["action"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
