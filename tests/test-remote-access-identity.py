#!/usr/bin/env python3
"""Remote Access tells Managed Hosts and their services apart, also where addresses or names look alike.

1. Two Remote Services of one Managed Host never share a connection name, and where an older database holds such a
   pair, only these two are refused.
2. A Rule for one Managed Host does not cover another one that the Server sees under the same address: neither as
   destination nor as source. A source that the address does not prove is refused, or allows nothing afterwards.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_runtime_policy as policy  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
from drlink_v24_runtime import remote_service_proxy_id  # noqa: E402

A, B = "a" * 32, "b" * 32
VISITOR = "198.51.100.9"


class IdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-identity-")
        self.addCleanup(tmp.cleanup)
        self.plane = ControlPlane(tmp.name)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        for name, port in (("ssh", 22), ("http", 80), ("db", 5432)):
            v24.set_service_object(self.plane, name, type="tcp", port=port, oneshot=True)
        v24.set_network_object(self.plane, "visitor", type="ip", value=VISITOR, oneshot=True)
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)  # rule() enforces

    def hosts(self, a="203.0.113.5", b="203.0.113.6"):
        for client, name, address in ((A, "agent-a", a), (B, "agent-b", b)):
            self.plane.upsert_client(client, label=name, hostname=name, addresses=[
                {"address": address, "interface_name": "", "source": "observed", "active": True}])

    def publish(self, client, name, service):
        return mgmt.server_upsert_remote_service(self.plane, mgmt.MgmtAuthContext(client, {}, "n", 1), {
            "name": name, "destination": "this-host", "service": service, "enabled": True})

    def rule(self, name, destination, mode="whitelist"):
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        v24.set_access_rule(self.plane, "remote", name, mode=mode, source="visitor", destination=destination,
                            service="ssh", enabled=True, oneshot=True, confirm=True)

    def ask(self, client, host, name):
        self.plane.conn.execute("UPDATE runtime_generations SET generation=?, status='active'",
                                (self.plane.current_revision(),))
        self.plane.conn.commit()
        return policy.authorize_remote(
            self.plane, source_ip=VISITOR,
            proxy_name=policy.expected_proxy_name(host, client, remote_service_proxy_id(name)))

    # --- connection names ---------------------------------------------------
    def test_a_name_that_shares_the_connection_name_of_another_service_is_refused(self):
        self.hosts()
        long = "production-postgres-database-replica-"
        for first, second in (("web", "rs-web"), ("rs-shop", "shop"), (long + "1", long + "2")):
            with self.subTest(first=first, second=second):
                self.publish(A, first, "ssh")
                with self.assertRaisesRegex(mgmt.MgmtSyncError, first):
                    self.publish(A, second, "http")
                self.publish(B, second, "http")  # another host has names of its own
                self.assertEqual(self.ask(A, "agent-a", first)["decision"], "ALLOW")
                self.publish(A, first, "ssh")  # the service itself can still be written
                for client, name in ((A, first), (B, second)):
                    self.plane.conn.execute("UPDATE published_services SET released=1 WHERE client_id=? AND name=?",
                                            (client, name))
                self.plane.conn.commit()

    def test_an_existing_pair_refuses_only_itself(self):
        self.hosts()
        self.publish(A, "web", "ssh")
        self.publish(A, "other", "http")
        self.publish(B, "db", "db")
        # As an earlier version could store it.
        self.publish(A, "later", "db")
        self.plane.conn.execute("UPDATE published_services SET name='rs-web' WHERE client_id=? AND name='later'", (A,))
        self.plane.conn.commit()
        self.assertEqual(self.ask(B, "agent-b", "db")["decision"], "ALLOW")
        self.assertEqual(self.ask(A, "agent-a", "other")["decision"], "ALLOW")
        refused = self.ask(A, "agent-a", "web")
        self.assertEqual(refused["decision"], "DENY")
        self.assertIn("collision", refused["reason"])

    # --- one public address, several hosts ----------------------------------
    def test_a_rule_for_one_host_does_not_admit_to_its_neighbour(self):
        for a, b in (("203.0.113.5", "203.0.113.5"), ("203.0.113.5", "203.0.113.6")):
            with self.subTest(a=a, b=b):
                self.hosts(a, b)
                self.publish(A, "ssh-a", "ssh")
                self.publish(B, "ssh-b", "ssh")
                self.rule("only-b", "agent-b")
                self.assertEqual(self.ask(B, "agent-b", "ssh-b")["decision"], "ALLOW")
                self.assertEqual(self.ask(A, "agent-a", "ssh-a")["decision"], "DENY")
                self.assertEqual(self.plane.compile_remote_access("agent-a", "tcp", 22)["sources"], [])
                self.assertTrue(self.plane.compile_remote_access("agent-b", "tcp", 22)["sources"])
                self.assertNotIn("agent-b", self.plane.evaluate_remote_access(
                    VISITOR, "agent-a", "tcp", 22)["destination_matches"])

    def test_a_block_for_one_host_does_not_block_its_neighbour(self):
        self.hosts("203.0.113.5", "203.0.113.5")
        self.publish(A, "ssh-a", "ssh")
        self.publish(B, "ssh-b", "ssh")
        self.rule("no-b", "agent-b", mode="blacklist")
        self.assertEqual(self.ask(B, "agent-b", "ssh-b")["decision"], "DENY")
        self.assertEqual(self.ask(A, "agent-a", "ssh-a")["decision"], "ALLOW")

    def test_a_group_covers_its_member_hosts_and_not_their_neighbours(self):
        self.hosts("203.0.113.5", "203.0.113.5")
        self.publish(A, "ssh-a", "ssh")
        self.publish(B, "ssh-b", "ssh")
        v24.set_network_group(self.plane, "servers", members=["agent-b"], oneshot=True)
        self.rule("group-b", "servers")
        self.assertEqual(self.ask(B, "agent-b", "ssh-b")["decision"], "ALLOW")
        self.assertEqual(self.ask(A, "agent-a", "ssh-a")["decision"], "DENY")
        self.assertEqual(self.plane.compile_remote_access("agent-a", "tcp", 22)["sources"], [])

    def test_a_rule_for_a_network_still_covers_the_hosts_seen_in_it(self):
        self.hosts("203.0.113.5", "203.0.113.5")
        self.publish(A, "ssh-a", "ssh")
        v24.set_network_object(self.plane, "site", type="cidr", value="203.0.113.0/24", oneshot=True)
        self.rule("site", "site")
        self.assertEqual(self.ask(A, "agent-a", "ssh-a")["decision"], "ALLOW")

    # --- a Managed Host as source -------------------------------------------
    def from_host(self, source, mode="whitelist"):
        """A Rule as set_access_rule stores it, without the check at saving."""
        v24.set_access_rule(self.plane, "remote", "r", mode=mode, source=source, destination="target",
                            service="ssh", enabled=True, oneshot=True, confirm=True)

    def decide(self, address):
        if v24.get_access_policy(self.plane, "remote")["mode"]:
            v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        answer = self.plane.evaluate_remote_access(address, "10.0.0.9", "tcp", 22)
        compiled = self.plane.compile_remote_access("10.0.0.9", "tcp", 22)
        listed = any(net.split("/")[0] == address for net in (s["net"] for s in compiled["sources"]))
        self.assertEqual(answer["action"] == "ALLOW", listed == (compiled["policy"] == "whitelist"),
                         "the web relay decides the same")
        return answer

    def test_a_host_with_an_address_of_its_own_is_a_source(self):
        self.hosts()
        v24.set_network_object(self.plane, "target", type="ip", value="10.0.0.9", oneshot=True)
        self.from_host("agent-a")
        rule = self.plane._get_rule("remote", "r")["id"]
        self.plane.require_provable_remote_sources(rule)
        self.assertEqual(self.plane.unprovable_remote_sources(), [])
        self.assertEqual([self.decide(a)["action"] for a in ("203.0.113.5", "203.0.113.6")], ["ALLOW", "DENY"])

    def test_another_host_behind_the_address_closes_it(self):
        self.hosts()
        v24.set_network_object(self.plane, "target", type="ip", value="10.0.0.9", oneshot=True)
        self.from_host("agent-a")
        self.hosts(b="203.0.113.5")  # after saving
        answer = self.decide("203.0.113.5")
        self.assertEqual((answer["action"], answer["ambiguous_managed_source_rules"]), ("DENY", ["r"]))
        shown = v24.format_policy_test("remote", v24.evaluate_selector_policy(
            self.plane, "remote", source_name="agent-a", destination_name="target", service_name="ssh"), {})
        for text in (answer["reason"], shown, self.plane.format_status()):
            for part in ("agent-a", "agent-b", "203.0.113.5"):
                self.assertIn(part, text)
        self.assertEqual([(d["rule"], d["host"], d["address"], d["others"]) for d in self.plane.unprovable_remote_sources()],
                         [("r", "agent-a", "203.0.113.5", ["agent-b"])])
        with self.assertRaises(ControlPlaneError) as caught:
            self.plane.require_provable_remote_sources(self.plane._get_rule("remote", "r")["id"])
        for part in ("agent-a", "agent-b", "203.0.113.5", "Network Object", "No changes were applied"):
            self.assertIn(part, str(caught.exception))

    def test_saving_one_host_from_a_shared_address_is_refused(self):
        self.hosts(b="203.0.113.5")
        v24.set_network_object(self.plane, "target", type="ip", value="10.0.0.9", oneshot=True)
        with self.assertRaises(ControlPlaneError) as caught:
            self.from_host("agent-a")
        self.assertIn("cannot be the source", str(caught.exception))
        # The Wizard of an Internet Access Rule says the same words.
        self.assertNotIn("Remote Access", str(caught.exception))
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM rule_sources").fetchone()[0], 0)

    def test_a_blacklist_closes_the_shared_address(self):
        self.hosts(b="203.0.113.5")
        v24.set_network_object(self.plane, "target", type="ip", value="10.0.0.9", oneshot=True)
        with mock.patch.object(ControlPlane, "require_provable_remote_sources", create=True):
            self.from_host("agent-a", mode="blacklist")
        self.assertEqual([self.decide(a)["action"] for a in ("203.0.113.5", "203.0.113.6")], ["DENY", "ALLOW"])

    def test_every_host_of_the_address_or_the_address_itself_is_a_source(self):
        self.hosts(b="203.0.113.5")
        v24.set_network_object(self.plane, "target", type="ip", value="10.0.0.9", oneshot=True)
        v24.set_network_group(self.plane, "site", members=["agent-a", "agent-b"], oneshot=True)
        v24.set_network_object(self.plane, "site-ip", type="ip", value="::ffff:203.0.113.5", oneshot=True)
        for source in ("site", "site-ip"):
            with self.subTest(source=source):
                self.from_host(source)
                self.plane.require_provable_remote_sources(self.plane._get_rule("remote", "r")["id"])
                self.assertEqual(self.decide("203.0.113.5")["action"], "ALLOW")

    def test_a_host_without_a_known_address_is_no_source(self):
        self.plane.upsert_client(A, label="agent-a", hostname="agent-a")
        self.assertIn("agent-a", self.plane.unprovable_source(self.plane.get_object("agent-a")["id"]))
        self.assertEqual(self.plane.unprovable_source(self.plane.get_object("visitor")["id"]), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
